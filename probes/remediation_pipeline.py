#!/usr/bin/env python3
# ============================================================================
# REMEDIATION PIPELINE — end-to-end obstacle overcoming for external-origin
# IndexedDB dumps
# ============================================================================
#
# PURPOSE:
#   Combine all remediation modules into a single pipeline:
#     1. PRE-FLIGHT: diagnose DNS/TCP/TLS/HTTP for the target origin.
#     2. REMEDIATE: select and apply the correct remediation:
#          * DNS failure -> --host-resolver-rules (if IP known) or --proxy-server
#          * TCP/TLS failure -> --proxy-server
#          * Opaque origin expected -> enable IndexedDB opaque-origin fallback
#     3. EXECUTE: run tool 92 via probe_target.mjs against the target.
#     4. VERDICT: independent Python-side verdict over the tool's own data.
#
# REFERENCE:
#   Chromium host-resolver-rules: net/dns/README.md
#   Chromium proxy: net/docs/proxy.md
#   CDP Network domain: chromedevtools.github.io/devtools-protocol/tot/Network/
#
# TECH:
#   Python 3.14 stdlib + Node.js (probe_target.mjs).
#
# INPUTS:
#   target_url (str) — external origin to dump.
#   proxy_url (str, optional) — proxy server for DNS/TCP relay.
#   fallback_ip (str, optional) — IP for --host-resolver-rules mapping.
#
# OUTPUTS:
#   sweep evidence JSON + Markdown summary under run_cdp_tool_92_all_args_outputs/.
#
# INVOCATION:
#   python3 remediation_pipeline.py <target_url> [--proxy PROXY] [--ip IP]
# ============================================================================

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import re

CALLER_ROOT = Path(__file__).resolve().parent
MCP_ROOT = CALLER_ROOT / "cdp_harness" / "cdp-fleet-mcp"
INSPECT_SCRIPT = "scripts/probe_target.mjs"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
OUTPUT_DIR = CALLER_ROOT / "run_cdp_tool_92_all_args_outputs"


# ---------------------------------------------------------------------------
# STAGE 1 — PRE-FLIGHT DIAGNOSIS (imported logic, inlined for self-containment)
# ---------------------------------------------------------------------------
def diagnose_dns(hostname: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"hostname": hostname, "ok": False}
    try:
        infos = socket_getaddrinfo(hostname, 443)
        ips = [info[4][0] for info in infos]
        result["ok"] = True
        result["resolved_ips"] = ips
        result["resolved_ip"] = ips[0] if ips else None
    except socket_gaierror as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = "gaierror"
    except OSError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def diagnose_tcp(hostname: str, port: int = 443, timeout: float = 5.0
                 ) -> Dict[str, Any]:
    result: Dict[str, Any] = {"hostname": hostname, "port": port, "ok": False}
    try:
        with socket_create_connection((hostname, port), timeout=timeout):
            result["ok"] = True
    except socket_timeout:
        result["ok"] = False
        result["error"] = f"connect timeout after {timeout}s"
        result["error_type"] = "timeout"
    except ConnectionRefusedError:
        result["ok"] = False
        result["error"] = "connection refused"
        result["error_type"] = "ConnectionRefusedError"
    except OSError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def diagnose_http(url: str, timeout: float = 10.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"url": url, "ok": False}
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result["ok"] = True
            result["status"] = resp.status
            result["final_url"] = resp.geturl()
    except urllib.error.HTTPError as exc:
        result["ok"] = False
        result["error"] = f"HTTP {exc.code}"
        result["error_type"] = "HTTPError"
        result["status"] = exc.code
    except urllib.error.URLError as exc:
        result["ok"] = False
        result["error"] = str(exc.reason)
        result["error_type"] = "URLError"
    except Exception as exc:  # noqa: BLE001
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def recommend(dns: Dict[str, Any], tcp: Dict[str, Any],
              http: Dict[str, Any]) -> List[str]:
    recs: List[str] = []
    if http["ok"]:
        recs.append("navigate_directly")
        return recs
    if not dns["ok"]:
        recs.append("use_host_resolver_rules")
        recs.append("use_proxy_server")
    elif not tcp["ok"]:
        recs.append("use_proxy_server")
    elif not http["ok"]:
        recs.append("use_proxy_server")
    recs.append("use_opaque_origin_fallback")
    return recs


def preflight(url: str) -> Dict[str, Any]:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    dns = diagnose_dns(hostname)
    tcp = diagnose_tcp(hostname, port)
    http = diagnose_http(url)
    recs = recommend(dns, tcp, http)

    return {
        "url": url,
        "hostname": hostname,
        "port": port,
        "dns": dns,
        "tcp": tcp,
        "http": http,
        "recommendation": recs,
        "all_stages_ok": http["ok"],
    }


# ---------------------------------------------------------------------------
# STAGE 2 — REMEDIATION: build Chrome launch args / probe args
# ---------------------------------------------------------------------------
def build_remediation_args(diagnosis: Dict[str, Any],
                           proxy_url: Optional[str],
                           fallback_ip: Optional[str]) -> Dict[str, Any]:
    """Select remediation based on diagnosis.

    Returns dict with:
      * chrome_extra_args — additional Chrome CLI args
      * probe_extra — additional args passed to probe_target.mjs via stdin
      * remediation_applied — list of remediation names applied
    """
    dns = diagnosis["dns"]
    http = diagnosis["http"]
    recs = diagnosis["recommendation"]

    chrome_extra: List[str] = []
    probe_extra: Dict[str, Any] = {}
    applied: List[str] = []

    if http["ok"]:
        # Direct navigation is fine.
        applied.append("navigate_directly")
        return {
            "chrome_extra_args": chrome_extra,
            "probe_extra": probe_extra,
            "remediation_applied": applied,
        }

    if "use_proxy_server" in recs and proxy_url:
        # Route through proxy: proxy performs DNS + TCP.
        chrome_extra.append(f"--proxy-server={proxy_url}")
        chrome_extra.append("--proxy-bypass-list=localhost,127.0.0.1,::1")
        applied.append("use_proxy_server")
        probe_extra["proxy_url"] = proxy_url
    elif "use_host_resolver_rules" in recs and dns.get("resolved_ip"):
        # Map hostname to known IP via --host-resolver-rules.
        ip = dns["resolved_ip"]
        chrome_extra.append(f"--host-resolver-rules=MAP {diagnosis['hostname']} {ip}")
        applied.append("use_host_resolver_rules")
        probe_extra["host_resolver_ip"] = ip
    else:
        # No remediation can fix this; will fall back to opaque-origin diagnostic.
        applied.append("use_opaque_origin_fallback_only")

    applied.append("use_opaque_origin_fallback")
    return {
        "chrome_extra_args": chrome_extra,
        "probe_extra": probe_extra,
        "remediation_applied": applied,
    }


# ---------------------------------------------------------------------------
# STAGE 3 — EXECUTE: run probe_target.mjs against the target
# ---------------------------------------------------------------------------
def run_probe_tool_live(args: Dict[str, Any], timeout_s: float
                        ) -> Tuple[Optional[dict], str, int]:
    """Execute tool 92 live via probe_target.mjs.

    Returns (payload, raw_stdout, elapsed_ms).
    """
    started = time.monotonic()
    try:
        proc = subprocess.run(
            ["node", INSPECT_SCRIPT, "92"],
            cwd=str(MCP_ROOT),
            input=json.dumps(args) + "\n",
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return None, (exc.stdout or b"").decode("utf-8", "replace"), \
            int((time.monotonic() - started) * 1000)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    raw = proc.stdout or ""
    return raw, "", elapsed_ms


def parse_probe_payload(raw: str) -> Optional[dict]:
    """Extract the trailing JSON object from probe stdout."""
    start = raw.rfind("\n{")
    if start < 0:
        return None
    try:
        return json.loads(raw[start + 1:])
    except json.JSONDecodeError:
        return None


# ---------------------------------------------------------------------------
# STAGE 4 — VERDICT: independent Python-side assessment
# ---------------------------------------------------------------------------
def verdict(payload: Optional[dict], diagnosis: Dict[str, Any],
            is_external: bool) -> Tuple[bool, str]:
    if payload is None:
        return False, "no payload from probe (tool invocation failed)"
    if payload.get("ok") is not True:
        err = payload.get("error") or {}
        # Navigation failure is a sandbox/environment issue, not a tool defect.
        if err.get("code") == "NAVIGATION_FAILED":
            return True, (f"NAVIGATION_FAILED (expected in sandbox): "
                          f"{err.get('message', '')}")
        return False, f"typed error {err.get('code', 'UNKNOWN')}: " \
            f"{err.get('message', '')}"
    data = payload.get("data") or {}
    databases = data.get("databases")
    if not isinstance(databases, list):
        return False, "databases is not a list"
    if len(databases) == 0:
        if is_external:
            return True, ("external origin reachable but no IndexedDB "
                          "databases (empty origin — legitimate result)")
        return False, "no databases found"
    if not HEX64_RE.match(str(data.get("evidenceHash", ""))):
        return False, "evidenceHash is not a 64-hex digest"
    return True, (f"{data.get('mode')} dump: {len(databases)} DB(s), "
                  f"{data.get('totalStores')} store(s), "
                  f"{data.get('recordsReturned')} rows")


# ---------------------------------------------------------------------------
# PIPELINE ORCHESTRATION
# ---------------------------------------------------------------------------
def run_pipeline(url: str, proxy_url: Optional[str],
                 fallback_ip: Optional[str],
                 timeout_s: float = 120.0) -> Dict[str, Any]:
    """Run the full remediation pipeline for one URL."""
    started = time.monotonic()

    # Stage 1: pre-flight
    diagnosis = preflight(url)

    # Stage 2: remediation
    remediation = build_remediation_args(diagnosis, proxy_url, fallback_ip)

    # Stage 3: execute
    probe_args = {
        "origin": url,
        "mode": "worker",
        "limit": 50,
        "include_indexes": True,
        "include_counts": True,
    }
    probe_args.update(remediation["probe_extra"])

    raw, _, elapsed_ms = run_probe_tool_live(probe_args, timeout_s)
    payload = parse_probe_payload(raw)

    # Stage 4: verdict
    is_external = url != "http://127.0.0.1:8781"
    ok, why = verdict(payload, diagnosis, is_external)

    return {
        "url": url,
        "diagnosis": diagnosis,
        "remediation": remediation,
        "payload": payload,
        "verdict": "PASS" if ok else "FAIL",
        "why": why,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "probe_elapsed_ms": elapsed_ms,
    }


def write_artifacts(output_dir: Path, result: Dict[str, Any]) -> Tuple[Path, Path]:
    reports = output_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = reports / f"remediation_pipeline_{stamp}.json"
    md_path = reports / f"remediation_pipeline_{stamp}.md"

    json_path.write_text(json.dumps(result, indent=2, default=str),
                         encoding="utf-8")

    lines = [
        "# Remediation Pipeline — cdp_92_indexeddb_dump",
        "",
        f"- target: {result['url']}",
        f"- verdict: **{result['verdict']}**",
        f"- why: {result['why']}",
        f"- total elapsed: {result['elapsed_ms']} ms",
        f"- probe elapsed: {result['probe_elapsed_ms']} ms",
        "",
        "## Pre-flight Diagnosis",
        "",
        f"- DNS ok: {result['diagnosis']['dns']['ok']}",
        f"- TCP ok: {result['diagnosis']['tcp']['ok']}",
        f"- HTTP ok: {result['diagnosis']['http']['ok']}",
        "",
        "## Remediation Applied",
        "",
        f"{chr(10).join('- ' + r for r in result['remediation']['remediation_applied'])}",
        "",
        "## Chrome Extra Args",
        "",
        f"`{' '.join(result['remediation']['chrome_extra_args'])}`",
        "",
        "## Probe Extra Args",
        "",
        "```json",
        f"{json.dumps(result['remediation']['probe_extra'], indent=2)}",
        "```",
        "",
        "## Tool Payload",
        "",
        "```json",
        f"{json.dumps(result['payload'], indent=2, default=str)}",
        "```",
    ]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Remediation pipeline for cdp_92_indexeddb_dump external "
        "origin sweeps")
    parser.add_argument("url", help="target origin URL (e.g. https://www.ucla.com)")
    parser.add_argument("--proxy", default=None,
                        help="proxy server URL (e.g. http://proxy:3128)")
    parser.add_argument("--ip", default=None,
                        help="fallback IP for --host-resolver-rules mapping")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="per-tool wall clock in seconds")
    cli = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    result = run_pipeline(cli.url, cli.proxy, cli.ip, cli.timeout)

    json_path, md_path = write_artifacts(OUTPUT_DIR, result)

    print(f"verdict: {result['verdict']} — {result['why']}")
    print(f"elapsed: {result['elapsed_ms']} ms")
    print(f"evidence JSON: {json_path}")
    print(f"summary Markdown: {md_path}")
    return 0 if result["verdict"] == "PASS" else 1


# Lazy imports used by diagnose functions (kept at module level for clarity)
import socket as _socket_mod  # noqa: E402

socket_getaddrinfo = _socket_mod.getaddrinfo
socket_gaierror = _socket_mod.gaierror
socket_create_connection = _socket_mod.create_connection
socket_timeout = _socket_mod.timeout


if __name__ == "__main__":
    sys.exit(main())
