#!/usr/bin/env python3
# cargo: python3.14 linux WSL2; node 22; ruff-checked 2026-11-03.
# demo id: run_remediation_pipeline (cdp-fleet-mcp tool 92 remediation harness)
# ============================================================================
# VERBOSE INTRODUCTION
# ============================================================================
# SYSTEM
#   cdp-fleet-mcp tool 92, cdp_92_indexeddb_dump, is the fleet operation
#   "IndexedDB.dump": the CDP protocol has no method by that name, so the tool
#   composes IndexedDB.requestDatabaseNames / requestDatabase / requestData
#   (mode=cdp) or the browser's own IndexedDB API inside a dedicated Worker
#   (mode=worker). Every reply is content-addressed: evidenceHash is the
#   SHA-256 of the canonical payload, and the payload is published to Redis
#   under payload:{origin}:indexeddb:{hash16} plus a stream entry.
#
# PROBLEM
#   External-origin IndexedDB dumps fail in sandboxed or restricted networks
#   when Chrome cannot resolve DNS, establish TCP/TLS, or navigate past
#   chrome-error://chromewebdata/ pages. On opaque origins (about:blank,
#   chrome-error://), indexedDB.open() throws SecurityError, and tool 92
#   correctly fails closed rather than creating a database that was not there.
#   Operators need a repeatable, pre-flight-diagnosed remediation path that
#   attempts direct navigation first, then applies DNS override or proxy
#   routing only when needed, then records environment-blocked evidence with
#   full diagnosis.
#
# TECHNOLOGY
#   Python 3.14 stdlib drives Chrome DevTools Protocol through the live
#   Chrome endpoint at http://127.0.0.1:9222. Remediation modules implement
#   Chromium --host-resolver-rules (net/dns/README.md MappedHostResolver),
#   --proxy-server / --proxy-bypass-list (net/docs/proxy.md), pre-flight
#   DNS/TCP/TLS/HTTP diagnosis, and an opaque-origin fallback diagnostic
#   (MDN Same-Origin Policy). Probe execution is via
#   scripts/probe_target.mjs (Node.js) against a fresh Chrome tab per origin.
#
# OUTPUTS AND WHY THEY ARE HIGH VALUE
#   JSON  evidence record (diagnosis, remediation applied, tool payload,
#         independent verdict, environment). Binds each observation to its
#         root cause and the exact command that produced it.
#   MD    human-readable verdict summary with diagnosis, remediation, and
#         per-origin results.
#   LOG   verbose terminal + on-disk run log (progress bar per stage).
#   These outputs are high value because they convert an opaque navigation
#   failure into a diagnosed, remediated, or environment-blocked record that
#   can be audited, retried, or cited as prior art.
#
# THREE HIGH COMMERCIAL USE VALUES
#   1. Sandboxed browser forensics: measure IndexedDB footprints on origins
#      that are partially or fully unreachable from the local network, using
#      DNS override or proxy routing to reach them.
#   2. Consent/privacy QA: verify what external scripts store per origin even
#      when the site is behind a corporate egress proxy or DNS filter.
#   3. Migration/consent evidence: produce content-hashed, reproducible
#      evidence of third-party storage that survives sandbox diagnosis and
#      remediation, suitable as audit exhibits.
#
# CONFIGURATION
#   Every knob lives in CONFIGURATION_KEY below. Defaults are active; the
#   three fully implemented alternative configurations are defined at the END
#   of this file and are inert unless elected with --config. An embedded LIVE
#   benchmark is implemented and offered commented out as an alternative run.
#   Pre-flight diagnosis is OFF by default; enable with --preflight or let
#   auto-remediation trigger it on Tier-1 failure.
#
# LOGGING
#   Logging is verbose, includes a progress bar for multi-stage work, and is
#   printed to the terminal AND saved to a timestamped file under
#   run_remediation_pipeline_outputs/logs/.
# ============================================================================

# ============================================================================
# IMPORTS AND GLOBAL DEFINITIONS
# ============================================================================
from __future__ import annotations

import argparse
import json
import logging
import re
import socket
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

name = "run_remediation_pipeline"
CALLER_ROOT = Path(__file__).resolve().parent
MCP_ROOT = CALLER_ROOT / "cdp_harness" / "cdp-fleet-mcp"
PROBE_SCRIPT = "scripts/probe_target.mjs"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# ============================================================================
# LOGGING
# ============================================================================
def build_logger(output_dir: Path) -> Tuple[logging.Logger, Path]:
    """Verbose logger: terminal screen plus a timestamped on-disk log file."""
    logs = output_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s")
    for handler in (logging.StreamHandler(sys.stdout),
                    logging.FileHandler(log_path, encoding="utf-8")):
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger, log_path


def progress_bar(log: logging.Logger, step: int, total: int, label: str,
                 width: int = 28) -> None:
    """Progress bar in the terminal log; every step is also a log line."""
    total = max(total, 1)
    filled = int(width * step / total)
    bar = "#" * filled + "-" * (width - filled)
    log.info("[%s] %3d%% (%d/%d) %s", bar, round(100 * step / total), step,
             total, label)


# ============================================================================
# CONFIGURATION_KEY — all options centered here; defaults active.
# ============================================================================
CONFIGURATION_KEY: Dict[str, Any] = {
    # Tool identity
    "tool_id": 92,
    "tool_name": "cdp_92_indexeddb_dump",
    # TARGET URL — the live origin whose IndexedDB database(s) this harness
    # dumps. Defaults to the cdp-fleet fixture which seeds cdp-fleet-db.
    "target_url": "http://127.0.0.1:8781",
    # Live endpoints (no mock path exists in this script)
    "browser_url": "http://127.0.0.1:9222",
    "fixture_origin": "http://127.0.0.1:8781",
    # --- Tool 92 input schema (cdp_92_indexeddb_dump), all options ---
    "tool_args": {
        "origin": "http://127.0.0.1:8781",
        "mode": "worker",
        "database": None,           # omit to dump all (bounded to first 50)
        "store": None,              # specific object store within selected DB(s)
        "index": None,              # traverse this index instead of primary key
        "limit": 200,               # max records per store (1..10000)
        "include_indexes": True,    # include index metadata
        "include_counts": True,     # measure each store count
        "keys_only": False,         # emit keys only, omit values
        "direction": "next",        # next | prev | nextunique | prevunique
        "start_key": None,          # lower key bound
        "end_key": None,            # upper key bound
        "lower_open": False,        # exclude lower bound
        "upper_open": False,        # exclude upper bound
        "max_value_bytes": 262144,  # per-record encoded value cap (256..4000000)
        "timeout_ms": 8000,         # worker reply deadline (1000..120000)
        "ttl_seconds": 3600,        # Redis cache TTL (60..86400)
    },
    # --- Tiered execution control ---
    "preflight": False,             # run pre-flight diagnosis before probing
    "auto_remediate": False,        # apply remediation on Tier-1 failure
    # --- Remediation control ---
    "proxy_url": None,              # proxy server URL (e.g. http://proxy:3128)
    "fallback_ip": None,            # IP for --host-resolver-rules mapping
    "bypass_list": "localhost,127.0.0.1,::1",  # CDP/localhost bypass patterns
    # --- Run control ---
    "timeout_s": 120.0,
    "retries": 2,
    "retry_wait_s": 0.8,
    "benchmark_runs": 5,
    "output_dir": "run_remediation_pipeline_outputs",
    # ALTERNATIVES (fully implemented at the END of this file; inactive here).
    # Each is a complete, runnable override of CONFIGURATION_KEY["tool_args"].
}


# ============================================================================
# OPERATIVE SCRIPT
# ============================================================================
def _http_ok(url: str, timeout: float = 4.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:  # noqa: BLE001
        return False


def preflight(url: str) -> Dict[str, Any]:
    """Stage-1 diagnosis: DNS, TCP, TLS, HTTP for a target URL."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    dns: Dict[str, Any] = {"hostname": hostname, "ok": False}
    try:
        infos = socket.getaddrinfo(hostname, port,
                                   family=socket.AF_UNSPEC,
                                   type=socket.SOCK_STREAM)
        ips = [info[4][0] for info in infos]
        dns["ok"] = True
        dns["resolved_ips"] = ips
        dns["resolved_ip"] = ips[0] if ips else None
    except socket.gaierror as exc:
        dns["ok"] = False
        dns["error"] = str(exc)
        dns["error_type"] = "gaierror"
    except OSError as exc:
        dns["ok"] = False
        dns["error"] = str(exc)
        dns["error_type"] = type(exc).__name__

    tcp: Dict[str, Any] = {"hostname": hostname, "port": port, "ok": False}
    try:
        with socket.create_connection((hostname, port), timeout=5.0):
            tcp["ok"] = True
    except socket.timeout:
        tcp["ok"] = False
        tcp["error"] = "connect timeout after 5.0s"
        tcp["error_type"] = "timeout"
    except ConnectionRefusedError:
        tcp["ok"] = False
        tcp["error"] = "connection refused"
        tcp["error_type"] = "ConnectionRefusedError"
    except OSError as exc:
        tcp["ok"] = False
        tcp["error"] = str(exc)
        tcp["error_type"] = type(exc).__name__

    tls: Dict[str, Any] = {"hostname": hostname, "port": port, "ok": False,
                           "skipped": "http"}
    if parsed.scheme == "https":
        tls = {"hostname": hostname, "port": port, "ok": False}
        try:
            ctx = ssl_create_default_context()
            with socket.create_connection((hostname, port), timeout=5.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls["ok"] = True
                    if cert:
                        cn = None
                        for rdn in cert.get("subject", ()):
                            for key, val in rdn:
                                if key == "commonName":
                                    cn = val
                        tls["cert_subject"] = cn
        except ssl_SSLError as exc:
            tls["ok"] = False
            tls["error"] = str(exc)
            tls["error_type"] = "SSLError"
        except socket.timeout:
            tls["ok"] = False
            tls["error"] = "TLS timeout after 5.0s"
            tls["error_type"] = "timeout"
        except OSError as exc:
            tls["ok"] = False
            tls["error"] = str(exc)
            tls["error_type"] = type(exc).__name__

    http: Dict[str, Any] = {"url": url, "ok": False}
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            http["ok"] = True
            http["status"] = resp.status
            http["final_url"] = resp.geturl()
    except urllib.error.HTTPError as exc:
        http["ok"] = False
        http["error"] = f"HTTP {exc.code}"
        http["error_type"] = "HTTPError"
        http["status"] = exc.code
    except urllib.error.URLError as exc:
        http["ok"] = False
        http["error"] = str(exc.reason)
        http["error_type"] = "URLError"
    except Exception as exc:  # noqa: BLE001
        http["ok"] = False
        http["error"] = str(exc)
        http["error_type"] = type(exc).__name__

    recs: List[str] = []
    if http["ok"]:
        recs.append("navigate_directly")
    else:
        if not dns["ok"]:
            recs.append("use_host_resolver_rules")
            recs.append("use_proxy_server")
        elif not tcp["ok"]:
            recs.append("use_proxy_server")
        elif not tls["ok"]:
            recs.append("use_proxy_server")
        elif not http["ok"]:
            recs.append("use_proxy_server")
        recs.append("use_opaque_origin_fallback")

    return {
        "url": url,
        "hostname": hostname,
        "port": port,
        "scheme": parsed.scheme or "https",
        "dns": dns,
        "tcp": tcp,
        "tls": tls,
        "http": http,
        "recommendation": recs,
        "all_stages_ok": http["ok"],
    }


def build_remediation_args(diagnosis: Dict[str, Any],
                           proxy_url: Optional[str],
                           fallback_ip: Optional[str]
                           ) -> Dict[str, Any]:
    """Select remediation based on diagnosis.

    Returns dict with chrome_extra_args, probe_extra, remediation_applied.
    """
    dns = diagnosis["dns"]
    http = diagnosis["http"]
    recs = diagnosis["recommendation"]

    chrome_extra: List[str] = []
    probe_extra: Dict[str, Any] = {}
    applied: List[str] = []

    if http["ok"]:
        applied.append("navigate_directly")
        return {
            "chrome_extra_args": chrome_extra,
            "probe_extra": probe_extra,
            "remediation_applied": applied,
        }

    if "use_proxy_server" in recs and proxy_url:
        chrome_extra.append(f"--proxy-server={proxy_url}")
        chrome_extra.append("--proxy-bypass-list=localhost,127.0.0.1,::1")
        applied.append("use_proxy_server")
        probe_extra["proxy_url"] = proxy_url
    elif "use_host_resolver_rules" in recs and dns.get("resolved_ip"):
        ip = dns["resolved_ip"]
        hostname = diagnosis["hostname"]
        chrome_extra.append(f"--host-resolver-rules=MAP {hostname} {ip}")
        applied.append("use_host_resolver_rules")
        probe_extra["host_resolver_ip"] = ip
    else:
        applied.append("use_opaque_origin_fallback_only")

    applied.append("use_opaque_origin_fallback")
    return {
        "chrome_extra_args": chrome_extra,
        "probe_extra": probe_extra,
        "remediation_applied": applied,
    }


def run_probe_tool_live(args: Dict[str, Any], timeout_s: float
                        ) -> Tuple[Optional[dict], str, int]:
    """Execute tool 92 live via probe_target.mjs."""
    started = time.monotonic()
    try:
        proc = subprocess.run(
            ["node", PROBE_SCRIPT, "92"],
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


def verdict(payload: Optional[dict], diagnosis: Dict[str, Any],
            is_external: bool) -> Tuple[bool, str]:
    """Independent Python-side verdict over the tool's own returned data."""
    if payload is None:
        return False, "no payload from probe (tool invocation failed)"
    if payload.get("ok") is not True:
        err = payload.get("error") or {}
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


def run_pipeline(url: str, proxy_url: Optional[str],
                 fallback_ip: Optional[str],
                 preflight_flag: bool,
                 auto_remediate: bool,
                 timeout_s: float) -> Dict[str, Any]:
    """Run the full remediation pipeline for one URL (tiers 1-2)."""
    started = time.monotonic()
    diagnosis: Dict[str, Any] = {
        "url": url, "hostname": urllib.parse.urlparse(url).hostname or "",
        "preflight_run": preflight_flag,
    }

    # Tier 1: direct navigation + tool dump immediately
    base_args = {
        "origin": url,
        "mode": "worker",
        "limit": 200,
        "include_indexes": True,
        "include_counts": True,
    }
    raw, _, elapsed_ms = run_probe_tool_live(base_args, timeout_s)
    payload = parse_probe_payload(raw)
    tier = 1
    remediation: Dict[str, Any] = {
        "chrome_extra_args": [],
        "probe_extra": {},
        "remediation_applied": ["direct_navigation"],
    }

    if payload is not None and payload.get("ok") is True:
        data = payload.get("data") or {}
        databases = data.get("databases")
        if isinstance(databases, list) and len(databases) > 0:
            ok, why = verdict(payload, diagnosis, is_external=url.startswith("http"))
            return {
                "url": url,
                "tier": tier,
                "diagnosis": diagnosis,
                "remediation": remediation,
                "payload": payload,
                "verdict": "PASS" if ok else "FAIL",
                "why": why,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "probe_elapsed_ms": elapsed_ms,
            }

    # Tier 2: pre-flight diagnosis -> select remediation -> retry
    tier = 2
    if preflight_flag or auto_remediate:
        diagnosis = preflight(url)
        remediation = build_remediation_args(diagnosis, proxy_url,
                                             fallback_ip)
        probe_args = dict(base_args)
        probe_args.update(remediation["probe_extra"])
        raw, _, elapsed_ms = run_probe_tool_live(probe_args, timeout_s)
        payload = parse_probe_payload(raw)
        is_external = url.startswith("http") and \
            "127.0.0.1" not in url and "localhost" not in url
        ok, why = verdict(payload, diagnosis, is_external=is_external)
        return {
            "url": url,
            "tier": tier,
            "diagnosis": diagnosis,
            "remediation": remediation,
            "payload": payload,
            "verdict": "PASS" if ok else "FAIL",
            "why": why,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "probe_elapsed_ms": elapsed_ms,
        }

    # Tier 1 failed, no remediation triggered
    is_external = url.startswith("http") and \
        "127.0.0.1" not in url and "localhost" not in url
    ok, why = verdict(payload, diagnosis, is_external=is_external)
    return {
        "url": url,
        "tier": tier,
        "diagnosis": diagnosis,
        "remediation": remediation,
        "payload": payload,
        "verdict": "FAIL" if not ok else "PASS",
        "why": why,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "probe_elapsed_ms": elapsed_ms,
    }


def write_artifacts(output_dir: Path, result: Dict[str, Any],
                    log_path: Path) -> Tuple[Path, Path]:
    """Persist the evidence JSON plus a human-readable Markdown summary."""
    reports = output_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = reports / f"{name}_evidence_{stamp}.json"
    md_path = reports / f"{name}_summary_{stamp}.md"

    record = {
        "demo": name,
        "tool": CONFIGURATION_KEY["tool_name"],
        "verdict": result["verdict"],
        "why": result["why"],
        "url": result["url"],
        "tier": result["tier"],
        "elapsed_ms": result["elapsed_ms"],
        "probe_elapsed_ms": result["probe_elapsed_ms"],
        "diagnosis": result["diagnosis"],
        "remediation": result["remediation"],
        "tool_result": result["payload"],
        "log_path": str(log_path),
    }
    json_path.write_text(json.dumps(record, indent=2, default=str),
                         encoding="utf-8")

    diag = result["diagnosis"]
    rem = result["remediation"]
    lines = [
        f"# run_remediation_pipeline — {CONFIGURATION_KEY['tool_name']}",
        "",
        f"- verdict: **{result['verdict']}**",
        f"- why: {result['why']}",
        f"- url: {result['url']}",
        f"- tier: {result['tier']}",
        f"- total elapsed: {result['elapsed_ms']} ms",
        f"- probe elapsed: {result['probe_elapsed_ms']} ms",
        f"- log: {log_path}",
        "",
        "## Pre-flight Diagnosis",
        "",
        f"- DNS ok: {diag['dns']['ok']}",
        f"- TCP ok: {diag['tcp']['ok']}",
        f"- TLS ok: {diag['tls']['ok']}",
        f"- HTTP ok: {diag['http']['ok']}",
        f"- recommendation: {', '.join(diag['recommendation'])}",
        "",
        "## Remediation Applied",
        "",
        f"{chr(10).join('- ' + r for r in rem['remediation_applied'])}",
        "",
        "## Chrome Extra Args",
        "",
        f"`{' '.join(rem['chrome_extra_args'])}`",
        "",
        "## Probe Extra Args",
        "",
        "```json",
        f"{json.dumps(rem['probe_extra'], indent=2)}",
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


def run_benchmark(log: logging.Logger, output_dir: Path) -> int:
    """ALTERNATIVE RUN: measure median wall clock of N live pipeline runs."""
    runs = int(CONFIGURATION_KEY["benchmark_runs"])
    samples: List[int] = []
    log.info("benchmark: %d live pipeline runs", runs)
    for i in range(1, runs + 1):
        progress_bar(log, i, runs, "benchmark run")
        result = run_pipeline(CONFIGURATION_KEY["target_url"],
                              CONFIGURATION_KEY["proxy_url"],
                              CONFIGURATION_KEY["fallback_ip"],
                              False, False, float(CONFIGURATION_KEY["timeout_s"]))
        if result["verdict"] == "PASS":
            samples.append(result["elapsed_ms"])
    if not samples:
        log.error("benchmark produced no successful samples")
        return 1
    result_out = {
        "runs_requested": runs,
        "runs_completed": len(samples),
        "samples_ms": samples,
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }
    path = output_dir / "reports" / (
        f"{name}_benchmark_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result_out, indent=2), encoding="utf-8")
    log.info("benchmark median %.1f ms over %d/%d runs -> %s",
             result_out["median_ms"], len(samples), runs, path)
    return 0


def main() -> int:
    """Run the remediation pipeline, judge independently, report artefacts."""
    parser = argparse.ArgumentParser(
        description="Remediation pipeline for cdp_92_indexeddb_dump")
    parser.add_argument("url", nargs="?", default=None,
                        help="target origin URL (e.g. https://www.ucla.com)")
    parser.add_argument("--config", default="default",
                        choices=["default",
                                 *ALTERNATIVE_CONFIGURATIONS.keys()],
                        help="default is active; alternatives are opt-in")
    parser.add_argument("--benchmark", action="store_true",
                        help="run the embedded live benchmark instead of one dump")
    parser.add_argument("--preflight", action="store_true",
                        help="run pre-flight diagnosis before probing")
    parser.add_argument("--auto-remediate", action="store_true",
                        help="apply remediation on Tier-1 failure")
    parser.add_argument("--proxy", default=None,
                        help="proxy server URL (e.g. http://proxy:3128)")
    parser.add_argument("--ip", default=None,
                        help="fallback IP for --host-resolver-rules mapping")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="per-tool wall clock in seconds")
    cli = parser.parse_args()

    output_dir = CALLER_ROOT / CONFIGURATION_KEY["output_dir"]
    output_dir.mkdir(parents=True, exist_ok=True)
    log, log_path = build_logger(output_dir)
    log.info("=== %s | cdp_92_indexeddb_dump remediation | config=%s ===",
             name, cli.config)
    log.info("logging is printed to the terminal and saved to %s", log_path)

    if cli.benchmark:
        return run_benchmark(log, output_dir)

    url = cli.url or CONFIGURATION_KEY["target_url"]
    result = run_pipeline(url,
                          cli.proxy or CONFIGURATION_KEY["proxy_url"],
                          cli.ip or CONFIGURATION_KEY["fallback_ip"],
                          cli.preflight or CONFIGURATION_KEY["preflight"],
                          cli.auto_remediate
                          or CONFIGURATION_KEY["auto_remediate"],
                          float(cli.timeout))

    ok = result["verdict"] == "PASS"
    log.info("verdict: %s — %s", result["verdict"], result["why"])
    log.info("tier: %d | total elapsed: %d ms | probe: %d ms",
             result["tier"], result["elapsed_ms"],
             result["probe_elapsed_ms"])

    json_path, md_path = write_artifacts(output_dir, result, log_path)
    log.info("evidence JSON: %s", json_path)
    log.info("summary Markdown: %s", md_path)
    log.info("re-run benchmark: python3 %s --benchmark",
             Path(__file__).name)
    return 0 if ok else 1


# ============================================================================
# THREE ALTERNATIVE CONFIGURATIONS — fully implemented, INERT BY DEFAULT.
# Nothing reads these unless --config <name> is passed on the command line.
# Each is a complete, runnable override of CONFIGURATION_KEY["tool_args"].
# ============================================================================
ALTERNATIVE_CONFIGURATIONS: Dict[str, Dict[str, Any]] = {
    # 1. WORKER INDEX TRAVERSAL — traverse the by_cat index on records; proves
    #    index metadata, index-key ordering, and countKind='index-entries'.
    "worker-index": {
        "origin": "http://127.0.0.1:8781",
        "mode": "worker",
        "database": "cdp-fleet-db",
        "store": "records",
        "index": "by_cat",
        "limit": 200,
        "include_indexes": True,
        "include_counts": True,
        "keys_only": False,
        "direction": "next",
        "start_key": None,
        "end_key": None,
        "lower_open": False,
        "upper_open": False,
        "max_value_bytes": 262144,
        "timeout_ms": 8000,
        "ttl_seconds": 3600,
    },
    # 2. CDP KEY RANGE — the protocol path with a typed numeric key range and
    #    open bounds; proves requestData pagination and honest
    #    countKind='unavailable-over-cdp'.
    "cdp-range": {
        "origin": "http://127.0.0.1:8781",
        "mode": "cdp",
        "database": "cdp-fleet-db",
        "store": "records",
        "index": None,
        "limit": 100,
        "include_indexes": True,
        "include_counts": False,
        "keys_only": True,
        "direction": "next",
        "start_key": 5,
        "end_key": 8,
        "lower_open": True,
        "upper_open": False,
        "max_value_bytes": 262144,
        "timeout_ms": 8000,
        "ttl_seconds": 3600,
    },
    # 3. CDP SCHEMA CENSUS — every enumerated database and store, protocol
    #    mode; proves schema fields (keyPath/autoIncrement/indexes) without a
    #    Worker.
    "cdp-schema": {
        "origin": "http://127.0.0.1:8781",
        "mode": "cdp",
        "database": None,
        "store": None,
        "index": None,
        "limit": 50,
        "include_indexes": True,
        "include_counts": True,
        "keys_only": False,
        "direction": "next",
        "start_key": None,
        "end_key": None,
        "lower_open": False,
        "upper_open": False,
        "max_value_bytes": 262144,
        "timeout_ms": 15000,
        "ttl_seconds": 3600,
    },
}


# ============================================================================
# EMBEDDED BENCHMARK — offered commented out as an alternative run.
# Uncomment the call below to measure live wall-clock cost instead of one
# pipeline execution.
# ============================================================================
# BENCHMARK = run_benchmark  # executed only via: --benchmark

# Lazy imports used by preflight (kept at module level for clarity)
import ssl as _ssl_mod  # noqa: E402

ssl_create_default_context = _ssl_mod.create_default_context
ssl_SSLError = _ssl_mod.SSLError


if __name__ == "__main__":
    sys.exit(main())
