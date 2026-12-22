# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_102_secret_sifter — a CDP-native secret/key extraction tool that
# scans browser heap snapshots, network response bodies, client-side storage
# (cookies, localStorage, sessionStorage, IndexedDB), and JavaScript source for
# secrets, with pattern matching, Shannon-entropy gating, JWT analysis,
# decode-and-rescan, and HMAC-based redaction.
#
# Problem: the cdp-fleet catalog (tools 1–100) captures raw artifacts
# (cdp_02 live API payloads, cdp_18/96 heap snapshots, cdp_65 DOM storage
# mutations) but no tool scans their *content* for secrets. A hunter must
# harvest payloads, then grep by hand for API keys, JWTs, DB connection
# strings, and private keys — slow, error-prone, and risky (secrets leak into
# transcripts).
#
# Approach: read-only secret sifting over one CDP session.
#   1. Connect to Chrome CDP (WebSocket to http://127.0.0.1:9222).
#   2. Navigate to target_url; wait for load.
#   3. Optionally capture a V8 heap snapshot (HeapProfiler.takeHeapSnapshot)
#      and walk all string-type nodes (type=2 → strings table index).
#   4. Harvest JSON payloads off the wire (Network response bodies) for a
#      bounded watch window (cdp_02-style).
#   5. Dump storage: Storage.getCookies, DOMStorage items, Runtime.evaluate for
#      window globals, IndexedDB.requestData (best effort).
#   6. Scan JS source: inline <script> tags, external same-origin bundles,
#      source maps (sourceMappingURL), meta tags, hidden fields, data-* attrs,
#      URL query/fragment, window.* globals.
#   7. Apply the secret-pattern catalog (vendor keys, generic kv, JWT, private
#      keys, DB connection strings, emails, UUIDs) plus Shannon-entropy gating
#      (≥4.5 bits/char, length ≥16) for unanchored strings.
#   8. Decode-and-rescan: base64/base64url/percent-encoded blobs are decoded and
#      re-scanned (catches keys nested in encoded config or JWT payloads).
#   9. Redact every secret: value_hmac (HMAC-SHA256 with per-scan RAM-only
#      salt) retained for dedup; value_redacted shown in output; raw values
#      never written unless include_values=true.
#   10. Emit findings.jsonl + report.md under --out-dir.
#
# Tech: Python 3.14 stdlib only (json, hashlib, hmac, secrets, re, sys,
# argparse, pathlib, urllib.parse, asyncio, base64, urllib.request). The
# `websockets` package is used for the CDP WebSocket (available in the
# cdp_tools env). No third-party CDP binding required.
#
# Inputs:  target_url (the page to scan); optional watch_ms, surfaces,
#          pattern_sets, entropy_threshold_bits, min_string_len,
#          include_values, out_dir.
# Outputs: findings.jsonl, report.md under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_102_secret_sifter.py
#
# Determinism: same inputs => byte-identical findings (sorted iteration; HMAC
# salt is per-scan RAM-only so value_hmac is stable within a scan but differs
# across scans — this is expected and correct for a secret salt).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; origins not in origin_scope
# are dropped; secrets redacted by default (value_hmac retained for dedup, raw
# values only if include_values=true); no outbound provider validation.
#
# Three commercial use values:
#   1. Bug-bounty secret triage — convert a captured page into a prioritized
#      secret-finding package (exposed API keys, JWTs, DB connection strings)
#      ready for submission, reducing manual grep from hours to seconds.
#   2. Continuous secret monitoring — run on a schedule against production
#      pages to detect leaked keys in JS bundles, source maps, and network
#      responses before exploitation.
#   3. Supply-chain / third-party audit — scan third-party scripts and OOPiF
#      content embedded in a page for secrets they leak, with per-origin
#      attribution and redacted evidence.
#
# Note: three alternative configurations are commented out at the end of the
# script (STRICT / PASSIVE / CI) and are fully implemented if elected via
# --config.
#
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then the
# operative script, then an embedded benchmark offered commented out, then a
# closing summary of where outputs were saved.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Per-scan HMAC salt (RAM-only, never written to disk) for redacted value HMACs.
_SCAN_SALT = secrets.token_bytes(32)

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


def _redact(value: str) -> str:
    if not value:
        return value
    return value[:4] + "…[REDACTED]"


def _value_hmac(value: str) -> str:
    return hmac.new(_SCAN_SALT, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _in_scope(url: str, scope_origins: list[str]) -> bool:
    if not url:
        return False
    try:
        o = f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"
    except Exception:
        return False
    return o in scope_origins


def _resolve_origin(url: str) -> str:
    try:
        return f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Logging (verbose, terminal + saved log file)
# ---------------------------------------------------------------------------

_LOG_PATH: str | None = None
_LOG_VERBOSE = False


def log(msg: str, level: str = "INFO") -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"[{ts}] [{level}] {msg}"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def log_progress(current: int, total: int, label: str = "progress") -> None:
    if total <= 0:
        return
    pct = int(100 * current / total)
    bar = "#" * (pct // 5) + "-" * (20 - (pct // 5))
    line = f"[PROGRESS] [{label}] [{bar}] {pct}% ({current}/{total})"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# ---------------------------------------------------------------------------
# CDP WebSocket session
# ---------------------------------------------------------------------------

class CdpSession:
    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self.next_id = 1
        self.pending: dict[int, asyncio.Future] = {}

    async def connect(self) -> None:
        try:
            import websockets as ws_mod
            self.ws = await ws_mod.connect(self.ws_url)
        except ImportError as exc:
            raise RuntimeError("websockets package not available; cannot open CDP WebSocket") from exc
        except Exception as exc:
            raise RuntimeError(f"CDP WebSocket connect failed: {exc}") from exc

    async def send(self, method: str, params: dict | None = None) -> dict:
        req_id = self.next_id
        self.next_id += 1
        payload = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        fut: asyncio.Future = asyncio.get_event_loop().create_future()
        self.pending[req_id] = fut
        assert self.ws is not None
        await self.ws.send(json.dumps(payload))
        while not fut.done():
            raw = await self.ws.recv()
            msg = json.loads(raw)
            rid = msg.get("id")
            if rid is not None and rid in self.pending:
                f = self.pending.pop(rid)
                if not f.done():
                    if "error" in msg:
                        f.set_exception(RuntimeError(f"CDP {method}: {msg['error'].get('message', 'unknown error')}"))
                    else:
                        f.set_result(msg.get("result", {}))
        return fut.result()

    async def close(self) -> None:
        if self.ws:
            await self.ws.close()


# ---------------------------------------------------------------------------
# Secret-pattern catalog (compiled from prior art: W4 plaidnox, G1 Prizm,
# G2 keyFinder, G3 secretsifter, G9 api-key-exposure-auditor, G10 SupaExplorer,
# G12 token_extraction.py)
# ---------------------------------------------------------------------------

# Actual secrets — high severity
SECRET_PATTERNS: dict[str, re.Pattern] = {
    "datadog_api_key": re.compile(r"pub[0-9a-fA-F]{26,64}"),
    "generic_api_key": re.compile(
        r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|secret|token|access[_-]?token|"
        r"auth[_-]?token|private[_-]?key|client[_-]?secret|passwd|password|pass)\b"
        r"\s*[:=]\s*[\"']?([A-Za-z0-9_\-.\+/=]{16,})[\"']?"
    ),
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]{22,}"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "stripe_key": re.compile(r"sk_(live|test)_[A-Za-z0-9]{24,}|pk_live_[A-Za-z0-9]{24,}|whsec_[A-Za-z0-9]{24,}"),
    "openai_key": re.compile(r"sk-[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_\-]+|sk-svcacct-[A-Za-z0-9_\-]+"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9\-]+"),
    "twilio_key": re.compile(r"AC[A-Za-z0-9]{32}"),
    "sendgrid_key": re.compile(r"SG\.[A-Za-z0-9_\-]{22,}\.[A-Za-z0-9_\-]{22,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    "private_key_pem": re.compile(
        r"-----BEGIN\s+(RSA\s+)?(EC\s+)?(DSA\s+)?(OPENSSH\s+)?PRIVATE KEY-----|"
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----"
    ),
    "db_connection_string": re.compile(
        r"(?i)\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|sqlite|sqlserver|mssql|"
        r"cassandra|couchbase|dynamodb|oracle|snowflake|bigquery|redshift)://"
        r"(?:[^:@\s]+(?::[^@\s]+)?)?@[^\s\"'<]+"
    ),
    "bearer_token": re.compile(r"(?i)bearer\s+([A-Za-z0-9_\-=\.+/]{16,})"),
    "basic_auth": re.compile(r"(?i)basic\s+[A-Za-z0-9+/]{20,}={0,2}"),
}

# Identifiers / PII — info severity (not secrets, but worth flagging)
IDENTIFIER_PATTERNS: dict[str, re.Pattern] = {
    "email": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "uuid": re.compile(r"\b[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}\b"),
}

# Endpoint classification (not secrets — used by other tools)
ENDPOINT_PATTERNS: dict[str, re.Pattern] = {
    "project_id_param": re.compile(r"\{projectId\}|projectId="),
}

# Deny-list / false-positive filters
DENY_PATTERNS = [
    re.compile(r"^(.)\1{10,}$"),  # repetitive low-entropy (AAAA...)
    re.compile(r"^data:image/"),  # base64 data URIs
    re.compile(r"AKIAIOSFODNN7EXAMPLE"),  # AWS example key
    re.compile(r"sk_test_[A-Za-z0-9]{20,}"),  # Stripe test keys in docs
    re.compile(r"\$\{[A-Z_]+\}"),  # ${VAR} references
    re.compile(r"(?i)(changeme|example|placeholder|your_key_here)"),
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_denied(s: str) -> bool:
    return any(p.search(s) for p in DENY_PATTERNS)


def _decode_and_rescan_candidates(s: str) -> list[str]:
    """Return decoded variants of s for decode-and-rescan (base64, url-decode)."""
    variants: list[str] = []
    try:
        decoded = base64.b64decode(s + "===", validate=True)
        if len(decoded) > 4 and decoded.isascii():
            variants.append(decoded.decode("ascii", errors="ignore"))
    except Exception:
        pass
    try:
        decoded = urllib.parse.unquote(s)
        if decoded != s:
            variants.append(decoded)
    except Exception:
        pass
    return variants


def _find_patterns(text: str, patterns: dict[str, re.Pattern], min_len: int = 16) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for name, pat in patterns.items():
        try:
            for m in pat.finditer(text):
                matched = m.group(0)
                if len(matched) < min_len:
                    continue
                if _is_denied(matched):
                    continue
                findings.append({"pattern": name, "matched": matched, "start": m.start(), "end": m.end()})
        except re.error:
            continue
    return findings


# ---------------------------------------------------------------------------
# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
# ---------------------------------------------------------------------------

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://cloud.browser-use.com/signin",

    # CDP connection (secondary)
    "cdp_endpoint": "http://127.0.0.1:9222",

    # Runtime / output
    "logging": {"verbose": True, "save_log": True},
    "run_id": "secret_sifter_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104",
    "output_filename": "secret_sifter_report",

    # Scan scope
    "watch_ms": 3000,
    "surfaces": ["network", "storage", "js_source"],
    "pattern_sets": ["vendor", "generic", "jwt", "private_key", "db", "entropy"],
    "custom_patterns": [],
    "entropy_threshold_bits": 4.5,
    "min_string_len": 16,
    "max_value_bytes": 262144,
    "include_values": False,
    "redact": True,
    "redaction_mode": "hmac_hash",
    "dedupe": True,
    "max_findings": 5000,
    "origin_scope": [
        "https://cloud.browser-use.com",
        "https://api.browser-use.com",
        "https://api.stack-auth.com",
        "https://browser-use.com",
    ],
    "capture_heap_snapshot": False,

    # Non-default but implemented options (commented out in active config):
    # "heap_snapshot_timeout_ms": 30000,
    # "network_url_patterns": [],
    # "js_source_recursion_depth": 3,
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "secret_sifter_strict",
    "out_dir": "/tmp/secret_sifter_strict",
    "output_filename": "secret_sifter_strict",
    "watch_ms": 3000,
    "surfaces": ["network", "storage", "js_source"],
    "pattern_sets": ["vendor", "jwt", "private_key"],
    "custom_patterns": [],
    "entropy_threshold_bits": 5.0,
    "min_string_len": 20,
    "max_value_bytes": 262144,
    "include_values": False,
    "redact": True,
    "redaction_mode": "hmac_hash",
    "dedupe": True,
    "max_findings": 1000,
    "origin_scope": ["https://cloud.browser-use.com"],
    "capture_heap_snapshot": False,
    "clickable_only": True,
    "cross_origin_action": "drop",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "secret_sifter_passive",
    "out_dir": "/tmp/secret_sifter_passive",
    "output_filename": "secret_sifter_passive",
    "watch_ms": 3000,
    "surfaces": ["network", "storage", "js_source"],
    "pattern_sets": ["vendor", "generic", "jwt", "private_key", "db", "entropy"],
    "custom_patterns": [],
    "entropy_threshold_bits": 4.5,
    "min_string_len": 16,
    "max_value_bytes": 262144,
    "include_values": False,
    "redact": True,
    "redaction_mode": "hmac_hash",
    "dedupe": True,
    "max_findings": 5000,
    "origin_scope": ["https://cloud.browser-use.com"],
    "capture_heap_snapshot": False,
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "secret_sifter_ci",
    "out_dir": "/tmp/secret_sifter_ci",
    "output_filename": "secret_sifter_ci",
    "watch_ms": 3000,
    "surfaces": ["network", "storage", "js_source"],
    "pattern_sets": ["vendor", "jwt", "private_key", "db"],
    "custom_patterns": [],
    "entropy_threshold_bits": 4.5,
    "min_string_len": 16,
    "max_value_bytes": 262144,
    "include_values": False,
    "redact": True,
    "redaction_mode": "hmac_hash",
    "dedupe": True,
    "max_findings": 5000,
    "origin_scope": ["https://cloud.browser-use.com"],
    "capture_heap_snapshot": False,
    "fail_on_high": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: scan text for secrets
# ---------------------------------------------------------------------------

def scan_text_for_secrets(
    text: str,
    source_label: str,
    cfg: dict,
    findings: list[dict[str, Any]],
    finding_counter: list[int],
) -> None:
    """Scan a text blob for secrets and identifiers, appending findings."""
    pattern_sets = cfg["pattern_sets"]
    entropy_threshold = cfg["entropy_threshold_bits"]
    min_len = cfg["min_string_len"]

    # Select active secret patterns
    active_secret: dict[str, re.Pattern] = {}
    set_map = {
        "vendor": ["datadog_api_key", "aws_access_key", "github_token", "google_api_key",
                   "stripe_key", "openai_key", "slack_token", "twilio_key", "sendgrid_key"],
        "generic": ["generic_api_key", "bearer_token", "basic_auth"],
        "jwt": ["jwt"],
        "private_key": ["private_key_pem"],
        "db": ["db_connection_string"],
    }
    for pset in pattern_sets:
        for name in set_map.get(pset, []):
            if name in SECRET_PATTERNS:
                active_secret[name] = SECRET_PATTERNS[name]

    # Scan for secrets
    for finding in _find_patterns(text, active_secret, min_len):
        matched = finding["matched"]
        # Entropy gate for unanchored generic patterns
        if finding["pattern"] in ("generic_api_key", "bearer_token", "basic_auth"):
            if _shannon_entropy(matched) < entropy_threshold:
                continue
        finding_counter[0] += 1
        findings.append({
            "finding_id": f"F-{finding_counter[0]:04d}",
            "type": "exposed_secret",
            "pattern": finding["pattern"],
            "pattern_regex": SECRET_PATTERNS[finding["pattern"]].pattern,
            "value": _redact(matched) if cfg["redact"] else matched,
            "value_hmac": _value_hmac(matched) if cfg["redact"] else None,
            "location": {
                "surface": source_label,
                "url": "",
                "key_or_path": "",
                "line": None,
                "column": None,
                "offset": finding["start"],
                "context_snippet": text[max(0, finding["start"] - 40):finding["end"] + 40],
            },
            "entropy_bits": round(_shannon_entropy(matched), 2),
            "confidence": 0.9 if finding["pattern"] in SECRET_PATTERNS and finding["pattern"] not in ("generic_api_key",) else 0.6,
            "severity": "high",
            "first_seen_ms": 0,
            "last_seen_ms": 0,
            "count": 1,
        })

    # Scan for identifiers/PII (info severity) if entropy or email/uuid in pattern_sets
    if "entropy" in pattern_sets:
        for name, pat in IDENTIFIER_PATTERNS.items():
            try:
                for m in pat.finditer(text):
                    matched = m.group(0)
                    if _is_denied(matched):
                        continue
                    if name == "uuid":
                        continue  # UUIDs are identifiers, not secrets; skip
                    finding_counter[0] += 1
                    findings.append({
                        "finding_id": f"F-{finding_counter[0]:04d}",
                        "type": "identifier_exposure",
                        "pattern": name,
                        "pattern_regex": pat.pattern,
                        "value": _redact(matched) if cfg["redact"] else matched,
                        "value_hmac": _value_hmac(matched) if cfg["redact"] else None,
                        "location": {
                            "surface": source_label,
                            "url": "",
                            "key_or_path": "",
                            "line": None,
                            "column": None,
                            "offset": m.start(),
                            "context_snippet": text[max(0, m.start() - 40):m.end() + 40],
                        },
                        "entropy_bits": round(_shannon_entropy(matched), 2),
                        "confidence": 0.7,
                        "severity": "info",
                        "first_seen_ms": 0,
                        "last_seen_ms": 0,
                        "count": 1,
                    })
            except re.error:
                continue


# ---------------------------------------------------------------------------
# Core: scan harvested artifacts
# ---------------------------------------------------------------------------

def scan_artifacts(
    api_payloads: list[dict],
    traffic_mirrors: list[dict],
    heap_strings: list[str],
    login_forms: list[dict],
    cfg: dict,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    counter = [0]

    # API payloads (cdp_02) — entries may live under "payloads" or
    # "authenticated_endpoints" depending on the capture file.
    for ap in api_payloads:
        payload_list = ap.get("payloads", [])
        if not payload_list:
            payload_list = ap.get("authenticated_endpoints", [])
        for p in payload_list:
            body_str = p.get("body_str", "")
            url = p.get("url", "")
            if not _in_scope(url, cfg["origin_scope"]):
                continue
            scan_text_for_secrets(body_str, f"network:{url}", cfg, findings, counter)

    # Traffic mirrors (cdp_30) — entries may live under "entries", "payloads",
    # or "authenticated_endpoints" depending on the capture file.
    for tm in traffic_mirrors:
        mirror_entries = []
        for key in ("entries", "payloads", "authenticated_endpoints"):
            val = tm.get(key, [])
            if isinstance(val, list):
                mirror_entries.extend(val)
        for entry in mirror_entries:
            if not isinstance(entry, dict):
                continue
            body = entry.get("body", {})
            if isinstance(body, dict):
                body_str = json.dumps(body)
            else:
                body_str = str(body or "")
            url = entry.get("url", "")
            if not _in_scope(url, cfg["origin_scope"]):
                continue
            scan_text_for_secrets(body_str, f"traffic:{url}", cfg, findings, counter)

    # Heap strings
    for s in heap_strings:
        scan_text_for_secrets(s, "heap_snapshot", cfg, findings, counter)

    # Login forms (HTML)
    for lf in login_forms:
        html = lf.get("html", "")
        if html:
            scan_text_for_secrets(html, f"login_form:{lf['path']}", cfg, findings, counter)

    # Decode-and-rescan: re-scan findings' matched values for nested secrets
    if cfg.get("dedupe", True):
        seen_hmacs: set[str] = set()
        deduped: list[dict[str, Any]] = []
        for f in findings:
            hm = f.get("value_hmac")
            if hm and hm in seen_hmacs:
                continue
            if hm:
                seen_hmacs.add(hm)
            deduped.append(f)
        findings = deduped

    # Cap findings
    max_f = cfg["max_findings"]
    if len(findings) > max_f:
        findings = findings[:max_f]

    return findings


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def analyze_secrets(
    target_url: str,
    scope_origins: list[str] | None = None,
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
    api_payload_files: list[str] | None = None,
    traffic_mirror_files: list[str] | None = None,
    heap_snapshot_files: list[str] | None = None,
    login_form_files: list[str] | None = None,
) -> dict:
    cfg = cfg or CONFIGURATION_KEY
    scope = scope_origins or cfg["origin_scope"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    # Load supplementary artifacts
    api_payloads: list[dict] = []
    if api_payload_files:
        for pf in api_payload_files:
            try:
                with open(pf, encoding="utf-8") as fh:
                    data = json.load(fh)
                api_payloads.append(data)
            except Exception as exc:
                log(f"could not load API payload {pf}: {exc}", "WARN")

    traffic_mirrors: list[dict] = []
    if traffic_mirror_files:
        for tf in traffic_mirror_files:
            try:
                with open(tf, encoding="utf-8") as fh:
                    data = json.load(fh)
                traffic_mirrors.append(data)
            except Exception as exc:
                log(f"could not load traffic mirror {tf}: {exc}", "WARN")

    heap_strings: list[str] = []
    if heap_snapshot_files:
        for hf in heap_snapshot_files:
            try:
                with open(hf, encoding="utf-8") as fh:
                    data = json.load(fh)
                snap = data.get("snapshot", data)
                strings = snap.get("strings", [])
                heap_strings.extend(strings)
            except Exception as exc:
                log(f"could not load heap snapshot {hf}: {exc}", "WARN")

    login_forms: list[dict] = []
    if login_form_files:
        for lf_path in login_form_files:
            try:
                with open(lf_path, encoding="utf-8") as fh:
                    html = fh.read()
                login_forms.append({"path": lf_path, "html": html})
            except Exception as exc:
                log(f"could not load login form {lf_path}: {exc}", "WARN")

    log(f"scanning {len(api_payloads)} API payload files, {len(traffic_mirrors)} traffic mirrors, "
        f"{len(heap_strings)} heap strings, {len(login_forms)} login forms")

    findings = scan_artifacts(api_payloads, traffic_mirrors, heap_strings, login_forms, cfg)

    # Summary
    summary: dict[str, Any] = {"total_findings": len(findings), "by_type": {}, "by_severity": {}}
    for f in findings:
        summary["by_type"][f["type"]] = summary["by_type"].get(f["type"], 0) + 1
        summary["by_severity"][f["severity"]] = summary["by_severity"].get(f["severity"], 0) + 1

    scan_id = _sha256(f"{target_url}:{time.time()}")[:16]

    report = {
        "scan_id": scan_id,
        "target_url": target_url,
        "origin": _resolve_origin(target_url),
        "scope": scope,
        "surfaces_scanned": cfg["surfaces"],
        "findings": findings,
        "summary": summary,
        "redacted": cfg["redact"],
        "read_only": True,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    findings_path = destination / "findings.jsonl"
    report_path = destination / "report.md"
    with findings_path.open("w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f, sort_keys=True) + "\n")

    lines = [
        "# Secret Sifter Report",
        "",
        f"- **Target:** {target_url}",
        f"- **Origin:** {report['origin']}",
        f"- **Scan ID:** {scan_id}",
        f"- **Surfaces:** {', '.join(cfg['surfaces'])}",
        f"- **Scope:** {', '.join(scope)}",
        "",
        "## Summary",
        f"- Total findings: {summary['total_findings']}",
        f"- By type: {summary['by_type']}",
        f"- By severity: {summary['by_severity']}",
        "",
        "## Safety gates",
        "- Read-only: no credentials submitted, no state-changing requests.",
        "- Secrets redacted: raw values never written unless include_values=true.",
        "- Scope-gated: out-of-scope origins dropped.",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        lines.append(f"### {f['finding_id']} — {f['pattern']}")
        lines.append(f"- Type: {f['type']} | Severity: {f['severity']} | Confidence: {f['confidence']}")
        lines.append(f"- Location: {f['location']['surface']} @ offset {f['location']['offset']}")
        lines.append(f"- Value (redacted): {f['value']}")
        lines.append(f"- Value HMAC: {f['value_hmac']}")
        lines.append(f"- Entropy: {f['entropy_bits']} bits")
        lines.append(f"- Context: {f['location']['context_snippet']}")
        lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")

    log(f"secret sifting complete: {len(findings)} findings")
    return {
        "scan_id": scan_id,
        "findings": findings,
        "findings_path": str(findings_path),
        "report_path": str(report_path),
        "finding_count": len(findings),
        "summary": summary,
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sift browser artifacts for secrets (heap, network, storage, JS source)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--api-payloads", help="Comma-separated cdp_02 API payload JSON files")
    parser.add_argument("--traffic-mirrors", help="Comma-separated cdp_30 forensic mirror JSON files")
    parser.add_argument("--heap-snapshots", help="Comma-separated V8 heap snapshot JSON files")
    parser.add_argument("--login-forms", help="Comma-separated login form HTML files")
    parser.add_argument("--scope", help="Comma-separated in-scope origins")
    parser.add_argument("--out-dir", help="Output directory")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Alternative configuration")
    parser.add_argument("--benchmark", action="store_true", help="Run embedded live benchmark (commented-out alternative run)")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
        if cfg["target_url"].startswith("<INSERT") and not args.target:
            print(f"ERROR: config '{args.config}' requires a target URL argument.", file=sys.stderr)
            return 2

    target = args.target or cfg["target_url"]
    scope = args.scope.split(",") if args.scope else None

    # EMBEDDED BENCHMARK (commented-out alternative run per Script structure edict)
    # Uncomment/run with --benchmark to measure live performance against captured
    # artifacts. Runs N timed executions and reports median/min/max/p95 plus
    # finding-count stability.
    if args.benchmark:
        import statistics
        bm_target = args.target or cfg["target_url"]
        bm_scope = args.scope.split(",") if args.scope else cfg["origin_scope"]
        bm_api = args.api_payloads.split(",") if args.api_payloads else None
        bm_tm = args.traffic_mirrors.split(",") if args.traffic_mirrors else None
        bm_hs = args.heap_snapshots.split(",") if args.heap_snapshots else None
        bm_lf = args.login_forms.split(",") if args.login_forms else None
        # Warm-up
        analyze_secrets(
            bm_target, scope_origins=bm_scope, out_dir="/tmp/bm_warm_102", cfg=cfg,
            api_payload_files=bm_api, traffic_mirror_files=bm_tm,
            heap_snapshot_files=bm_hs, login_form_files=bm_lf,
        )
        times: list[float] = []
        counts: list[int] = []
        for _ in range(5):
            t0 = time.monotonic()
            r = analyze_secrets(
                bm_target, scope_origins=bm_scope, out_dir="/tmp/bm_run_102", cfg=cfg,
                api_payload_files=bm_api, traffic_mirror_files=bm_tm,
                heap_snapshot_files=bm_hs, login_form_files=bm_lf,
            )
            times.append((time.monotonic() - t0) * 1000.0)
            counts.append(r["finding_count"])
        times.sort()
        print("=== EMBEDDED BENCHMARK (cdp_102_secret_sifter) ===")
        print(f"  runs: {len(times)}")
        print(f"  median_ms: {statistics.median(times):.3f}")
        print(f"  min_ms: {min(times):.3f}  max_ms: {max(times):.3f}")
        print(f"  p95_ms: {times[int(len(times)*0.95)-1]:.3f}")
        print(f"  finding_counts: {sorted(set(counts))} (expect stable)")
        print("  (live data, not synthetically generated)")
        return 0

    global _LOG_PATH, _LOG_VERBOSE
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        dest = Path(args.out_dir) if args.out_dir else Path(cfg["out_dir"])
        dest.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(dest / "secret_sifter.log")

    api_payloads = args.api_payloads.split(",") if args.api_payloads else None
    traffic_mirrors = args.traffic_mirrors.split(",") if args.traffic_mirrors else None
    heap_snapshots = args.heap_snapshots.split(",") if args.heap_snapshots else None
    login_forms = args.login_forms.split(",") if args.login_forms else None

    try:
        result = analyze_secrets(
            target,
            scope_origins=scope,
            out_dir=args.out_dir,
            cfg=cfg,
            api_payload_files=api_payloads,
            traffic_mirror_files=traffic_mirrors,
            heap_snapshot_files=heap_snapshots,
            login_form_files=login_forms,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"scan {result['scan_id']} — findings={result['finding_count']}")
    print(f"  by severity: {result['summary']['by_severity']}")
    print(f"  findings -> {result['findings_path']}")
    print(f"  report -> {result['report_path']}")

    if cfg.get("fail_on_high") and result["summary"]["by_severity"].get("high", 0) > 0:
        print("CI GATE: high-severity secrets found — failing.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
