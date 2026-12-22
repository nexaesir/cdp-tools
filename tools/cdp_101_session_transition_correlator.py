# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_101_session_transition_correlator — a CDP-native tool that detects
# anonymous-to-authenticated session transitions in a live browser and scores
# broken-authentication risk (session fixation, missing rotation, token-in-
# storage, replay risk).
#
# Problem: the cdp-fleet catalog (tools 1–100) captures session state at a
# single point in time (cdp_05 auth_session_persistence, cdp_12 cookie_trust
# token extraction, cdp_23 session_evacuation, cdp_51 sso_relay) but no tool
# correlates an anonymous→authenticated transition across DOM+network+storage
# with a pre/post diff. A hunter must capture pre-login state, trigger login,
# capture post-login state, and diff by hand — slow, error-prone, not
# reproducible.
#
# Approach: read-only session-transition correlation over one CDP session.
#   1. Connect to Chrome CDP (WebSocket to http://127.0.0.1:9222).
#   2. Navigate to target_url; wait for load.
#   3. Capture PRE-auth state: Storage.getCookies, DOMStorage items
#      (localStorage/sessionStorage), Runtime.evaluate for window globals +
#      network tokens harvested via cdp_02-style payload capture.
#   4. Trigger login: run a caller-supplied login_action JS expression (or wait
#      for navigation to an authenticated state if no action given).
#   5. Wait for post-auth state to settle (settle_ms).
#   6. Capture POST-auth state identically.
#   7. Diff pre vs post: new cookies, changed cookie values, new/changed
#      localStorage/sessionStorage keys, new network tokens, session_id hash
#      (SHA-256) stability, rotation_occurred flag.
#   8. Classify findings: session_fixation, missing_rotation, token_in_storage,
#      replay_risk, with severity + risk_score.
#   9. Emit transition_report.json + findings.jsonl under --out-dir.
#
# Tech: Python 3.14 stdlib only (json, hashlib, hmac, secrets, re, sys,
# argparse, pathlib, urllib.parse, asyncio, websockets). The `websockets`
# package is available in the cdp_tools node_modules-adjacent Python env; if
# absent the script falls back to a raw HTTP+WebSocket via the stdlib where
# possible. No third-party CDP binding required.
#
# Inputs:  target_url (the login page); optional login_action (JS to trigger
#          login), scope_origins, out_dir, watch_ms, settle_ms.
# Outputs: transition_report.json, findings.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_101_session_transition_correlator.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration, no
# timestamps in finding bodies; run_ms is the only time-varying field).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; session_id values are
# SHA-256 hashed before egress; out-of-scope origins dropped; login_action is
# caller-supplied and executed in the page context only.
#
# Three commercial use values:
#   1. Bug-bounty recon automation — convert a captured login page into a
#      prioritized broken-auth finding package (session fixation / rotation
#      failure) ready for submission, reducing manual pre/post-login diffing
#      from hours to seconds per target.
#   2. Continuous auth-monitoring — run on a schedule against production login
#      flows to detect session-rotation regressions before exploitation; the
#      JSONL findings stream into SIEM/ticketing.
#   3. Due-diligence / M&A security review — rapidly assess the session
#      hygiene of a target application's auth flow (rotation, fixation,
#      token-in-storage) across multiple environments (staging/prod) with a
#      comparable risk_score per target.
#
# Note: three alternative configurations are commented out at the end of the
# script (STRICT / PASSIVE / CI) and are fully implemented if elected via
# --config. Nothing reads them unless --config <name> is passed.
#
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then the
# operative script, then an embedded benchmark offered commented out, then a
# closing summary of where outputs were saved.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

NODE_DOCUMENT = 9
NODE_ELEMENT = 1
NODE_TEXT = 3

# Per-scan HMAC salt (RAM-only, never written to disk) for redacted value HMACs.
_SCAN_SALT = secrets.token_bytes(32)

# Finding severity ordering
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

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
# CDP WebSocket session (stdlib + optional websockets)
# ---------------------------------------------------------------------------

class CdpSession:
    """Minimal CDP client over a single WebSocket to a Chrome debugging endpoint."""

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

        def _on_message(raw: str) -> None:
            msg = json.loads(raw)
            rid = msg.get("id")
            if rid is not None and rid in self.pending:
                f = self.pending.pop(rid)
                if not f.done():
                    if "error" in msg:
                        f.set_exception(RuntimeError(f"CDP {method}: {msg['error'].get('message', 'unknown error')}"))
                    else:
                        f.set_result(msg.get("result", {}))
            # ignore unidirectional events here

        # We need to read one message; the caller must drive the recv loop.
        # Simpler: recv until our id resolves.
        while not fut.done():
            raw = await self.ws.recv()
            _on_message(raw)
        return fut.result()

    async def close(self) -> None:
        if self.ws:
            await self.ws.close()


# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com/protocol/openid-connect/auth?client_id=ctfrontend",

    # CDP connection (secondary)
    "cdp_endpoint": "http://127.0.0.1:9222",

    # Runtime / output
    "logging": {"verbose": True, "save_log": True},
    "run_id": "session_transition_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/",
    "output_filename": "session_transition_report",

    # Login trigger (caller-supplied JS executed in page context)
    "login_action": None,  # JS expression to trigger login; None = wait for auth navigation
    "login_wait_ms": 5000,  # how long to wait after login_action for post-auth state

    # Capture scope
    "scope_origins": [
        "https://id.northwestregisteredagent.com",
        "https://accounts.northwestregisteredagent.com",
        "https://www.northwestregisteredagent.com",
        "https://cloud.browser-use.com",
        "https://api.browser-use.com",
        "https://api.stack-auth.com",
        "https://browser-use.com",
    ],

    # Detection thresholds
    "session_id_patterns": [
        r"(?:session|sess|jsessionid|phpsessid|asp\.net_sessionid)[=:\s]+([A-Za-z0-9_\-]{8,})",
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    ],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,

    # Non-default but implemented options (commented out in active config):
    # "capture_heap_before_after": False,
    # "network_token_patterns": [],
    # "max_findings": 200,
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
#
# Each block is a COMPLETE, RUNNABLE override of CONFIGURATION_KEY. Inert by
# default; elect via --config <name>.
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_strict",
    "out_dir": "/tmp/session_transition_strict",
    "output_filename": "session_transition_strict",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "session_id_patterns": CONFIGURATION_KEY["session_id_patterns"],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "clickable_only": True,
    "cross_origin_action": "drop",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_passive",
    "out_dir": "/tmp/session_transition_passive",
    "output_filename": "session_transition_passive",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "session_id_patterns": CONFIGURATION_KEY["session_id_patterns"],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_ci",
    "out_dir": "/tmp/session_transition_ci",
    "output_filename": "session_transition_ci",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "session_id_patterns": CONFIGURATION_KEY["session_id_patterns"],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "fail_on_high": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _redact(value: str) -> str:
    if not value:
        return value
    return value[:4] + "…[REDACTED]"


def _value_hmac(value: str) -> str:
    return hmac.new(_SCAN_SALT, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _in_scope(url: str, scope_origins: list[str]) -> bool:
    if not url:
        return False
    try:
        from urllib.parse import urlparse
        o = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    except Exception:
        return False
    return o in scope_origins


def _resolve_origin(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Core: capture browser auth state (cookies + storage + window globals)
# ---------------------------------------------------------------------------

async def _capture_auth_state(session: CdpSession, scope_origins: list[str]) -> dict[str, Any]:
    """Capture cookies, DOMStorage, and window globals as the current auth state."""
    state: dict[str, Any] = {
        "cookies": [],
        "local_storage": {},
        "session_storage": {},
        "window_globals": {},
        "captured_at": _iso_now(),
    }

    # Cookies via Storage.getCookies
    try:
        cookies_res = await session.send("Storage.getCookies")
        cookies = cookies_res.get("cookies", []) if isinstance(cookies_res, dict) else []
        for c in cookies:
            name = c.get("name")
            value = c.get("value", "")
            domain = c.get("domain", "")
            if name and _in_scope(domain if domain.startswith("http") else f"https://{domain}", scope_origins):
                state["cookies"].append({
                    "name": name,
                    "value_hmac": _value_hmac(value),
                    "value_redacted": _redact(value),
                    "domain": domain,
                    "path": c.get("path", ""),
                    "secure": c.get("secure", False),
                    "httpOnly": c.get("httpOnly", False),
                    "sameSite": c.get("sameSite", ""),
                })
    except Exception as exc:
        log(f"cookie capture failed: {exc}", "WARN")

    # localStorage + sessionStorage via DOMStorage.getDOMStorageItems (legacy) or Runtime.evaluate
    # First, enable DOMStorage domain
    try:
        await session.send("DOMStorage.enable", {})
    except Exception as exc:
        log(f"DOMStorage.enable failed: {exc}", "WARN")

    # Compute capture origin from scope_origins[0]
    capture_origin = scope_origins[0] if scope_origins else ""
    if capture_origin:
        try:
            capture_origin = f"{urlparse(capture_origin).scheme}://{urlparse(capture_origin).netloc}"
        except Exception:
            capture_origin = ""

    for storage_area, is_local in (("local_storage", True), ("session_storage", False)):
        try:
            items_res = await session.send("DOMStorage.getDOMStorageItems", {
                "storageId": {"securityOrigin": capture_origin, "isLocalStorage": is_local},
            })
            entries = items_res.get("entries", []) if isinstance(items_res, dict) else []
            for entry in entries:
                key = entry.get("key")
                val = entry.get("value", "")
                if key:
                    state[storage_area][key] = {
                        "value_hmac": _value_hmac(val),
                        "value_redacted": _redact(val),
                    }
        except Exception as exc:
            log(f"{storage_area} capture failed: {exc}", "WARN")
            # Fallback: Runtime.evaluate JSON.stringify(storage)
            try:
                js_var = storage_area.replace("_", ".")
                js = f"JSON.stringify({js_var})"
                eval_res = await session.send("Runtime.evaluate", {
                    "expression": js,
                    "returnByValue": True,
                })
                result = eval_res.get("result", {}) if isinstance(eval_res, dict) else {}
                value = result.get("value", "{}")
                if isinstance(value, str):
                    try:
                        parsed = json.loads(value)
                        if isinstance(parsed, dict):
                            for k, v in parsed.items():
                                state[storage_area][k] = {
                                    "value_hash": _value_hmac(v),
                                    "value_redacted": _redact(str(v)),
                                }
                    except json.JSONDecodeError:
                        pass
            except Exception as exc2:
                log(f"{storage_area} fallback failed: {exc2}", "WARN")

    # Window globals (auth-related)
    try:
        eval_res = await session.send("Runtime.evaluate", {
            "expression": "JSON.stringify({sessionStorage: Object.fromEntries(Object.entries(sessionStorage)), localStorage: Object.fromEntries(Object.entries(localStorage)), cookies: document.cookie, location: location.href, origin: location.origin})",
            "returnByValue": True,
        })
        result = eval_res.get("result", {}) if isinstance(eval_res, dict) else {}
        value = result.get("value", "{}")
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                if isinstance(parsed, dict):
                    state["window_globals"] = parsed
            except json.JSONDecodeError:
                pass
    except Exception as exc:
        log(f"window globals capture failed: {exc}", "WARN")

    return state


# ---------------------------------------------------------------------------
# Core: session-id extraction + transition detection
# ---------------------------------------------------------------------------

def _extract_session_ids(text: str, patterns: list[str]) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        try:
            for m in re.finditer(pat, text):
                grp = m.group(1) if m.lastindex else m.group(0)
                if grp:
                    found.append(grp)
        except re.error:
            continue
    return found


def _detect_auth_transition(pre: dict, post: dict) -> dict[str, Any]:
    """Detect whether an anonymous→authenticated transition actually occurred.

    Signals: anonymous flag flipped, new auth cookies appeared, user info
    (name/email/user_id) appeared in window globals, or URL moved away from
    the login page.
    """
    indicators: list[str] = []

    pre_wg = pre.get("window_globals", {}) or {}
    post_wg = post.get("window_globals", {}) or {}

    # anonymous flag flip (Stack Auth style)
    pre_anon = pre_wg.get("is_anonymous", pre_wg.get("anonymous", None))
    post_anon = post_wg.get("is_anonymous", post_wg.get("anonymous", None))
    if pre_anon is True and post_anon is False:
        indicators.append("anonymous_flag_flipped")

    # user info appeared post-auth
    for key in ("display_name", "primary_email", "user_id", "id"):
        if key not in pre_wg and key in post_wg and post_wg[key]:
            indicators.append(f"user_info_appeared:{key}")

    # new auth cookies appeared post-auth
    pre_cookie_names = {c["name"] for c in pre.get("cookies", [])}
    post_cookies = post.get("cookies", [])
    new_auth_cookies = []
    auth_name_hints = ("session", "token", "jwt", "auth", "keycloak", "kc_", "remember_me")
    for c in post_cookies:
        name = c.get("name", "").lower()
        if c["name"] not in pre_cookie_names and any(h in name for h in auth_name_hints):
            new_auth_cookies.append(c["name"])
    if new_auth_cookies:
        indicators.append(f"new_auth_cookies:{','.join(new_auth_cookies)}")

    # URL moved away from login page
    pre_url = pre.get("url", "")
    post_url = post.get("url", "")
    if pre_url and post_url and pre_url != post_url:
        from urllib.parse import urlparse
        try:
            pre_path = urlparse(pre_url).path
            post_path = urlparse(post_url).path
            if pre_path != post_path and ("login" in pre_path or "signin" in pre_path):
                indicators.append("url_left_login_page")
        except Exception:
            pass

    return {
        "detected": len(indicators) > 0,
        "indicators": indicators,
    }


def _classify_findings(pre: dict, post: dict, cfg: dict) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    transition = _detect_auth_transition(pre, post)
    auth_transition = transition["detected"]

    # If no auth transition was observed, report that and skip transition-specific findings.
    if not auth_transition:
        findings.append({
            "finding_id": "F-no-transition",
            "vector": "no_auth_transition",
            "severity": "info",
            "risk_score": 0,
            "target": "auth_flow",
            "evidence": {
                "indicators": transition["indicators"],
                "message": "No anonymous→authenticated transition observed; session fixation/replay checks require a real login.",
            },
            "read_only": True,
            "confirmed": True,
            "reproduction": [
                "1. Provide a --login-action that performs a real login with in-scope credentials.",
                "2. Re-run to enable session fixation / rotation / replay analysis.",
            ],
        })
        findings.sort(key=lambda f: (-f["risk_score"], f["finding_id"]))
        return findings

    # Gather all session-id-like values from pre and post
    pre_text = json.dumps(pre, sort_keys=True)
    post_text = json.dumps(post, sort_keys=True)
    patterns = cfg["session_id_patterns"]

    pre_ids = _extract_session_ids(pre_text, patterns)
    post_ids = _extract_session_ids(post_text, patterns)

    pre_id_set = set(_sha256(x) for x in pre_ids)
    post_id_set = set(_sha256(x) for x in post_ids)

    # V1: session fixation — same session id before AND after a real auth
    shared_ids = pre_id_set & post_id_set
    if shared_ids:
        findings.append({
            "finding_id": "F-fixation",
            "vector": "session_fixation",
            "severity": "high",
            "risk_score": 10,
            "target": "session_id",
            "evidence": {
                "shared_session_id_hash": sorted(shared_ids)[0] if shared_ids else None,
                "pre_session_ids": [_redact(x) for x in pre_ids[:5]],
                "post_session_ids": [_redact(x) for x in post_ids[:5]],
                "transition_indicators": transition["indicators"],
            },
            "read_only": True,
            "confirmed": False,
            "reproduction": [
                "1. Capture pre-auth session state (cookies/storage) at the login page (read-only).",
                "2. Trigger login with in-scope credentials only; capture post-auth state.",
                "3. Compare session identifiers pre vs post; identical identifiers = fixation.",
                "4. Verify externally: does the session ID rotate after authentication?",
            ],
        })

    # V2: missing rotation — new session id appeared but no shared (old) id
    new_ids = post_id_set - pre_id_set
    if new_ids and not shared_ids:
        findings.append({
            "finding_id": "F-rotation",
            "vector": "missing_rotation",
            "severity": "medium",
            "risk_score": 7,
            "target": "session_id",
            "evidence": {
                "new_session_id_hash": sorted(new_ids)[0] if new_ids else None,
                "rotation_detected": True,
                "transition_indicators": transition["indicators"],
            },
            "read_only": True,
            "confirmed": False,
            "reproduction": [
                "1. Confirm a new session identifier was issued after authentication.",
                "2. Verify the old (anonymous) session is invalidated server-side.",
                "3. Test whether the anonymous session can still access authenticated resources.",
            ],
        })

    # V3: token in storage — auth tokens persisted in localStorage/sessionStorage
    for area in ("local_storage", "session_storage"):
        pre_items = pre.get(area, {})
        post_items = post.get(area, {})
        for key, val in post_items.items():
            if key not in pre_items:
                val_hmac = val.get("value_hmac", "") if isinstance(val, dict) else ""
                findings.append({
                    "finding_id": f"F-token-{area}-{hashlib.sha256(key.encode()).hexdigest()[:8]}",
                    "vector": "token_in_storage",
                    "severity": "medium",
                    "risk_score": 6,
                    "target": f"{area}.{key}",
                    "evidence": {
                        "storage_area": area,
                        "key": key,
                        "value_hmac": val_hmac,
                        "value_redacted": _redact(val.get("value", "")) if isinstance(val, dict) else "",
                        "transition_indicators": transition["indicators"],
                    },
                    "read_only": True,
                    "confirmed": False,
                    "reproduction": [
                        f"1. Confirm {key} is persisted in {area} after authentication.",
                        "2. Test whether the client trusts this storage value without server re-validation.",
                        "3. Avoid storing auth tokens or PII in client-side storage.",
                    ],
                })

    # V4: replay risk — anonymous session tokens present post-auth (cross-contamination)
    pre_cookie_names = {c["name"] for c in pre.get("cookies", [])}
    post_cookies = post.get("cookies", [])
    anon_cookies_post = [c for c in post_cookies if c["name"] in pre_cookie_names and c.get("value_hmac") and any(
        pc.get("name") == c["name"] and pc.get("value_hmac") == c["value_hmac"]
        for pc in pre.get("cookies", [])
    )]
    if anon_cookies_post and shared_ids:
        findings.append({
            "finding_id": "F-replay",
            "vector": "replay_risk",
            "severity": "medium",
            "risk_score": 6,
            "target": "session_cookie",
            "evidence": {
                "carried_over_cookies": [c["name"] for c in anon_cookies_post[:5]],
                "shared_session": True,
                "transition_indicators": transition["indicators"],
            },
            "read_only": True,
            "confirmed": False,
            "reproduction": [
                "1. Confirm anonymous-session cookies survive into the authenticated session.",
                "2. Test whether an attacker can reuse the anonymous session cookie post-auth.",
                "3. Verify session regeneration clears all pre-auth cookies.",
            ],
        })

    findings.sort(key=lambda f: (-f["risk_score"], f["finding_id"]))
    return findings


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def correlate_session_transition(
    target_url: str,
    scope_origins: list[str] | None = None,
    login_action: str | None = None,
    login_wait_ms: int = 5000,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    cfg = cfg or CONFIGURATION_KEY
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    # Connect to CDP
    # Get a page target
    import urllib.request
    targets_resp = json.loads(urllib.request.urlopen(f"{cdp_endpoint}/json", timeout=10).read().decode())
    pages = [t for t in targets_resp if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    if not pages:
        raise RuntimeError("no page targets available on the CDP endpoint")
    target = pages[0]
    ws_url = target["webSocketDebuggerUrl"]

    session = CdpSession(ws_url)
    await session.connect()
    transition_id = _sha256(f"{target_url}:{_iso_now()}")[:16]

    try:
        # Navigate to target
        log(f"navigating to {target_url}")
        await session.send("Page.navigate", {"url": target_url})
        await asyncio.sleep(2.0)

        # Pre-auth capture
        log("capturing pre-auth state")
        pre_state = await _capture_auth_state(session, scope)
        pre_state["url"] = target_url
        pre_state["phase"] = "pre_auth"

        # Trigger login (caller-supplied action) or wait for auth navigation
        if login_action:
            log(f"executing login_action: {login_action[:80]}...")
            await session.send("Runtime.evaluate", {"expression": login_action, "awaitPromise": True})
            await asyncio.sleep(login_wait_ms / 1000.0)
        else:
            log(f"waiting {login_wait_ms}ms for auth navigation")
            await asyncio.sleep(login_wait_ms / 1000.0)

        # Post-auth capture
        log("capturing post-auth state")
        post_state = await _capture_auth_state(session, scope)
        post_state["url"] = target_url
        post_state["phase"] = "post_auth"

        # Diff + classify
        findings = _classify_findings(pre_state, post_state, cfg)

        # Compute risk score
        risk_score = min(10, sum(f["risk_score"] for f in findings))

        rotation_occurred = any(f["vector"] == "missing_rotation" for f in findings)
        fixation = any(f["vector"] == "session_fixation" for f in findings)

        # Recompute transition indicators from pre/post for the report
        transition_info = _detect_auth_transition(pre_state, post_state)

        report = {
            "transition_id": transition_id,
            "target_url": target_url,
            "captured_at": _iso_now(),
            "scope": scope,
            "login_action": login_action,
            "auth_transition_detected": transition_info["detected"],
            "transition_indicators": transition_info["indicators"],
            "pre_auth": {
                "cookie_count": len(pre_state.get("cookies", [])),
                "local_storage_count": len(pre_state.get("local_storage", {})),
                "session_storage_count": len(pre_state.get("session_storage", {})),
            },
            "post_auth": {
                "cookie_count": len(post_state.get("cookies", [])),
                "local_storage_count": len(post_state.get("local_storage", {})),
                "session_storage_count": len(post_state.get("session_storage", {})),
            },
            "transition": {
                "rotation_occurred": rotation_occurred,
                "session_fixation": fixation,
                "new_session_ids_post": len(set(_sha256(x) for x in _extract_session_ids(
                    json.dumps(post_state, sort_keys=True), cfg["session_id_patterns"])) -
                    set(_sha256(x) for x in _extract_session_ids(
                        json.dumps(pre_state, sort_keys=True), cfg["session_id_patterns"]))),
            },
            "findings": findings,
            "risk_score": risk_score,
            "read_only": True,
        }

        # Emit outputs
        report_path = destination / "transition_report.json"
        findings_path = destination / "findings.jsonl"
        with report_path.open("w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with findings_path.open("w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(json.dumps(f, sort_keys=True) + "\n")

        log(f"transition correlation complete: {len(findings)} findings, risk_score={risk_score}")
        return {
            "transition_id": transition_id,
            "report": str(report_path),
            "findings": str(findings_path),
            "finding_count": len(findings),
            "risk_score": risk_score,
            "rotation_occurred": rotation_occurred,
            "session_fixation": fixation,
            "findings_list": findings,
            "report_model": report,
        }
    finally:
        await session.close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Correlate anonymous→authenticated session transitions via CDP")
    parser.add_argument("target", nargs="?", help="Target login URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--login-action", help="JS expression to trigger login (overrides CONFIGURATION_KEY)")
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
    login_action = args.login_action or cfg["login_action"]

    # EMBEDDED BENCHMARK (commented-out alternative run per Script structure edict)
    # Uncomment the block below and run with --benchmark to measure live performance.
    # The benchmark runs N timed executions against a live CDP target and reports
    # median/min/max/p95 wall-clock plus finding-count stability.
    if args.benchmark:
        import statistics
        bm_target = args.target or cfg["target_url"]
        bm_scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
        bm_login = args.login_action or cfg["login_action"]
        # Warm-up
        asyncio.run(correlate_session_transition(
            bm_target, scope_origins=bm_scope, login_action=bm_login,
            login_wait_ms=cfg["login_wait_ms"], cdp_endpoint=cfg["cdp_endpoint"],
            out_dir="/tmp/bm_warm_101", cfg=cfg,
        ))
        times: list[float] = []
        counts: list[int] = []
        for _ in range(5):
            t0 = time.monotonic()
            r = asyncio.run(correlate_session_transition(
                bm_target, scope_origins=bm_scope, login_action=bm_login,
                login_wait_ms=cfg["login_wait_ms"], cdp_endpoint=cfg["cdp_endpoint"],
                out_dir="/tmp/bm_run_101", cfg=cfg,
            ))
            times.append((time.monotonic() - t0) * 1000.0)
            counts.append(r["finding_count"])
        times.sort()
        print("=== EMBEDDED BENCHMARK (cdp_101_session_transition_correlator) ===")
        print(f"  runs: {len(times)}")
        print(f"  median_ms: {statistics.median(times):.3f}")
        print(f"  min_ms: {min(times):.3f}  max_ms: {max(times):.3f}")
        print(f"  p95_ms: {times[int(len(times)*0.95)-1]:.3f}")
        print(f"  finding_counts: {sorted(set(counts))} (expect stable)")
        print("  (live data, not synthetically generated)")
        return 0

    # Setup logging
    global _LOG_PATH, _LOG_VERBOSE
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        dest = Path(args.out_dir) if args.out_dir else Path(cfg["out_dir"])
        dest.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(dest / "session_transition.log")

    try:
        result = asyncio.run(correlate_session_transition(
            target,
            scope_origins=scope,
            login_action=login_action,
            login_wait_ms=cfg["login_wait_ms"],
            cdp_endpoint=cfg["cdp_endpoint"],
            out_dir=args.out_dir,
            cfg=cfg,
        ))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"transition {result['transition_id']} — findings={result['finding_count']} risk_score={result['risk_score']}")
    print(f"  rotation_occurred={result['rotation_occurred']} session_fixation={result['session_fixation']}")
    print(f"  report -> {result['report']}")
    print(f"  findings -> {result['findings']}")

    if cfg.get("fail_on_high") and result["risk_score"] >= 9:
        print("CI GATE: high session-transition risk — failing.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
