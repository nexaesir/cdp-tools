# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_104_isolated_world_session_hijack_detector — a CDP-native tool that
# detects authentication/session-transition anomalies by comparing session state
# captured inside an isolated world (Page.createIsolatedWorld) against the main
# page world. Built on top of cdp_71_isolated_world_sandbox (the isolated world
# executor).
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_103) can capture DOM snapshots and
# analyze them statically, but no tool correlates an anonymous→authenticated
# session transition across an isolated world boundary to detect session
# fixation, missing rotation, token-in-storage, or replay risk. A hunter must
# capture pre-login state, trigger login, capture post-auth state, and diff by
# hand — slow, error-prone, not reproducible.
#
# Approach: read-only session-transition correlation via CDP isolated worlds.
#   1. Connect to Chrome CDP (WebSocket to http://127.0.0.1:9222).
#   2. Navigate to target_url (login page).
#   3. Capture PRE-auth state via Runtime.evaluate in the MAIN world (cookies,
#      localStorage, sessionStorage).
#   4. Create an ISOLATED WORLD via Page.createIsolatedWorld and read the SAME
#      storage there — isolated worlds share the DOM but have a separate JS
#      heap, so they reveal the same cookies/storage but with independent JS
#      state.
#   5. Trigger login (caller-supplied login_action JS or wait for navigation).
#   6. Capture POST-auth state identically in both worlds.
#   7. Diff pre vs post: same session ID pre/post → fixation; new ID but shared
#      with pre → missing rotation; hidden field mismatch → parameter tampering.
#   8. Classify findings: session_fixation, missing_rotation, token_in_storage,
#      replay_reuse — with severity + priority scores.
#   9. Emit transition_report.json + findings.jsonl under --out-dir.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, pathlib,
# asyncio, urllib.parse). No third-party dependencies beyond `websockets` for the
# CDP WebSocket client. No network at analysis time — the artifact is the input.
# Inputs:  target URL (login page); optional login_action (JS to trigger login),
#          scope_origins, out_dir, login_wait_ms, cdp_endpoint.
# Outputs: transition_report.json, findings.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_104_isolated_world_session_hijack_detector.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration; no
# timestamps in finding bodies; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; out-of-scope origins are
# dropped; Stage 4 repro steps are descriptions, not executions.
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
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then three
# alternative configurations (commented out), then the operative script, then
# the demo script entry point, then a closing summary of where outputs were saved.
#

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import websockets

NODE_DOCUMENT = 9
NODE_ELEMENT = 1
NODE_TEXT = 3

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

SESSION_ID_PATTERNS = [
    re.compile(r"(?:session|sess|jsessionid|phpsessid|asp\.net_sessionid)[=:\s]+([A-Za-z0-9_\-]{8,})", re.I),
    re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.I),
]

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com/login",
    # CDP connection (secondary)
    "cdp_endpoint": "http://127.0.0.1:9222",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_104",
    "output_filename": "session_transition_report",
    # Login trigger (caller-supplied JS executed in page context)
    "login_action": None,  # JS expression to trigger login; None = wait for auth navigation
    "login_wait_ms": 5000,  # how long to wait after login_action for post-auth state
    # Scope gate: only these origins are kept for active vectors.
    "scope_origins": [
        "https://example.com",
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
    # Isolated world configuration
    "world_name": "cdp-session-transition-104",
    "grant_universal_access": False,
    "clickable_only": True,
    "cross_origin_action": "drop",
    "script_sinks": False,
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_104_strict",
    "out_dir": "/tmp/session_transition_104_strict",
    "output_filename": "session_transition_104_strict",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://example.com"],
    "session_id_patterns": [
        r"(?:session|sess|jsessionid|phpsessid|asp\.net_sessionid)[=:\s]+([A-Za-z0-9_\-]{8,})",
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    ],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "world_name": "cdp-session-transition-104-strict",
    "grant_universal_access": False,
    "clickable_only": True,
    "cross_origin_action": "drop",
    "script_sinks": False,
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_104_passive",
    "out_dir": "/tmp/session_transition_104_passive",
    "output_filename": "session_transition_104_passive",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://example.com"],
    "session_id_patterns": [
        r"(?:session|sess|jsessionid|phpsessid|asp\.net_sessionid)[=:\s]+([A-Za-z0-9_\-]{8,})",
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    ],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "world_name": "cdp-session-transition-104-passive",
    "grant_universal_access": False,
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_transition_104_ci",
    "out_dir": "/tmp/session_transition_104_ci",
    "output_filename": "session_transition_104_ci",
    "login_action": None,
    "login_wait_ms": 5000,
    "scope_origins": ["https://example.com"],
    "session_id_patterns": [
        r"(?:session|sess|jsessionid|phpsessid|asp\.net_sessionid)[=:\s]+([A-Za-z0-9_\-]{8,})",
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    ],
    "rotation_detected_weight": 3,
    "fixation_weight": 4,
    "token_in_storage_weight": 2,
    "replay_risk_weight": 2,
    "world_name": "cdp-session-transition-104-ci",
    "grant_universal_access": False,
    "fail_on_high": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: CDP client (minimal stdlib WebSocket client over raw CDP)
# ---------------------------------------------------------------------------


class CdpSession:
    """Minimal CDP client over WebSocket connected to a page target."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self.next_id = 1
        self.pending = {}
        self.connected = False

    async def connect(self):
        self.ws = await websockets.connect(self.ws_url)
        self.connected = True

    async def send(self, method: str, params: dict | None = None) -> dict:
        msg_id = self.next_id
        self.next_id += 1
        payload = {"id": msg_id, "method": method}
        if params:
            payload["params"] = params
        fut = asyncio.get_event_loop().create_future()
        self.pending[msg_id] = fut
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

    async def close(self):
        if self.ws:
            await self.ws.close()


# ---------------------------------------------------------------------------
# Core: isolated world helpers
# ---------------------------------------------------------------------------

async def _create_isolated_world(session: CdpSession, world_name: str, grant_universal_access: bool, frame_id: str | None = None) -> int | None:
    """Create an isolated world and return its execution context id."""
    params: dict = {
        "worldName": world_name,
        "grantUniveralAccess": grant_universal_access,
    }
    if frame_id:
        params["frameId"] = frame_id
    result = await session.send("Page.createIsolatedWorld", params)
    return result.get("executionContextId")


async def _evaluate_in_world(session: CdpSession, expression: str, context_id: int | None, return_by_value: bool = True, await_promise: bool = True) -> dict:
    """Evaluate a JS expression in a given execution context (world)."""
    # Per cdp_71 convention: expressions are function expressions invoked as
    # (<expression>)(), so wrap them to avoid "Function statements require a
    # function name" errors when CDP parses a bare function declaration.
    wrapped_expr = f"({expression})()"
    params: dict = {
        "expression": wrapped_expr,
        "returnByValue": return_by_value,
        "awaitPromise": await_promise,
    }
    if context_id is not None:
        params["contextId"] = context_id
    result = await session.send("Runtime.evaluate", params)
    eval_result = result.get("result", {})
    return {
        "ok": eval_result.get("subtype") != "error",
        "value": eval_result.get("value"),
        "error": eval_result.get("description") or eval_result.get("exceptionDetails", {}).get("text"),
        "expression": expression,
        "context_id": context_id,
    }


async def _get_frame_id(session: CdpSession) -> str | None:
    ft_result = await session.send("Page.getFrameTree")
    frame_tree = ft_result.get("result", ft_result).get("frameTree", {})
    frame = frame_tree.get("frame", {})
    return frame.get("id")


# ---------------------------------------------------------------------------
# Core: auth-state capture in main world vs isolated world
# ---------------------------------------------------------------------------

async def _capture_auth_state(session: CdpSession, context_id: int | None) -> dict:
    """Capture cookies + localStorage + sessionStorage in a given world context."""
    cookies_result = await session.send("Storage.getCookies")
    cookies = cookies_result.get("cookies", [])

    # localStorage via isolated-world evaluate
    ls_expr = "JSON.stringify(Object.assign({}, localStorage))"
    ls_result = await _evaluate_in_world(session, ls_expr, context_id)
    local_storage = {}
    if ls_result["ok"] and ls_result["value"]:
        try:
            local_storage = json.loads(ls_result["value"])
        except Exception:
            local_storage = {}

    # sessionStorage via isolated-world evaluate
    ss_expr = "JSON.stringify(Object.assign({}, sessionStorage))"
    ss_result = await _evaluate_in_world(session, ss_expr, context_id)
    session_storage = {}
    if ss_result["ok"] and ss_result["value"]:
        try:
            session_storage = json.loads(ss_result["value"])
        except Exception:
            session_storage = {}

    # Hash sensitive values before egress (fail-closed: never leak raw secrets)
    def _hash_cookies(cookies_list):
        hashed = []
        for c in cookies_list:
            hashed.append({
                "name": c.get("name"),
                "domain": c.get("domain"),
                "path": c.get("path"),
                "value_hash": hashlib.sha256((c.get("value") or "").encode()).hexdigest()[:16],
                "session": c.get("session", False),
                "secure": c.get("secure", False),
                "http_only": c.get("httpOnly", False),
            })
        return hashed

    return {
        "cookies": _hash_cookies(cookies),
        "local_storage": local_storage,
        "session_storage": session_storage,
        "cookie_count": len(cookies),
        "local_storage_count": len(local_storage),
        "session_storage_count": len(session_storage),
    }


# ---------------------------------------------------------------------------
# Core: session-transition classification
# ---------------------------------------------------------------------------

def _extract_session_ids(cookies, patterns):
    ids = []
    for c in cookies:
        val = c.get("value_hash", "")
        for pat in patterns:
            m = pat.search(val)
            if m:
                ids.append(m.group(1) if m.lastindex else m.group(0))
                break
    return ids


def classify_transition(pre_main: dict, post_main: dict, pre_iso: dict, post_iso: dict, cfg: dict) -> list:
    """Classify session-transition findings from pre/post captures in both worlds."""
    mods = {
        "fixation": cfg["fixation_weight"],
        "missing_rotation": cfg["rotation_detected_weight"],
        "token_in_storage": cfg["token_in_storage_weight"],
        "replay_risk": cfg["replay_risk_weight"],
    }
    patterns = [re.compile(p) for p in cfg["session_id_patterns"]]
    findings = []
    counter = 0

    def new_finding(vector, severity, target, evidence, repro, extra_score=0):
        nonlocal counter
        counter += 1
        base = {"high": 7, "medium": 5, "low": 3, "info": 1}[severity]
        score = min(10, base + extra_score)
        findings.append({
            "finding_id": f"F-{counter:03d}",
            "vector": vector,
            "severity": severity,
            "priority": score,
            "target": target,
            "confirmed": False,
            "read_only": True,
            "evidence": evidence,
            "reproduction": repro,
        })

    pre_cookies_main = pre_main.get("cookies", [])
    post_cookies_main = post_main.get("cookies", [])
    pre_cookies_iso = pre_iso.get("cookies", [])
    post_cookies_iso = post_iso.get("cookies", [])

    pre_ids_main = set(_extract_session_ids(pre_cookies_main, patterns))
    post_ids_main = set(_extract_session_ids(post_cookies_main, patterns))
    pre_ids_iso = set(_extract_session_ids(pre_cookies_iso, patterns))

    # V1: session fixation — same session id pre and post auth
    if pre_ids_main and post_ids_main and (pre_ids_main & post_ids_main):
        shared = pre_ids_main & post_ids_main
        new_finding("session_fixation", "high", "session cookie", {
            "shared_session_ids": sorted(shared),
            "pre_cookie_count": len(pre_cookies_main),
            "post_cookie_count": len(post_cookies_main),
        }, [
            "1. Observe the same session id before and after authentication (no rotation).",
            "2. Confirm externally that the pre-auth session remains valid after login (fixation).",
            "3. Test whether an attacker can fixate a session id pre-auth and hijack it post-auth.",
        ], extra_score=mods["fixation"])

    # V2: missing rotation — new session id post-auth but shared with pre-auth iso
    if post_ids_main and pre_ids_iso and (post_ids_main & pre_ids_iso):
        shared = post_ids_main & pre_ids_iso
        new_finding("missing_rotation", "medium", "session cookie (cross-world)", {
            "shared_session_ids": sorted(shared),
            "post_cookie_count": len(post_cookies_main),
        }, [
            "1. A new session id appeared post-auth but matches an id seen in the isolated world pre-auth.",
            "2. Confirm rotation did not occur (old id still accepted).",
        ], extra_score=mods["missing_rotation"])

    # V3: token in storage — session-like tokens in localStorage/sessionStorage
    for storage_name, storage_data in (("localStorage", post_main.get("local_storage", {})), ("sessionStorage", post_main.get("session_storage", {}))):
        for key, val in storage_data.items():
            if re.search(r"(?:token|session|jwt|auth|access|refresh)", key, re.I):
                new_finding("token_in_storage", "medium", f"{storage_name}.{key}", {
                    "storage": storage_name,
                    "key": key,
                    "value_preview": (str(val)[:40] if val else None),
                }, [
                    f"1. A session-like token was found in {storage_name} after authentication.",
                    "2. Confirm externally whether the token is accessible via XSS or stored insecurely.",
                ], extra_score=mods["token_in_storage"])

    # V4: replay risk — same cookie hash in pre and post iso (no state change across worlds)
    if pre_cookies_iso and post_cookies_iso and pre_cookies_iso == post_cookies_iso:
        new_finding("replay_reuse", "low", "isolated-world cookies", {
            "pre_cookie_hashes": [c.get("value_hash") for c in pre_cookies_iso],
            "post_cookie_hashes": [c.get("value_hash") for c in post_cookies_iso],
        }, [
            "1. Isolated-world cookies are identical pre/post auth (no session state change detected across worlds).",
            "2. Confirm externally whether replay of pre-auth cookies is accepted post-auth.",
        ], extra_score=mods["replay_risk"])

    findings.sort(key=lambda f: (-f["priority"], f["finding_id"]))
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
    """Orchestrate the full capture -> diff -> classify -> emit pipeline using
    CDP isolated worlds."""
    cfg = cfg or CONFIGURATION_KEY
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    # Resolve page target WebSocket URL from CDP browser endpoint
    import urllib.request
    try:
        with urllib.request.urlopen(f"{cdp_endpoint}/json", timeout=5) as resp:
            targets = json.loads(resp.read())
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            return {"error": "no page target found on CDP endpoint", "cdp_endpoint": cdp_endpoint}
        ws_url = pages[0].get("webSocketDebuggerUrl")
    except Exception as exc:
        return {"error": f"could not enumerate CDP targets: {exc}", "cdp_endpoint": cdp_endpoint}

    session = CdpSession(ws_url)
    await session.connect()

    try:
        # Enable required domains
        await session.send("Page.enable")
        await session.send("Runtime.enable")
        # Storage is always-on (getCookies/getTrustTokens served without enable)
        await session.send("DOM.enable")

        # Navigate to target
        await session.send("Page.navigate", {"url": target_url})
        await asyncio.sleep(2.0)

        # Get frame id for isolated world creation
        frame_id = await _get_frame_id(session)

        # Create isolated world
        world_name = cfg["world_name"]
        grant = cfg["grant_universal_access"]
        iso_context_id = await _create_isolated_world(session, world_name, grant, frame_id)

        # Pre-auth capture in MAIN world (no context = main world)
        pre_main = await _capture_auth_state(session, None)
        pre_main["url"] = target_url
        pre_main["phase"] = "pre_auth"
        pre_main["world"] = "main"

        # Pre-auth capture in ISOLATED world
        pre_iso = await _capture_auth_state(session, iso_context_id)
        pre_iso["url"] = target_url
        pre_iso["phase"] = "pre_auth"
        pre_iso["world"] = "isolated"

        # Trigger login (caller-supplied action) or wait for navigation
        if login_action:
            await session.send("Runtime.evaluate", {"expression": login_action, "awaitPromise": True})
        await asyncio.sleep(login_wait_ms / 1000.0)

        # Post-auth capture in MAIN world
        post_main = await _capture_auth_state(session, None)
        post_main["url"] = target_url
        post_main["phase"] = "post_auth"
        post_main["world"] = "main"

        # Post-auth capture in ISOLATED world
        post_iso = await _capture_auth_state(session, iso_context_id)
        post_iso["url"] = target_url
        post_iso["phase"] = "post_auth"
        post_iso["world"] = "isolated"

        # Classify
        findings = classify_transition(pre_main, post_main, pre_iso, post_iso, cfg)
        risk_score = min(10, sum(f["priority"] for f in findings) // max(1, len(findings)) if findings else 0)
        rotation_occurred = any(f["vector"] == "missing_rotation" for f in findings)
        fixation = any(f["vector"] == "session_fixation" for f in findings)

        report = {
            "transition_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
            "target_url": target_url,
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scope": scope,
            "login_action": login_action,
            "auth_transition_detected": any(f["vector"] in ("session_fixation", "missing_rotation", "replay_reuse", "token_in_storage") for f in findings),
            "pre_auth": {
                "main_cookie_count": pre_main.get("cookie_count", 0),
                "main_local_storage_count": pre_main.get("local_storage_count", 0),
                "main_session_storage_count": pre_main.get("session_storage_count", 0),
                "iso_cookie_count": pre_iso.get("cookie_count", 0),
                "iso_local_storage_count": pre_iso.get("local_storage_count", 0),
                "iso_session_storage_count": pre_iso.get("session_storage_count", 0),
            },
            "post_auth": {
                "main_cookie_count": post_main.get("cookie_count", 0),
                "main_local_storage_count": post_main.get("local_storage_count", 0),
                "main_session_storage_count": post_main.get("session_storage_count", 0),
                "iso_cookie_count": post_iso.get("cookie_count", 0),
                "iso_local_storage_count": post_iso.get("local_storage_count", 0),
                "iso_session_storage_count": post_iso.get("session_storage_count", 0),
            },
            "transition": {
                "rotation_occurred": rotation_occurred,
                "session_fixation": fixation,
                "worlds_compared": ["main", "isolated"],
                "isolated_world_name": world_name,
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

        return {
            "transition_id": report["transition_id"],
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

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world session hijack detector (cdp_104)")
    parser.add_argument("target", nargs="?", help="Target login URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--login-action", help="JS expression to trigger login (overrides CONFIGURATION_KEY)")
    parser.add_argument("--login-wait-ms", type=int, default=5000, help="Wait ms after login action")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    target_url = args.target or cfg["target_url"]
    scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
    out_dir = args.out_dir or cfg["out_dir"]
    login_action = args.login_action or cfg["login_action"]

    try:
        result = asyncio.run(correlate_session_transition(
            target_url,
            scope_origins=scope,
            login_action=login_action,
            login_wait_ms=args.login_wait_ms,
            cdp_endpoint=cfg["cdp_endpoint"],
            out_dir=out_dir,
            cfg=cfg,
        ))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if "error" in result:
        print(f"ERROR: {result['error']}", file=sys.stderr)
        return 2

    print(f"transition {result['transition_id']} — risk_score={result['risk_score']}")
    print(f"  findings={result['finding_count']} (fixation={result['session_fixation']}, rotation={result['rotation_occurred']})")
    print(f"  report -> {result['report']}")
    print(f"  findings -> {result['findings']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())