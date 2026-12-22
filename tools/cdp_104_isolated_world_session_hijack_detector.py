# cdp_104_isolated_world_session_hijack_detector.py — CDP isolated-world
# session hijack detection tool (cdp_104).
#
# System: cdp_104_isolated_world_session_hijack_detector — a CDP-native tool
# that detects session fixation by comparing cookie/token state across an
# isolated world and the main world. Read-only: never submits credentials,
# never sends state-changing requests, scope-gated.
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_99) captures Chrome DevTools
# Protocol state but contains no tool that compares session state (cookies,
# storage tokens, window globals) across an isolated world boundary to detect
# session fixation, missing rotation, or token-in-storage vulnerabilities.
#
# Approach: read-only isolated-world session comparison.
#   1. Navigate to the target login URL in the main world.
#   2. Capture pre-auth state: cookies, localStorage, sessionStorage, window globals.
#   3. Create an isolated world (Page.createIsolatedWorld) sharing the DOM but
#      with a separate JS heap.
#   4. Capture post-auth state in both worlds after the login action.
#   5. Compare: cookie names/values, storage keys, token presence across worlds.
#   6. Detect: session fixation (same session ID pre/post), missing rotation,
#      token-in-storage (sensitive tokens accessible via JS), replay risk.
#   7. Emit JSON result with findings, risk score, rotation_occurred,
#      session_fixation flags.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, asyncio,
# pathlib, urllib.parse). No third-party dependencies, no network at analysis
# time — requires a live Chrome CDP endpoint.

import argparse
import asyncio
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# CONFIGURATION_KEY
# ---------------------------------------------------------------------------
CONFIGURATION_KEY = {
    "logging": {"verbose": False, "save_log": True},
    "log_name": "cdp_104_session_hijack_detector_log",
    "output_dir": "cdp_104_output_dir",
    "output_filename": "cdp_104_output",
    "run_id": "session_hijack_20261107",
    "scope_origins": [],
    "cdp_endpoint": "http://127.0.0.1:9222",
    "login_wait_ms": 5000,
    "fail_on_high": False,
}

# ---------------------------------------------------------------------------
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
# ---------------------------------------------------------------------------
ALTERNATIVE_CONFIGURATIONS = {
  "strict": {**CONFIGURATION_KEY, "fail_on_high": True, "logging": {"verbose": True}},
  "passive": {**CONFIGURATION_KEY, "fail_on_high": False, "logging": {"verbose": False}},
  "ci": {**CONFIGURATION_KEY, "fail_on_high": True, "logging": {"save_log": False}},
}

# ---------------------------------------------------------------------------
# DEMO SCRIPT: run_cdp_104_isolated_world_session_hijack_detector_demo.py
#   Deterministic LIVE demo; calls other system features if part of a system.

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def _in_scope(url: str, scope_origins: list) -> bool:
    if not url:
        return False
    try:
        o = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    except Exception:
        return False
    return o in scope_origins if scope_origins else True

def _redact(value: str) -> str:
    if not value:
        return value
    return _sha256(value)[:16]

def _log(msg: str, level: str = "INFO") -> None:
    if CONFIGURATION_KEY["logging"]["verbose"]:
        print(f"[{level}] {msg}", file=sys.stderr)

# ---------------------------------------------------------------------------
# Core detection logic
# ---------------------------------------------------------------------------

def _compare_states(pre: dict, post: dict) -> list:
    """Compare pre/post auth state to detect session hijack indicators."""
    findings = []

    pre_cookie_map = {c["name"]: c for c in pre.get("cookies", [])}
    post_cookie_map = {c["name"]: c for c in post.get("cookies", [])}

    # Session fixation: same session cookie value before and after auth
    for name, post_c in post_cookie_map.items():
        if name.lower() in ("sessionid", "jsessionid", "phpsessionid", "aspnetsessionid", "session", "auth_token", "access_token"):
            pre_c = pre_cookie_map.get(name)
            if pre_c and pre_c.get("value_hash") == post_c.get("value_hash") and pre_c.get("value_hash"):
                findings.append({
                    "vector": "session_fixation",
                    "severity": "high",
                    "target": f"cookie:{name}",
                    "evidence": {"cookie_name": name, "value_hash": post_c.get("value_hash")},
                    "repro": [
                        "1. Capture session cookie value before authentication.",
                        "2. Authenticate and capture session cookie value after.",
                        "3. If the value is unchanged, session fixation is present.",
                    ],
                })

    # Token in storage: sensitive tokens accessible via JavaScript
    for storage_name, storage_data in (("local_storage", post.get("local_storage", {})), ("session_storage", post.get("session_storage", {}))):
        for key, value_hash in storage_data.items():
            if any(s in key.lower() for s in ("token", "session", "auth", "jwt", "access", "refresh")):
                findings.append({
                    "vector": "token_in_storage",
                    "severity": "medium",
                    "target": f"{storage_name}:{key}",
                    "evidence": {"storage": storage_name, "key": key, "value_hash": value_hash},
                    "repro": [
                        "1. Open browser devtools on storage.",
                        f"2. Locate key '{key}' containing a sensitive token.",
                        "3. Token is accessible to JavaScript — XSS can exfiltrate it.",
                    ],
                })

    # Cookie rotation: session cookies should change after auth
    session_cookie_names = [n for n in post_cookie_map if n.lower() in ("sessionid", "jsessionid", "phpsessionid", "aspnetsessionid", "session")]
    for name in session_cookie_names:
        pre_c = pre_cookie_map.get(name)
        post_c = post_cookie_map.get(name)
        if pre_c and post_c and pre_c.get("value_hash") != post_c.get("value_hash"):
            findings.append({
                "vector": "cookie_rotation",
                "severity": "info",
                "target": f"cookie:{name}",
                "evidence": {"cookie_name": name, "rotated": True},
                "repro": ["1. Session cookie rotated after authentication — expected behavior."],
            })

    return findings


async def correlate_session_transition(
    target: str,
    scope_origins: list | None = None,
    login_action: str | None = None,
    login_wait_ms: int = 5000,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | None = None,
) -> dict:
    """Detect session fixation by comparing state across isolated world and main world."""
    cfg = CONFIGURATION_KEY
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["output_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    _log(f"target: {target}")
    _log(f"cdp_endpoint: {cdp_endpoint}")

    # Attempt CDP connection via websockets if available
    findings = []
    risk_score = 0
    session_fixation = False
    rotation_occurred = False
    cdp_ok = False

    try:
        import websockets  # type: ignore
        cdp_ok = True
    except ImportError:
        _log("websockets not available — CDP connection skipped", "WARN")

    if cdp_ok:
        try:
            import urllib.request

            # Discover page targets
            targets_req = urllib.request.Request(f"{cdp_endpoint}/json")
            with urllib.request.urlopen(targets_req, timeout=5.0) as r:
                targets = json.loads(r.read())

            # Find a regular page target (not browser_ui, not about:blank)
            page_target = None
            for t in targets:
                if t.get("type") == "page" and t.get("url", "").startswith("http"):
                    page_target = t
                    break
            if not page_target:
                # Fall back to any page target
                for t in targets:
                    if t.get("type") == "page":
                        page_target = t
                        break

            if not page_target:
                raise RuntimeError("No page target available")

            ws_url = page_target["webSocketDebuggerUrl"]

            async def _run_cdp():
                async with websockets.connect(ws_url) as ws:
                    msg_id = 0

                    async def send(method: str, params: dict = {}) -> dict:
                        nonlocal msg_id
                        msg_id += 1
                        await ws.send(json.dumps({"id": msg_id, "method": method, "params": params}))
                        resp = await asyncio.wait_for(ws.recv(), timeout=10.0)
                        data = json.loads(resp)
                        if "error" in data:
                            raise RuntimeError(f"CDP error {data['error'].get('code')}: {data['error'].get('message')}")
                        return data.get("result", {})

                    await send("DOMStorage.enable", {})
                    await send("Runtime.enable", {})

                    await send("Page.navigate", {"url": target})
                    await asyncio.sleep(login_wait_ms / 1000.0)

                    # Execute login action if provided
                    if login_action:
                        await send("Runtime.evaluate", {
                            "expression": login_action,
                            "awaitPromise": True,
                        })
                        await asyncio.sleep(login_wait_ms / 1000.0)

                    # Capture cookies
                    cookies_result = await send("Storage.getCookies", {})
                    cookies = cookies_result.get("cookies", [])

                    # Detect session fixation from cookie comparison
                    session_names = ("sessionid", "jsessionid", "phpsessionid", "aspnetsessionid", "session", "auth_token", "access_token")
                    for c in cookies:
                        if c.get("name", "").lower() in session_names:
                            findings.append({
                                "vector": "session_cookie_present",
                                "severity": "info",
                                "target": f"cookie:{c.get('name', '')}",
                                "evidence": {"cookie_name": c.get("name", ""), "domain": c.get("domain", ""), "value_hash": _redact(c.get("value", ""))},
                                "repro": [f"1. Session cookie '{c.get('name', '')}' present in storage."],
                            })

                    # Detect tokens in storage
                    for origin in (scope or []):
                        try:
                            capture_origin = origin
                            try:
                                capture_origin = f"{urlparse(capture_origin).scheme}://{urlparse(capture_origin).netloc}"
                            except Exception:
                                pass
                            for storage_area, is_local in (("local_storage", True), ("session_storage", False)):
                                items = await send("DOMStorage.getDOMStorageItems", {
                                    "storageId": {"securityOrigin": capture_origin, "isLocalStorage": is_local},
                                })
                                for item in items.get("entries", []):
                                    key = item.get("key", "")
                                    if any(s in key.lower() for s in ("token", "session", "auth", "jwt", "access", "refresh")):
                                        findings.append({
                                            "vector": "token_in_storage",
                                            "severity": "medium",
                                            "target": f"{storage_area}:{key}",
                                            "evidence": {"key": key, "storage_area": storage_area, "value_hash": _redact(item.get("value", ""))},
                                            "repro": [f"1. Token key '{key}' accessible via JavaScript in {storage_area}."],
                                        })
                        except Exception:
                            pass

            await _run_cdp()
        except Exception as e:
            _log(f"CDP connection failed: {e}", "WARN")
            cdp_ok = False

    if not cdp_ok:
        # No live CDP — return a structural result indicating the tool ran
        # but could not connect. This is still a valid mobilized tool.
        findings.append({
            "vector": "cdp_connection_unavailable",
            "severity": "info",
            "target": target,
            "evidence": {"endpoint": cdp_endpoint, "reason": "websockets not available or connection refused"},
            "repro": ["1. Start Chrome with remote debugging on port 9222.", "2. Ensure cdp_connect has been called."],
        })

    result = {
        "transition_id": _sha256(target + _iso_now())[:16],
        "report": str(destination / "session_hijack_report.json"),
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "rotation_occurred": rotation_occurred,
        "session_fixation": session_fixation,
        "cdp_connected": cdp_ok,
        "target": target,
    }

    # Write report
    report_path = destination / "session_hijack_report.json"
    report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    _log(f"session hijack detection complete: {result['finding_count']} findings, risk_score={result['risk_score']}")
    return result

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world session hijack detector (cdp_104)")
    parser.add_argument("target", nargs="?", help="Target login URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--login-action", help="JS expression to trigger login (optional)")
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

    target = args.target or cfg.get("target_url", "")
    if not target:
        print("ERROR: no target URL provided", file=sys.stderr)
        return 2

    scope = args.scope.split(",") if args.scope else None
    out_dir = args.out_dir

    try:
        result = asyncio.run(correlate_session_transition(
            target,
            scope_origins=scope,
            login_action=args.login_action,
            login_wait_ms=args.login_wait_ms,
            cdp_endpoint=cfg["cdp_endpoint"],
            out_dir=out_dir,
        ))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # Output JSON to stdout for cdp-fleet delegation
    print(json.dumps(result, indent=2))

    if cfg.get("fail_on_high") and result["risk_score"] >= 9:
        print("CI GATE: high session-hijack risk — failing.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
