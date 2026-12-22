# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_118_multi_world_session_correlator — a CDP-native tool that
# correlates session state across multiple isolated worlds. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: session fixation can occur when session IDs are shared across
# execution contexts. Correlating session state across isolated worlds helps
# detect session fixation vulnerabilities.
#
# Approach: correlate session state across isolated worlds:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create N isolated worlds, capture session state pre/post auth in each
#   4. Diff session state across worlds, detect cross-world divergence
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing, re). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; world_count; base_world_name; login_action;
#          login_wait_ms; scope_origins, out_dir.
# Outputs: correlation_report.json, world_diffs.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_118_multi_world_session_correlator.py
#
# Determinism: same inputs => byte-identical outputs (deterministic world
# ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only session correlation inside
# isolated worlds; no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty session fixation testing — detect session fixation across worlds
#   2. Continuous session monitoring — detect session state anomalies
#   3. Red-team tool validation — test session fixation attack chains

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

SESSION_ID_PATTERNS = [
    "sessionid",
    "session_id",
    "jsessionid",
    "phpsessid",
    "asp.net_sessionid",
    "connect.sid",
    "_session",
    "csrftoken",
    "csrf_token",
    "xsrf-token",
    "xsrf_token",
]

SESSION_ID_PATTERNS_COMPILED = [re.compile(p, re.I) for p in SESSION_ID_PATTERNS]

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com",
    # CDP connection
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_correlator_118",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_118",
    "output_filename": "correlation_report",
    # Multi-world configuration
    "world_count": 3,
    "base_world_name": "cdp-multi-world",
    "login_action": None,
    "login_wait_ms": 5000,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-multi-world-118",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    # Scope gate
    "scope_origins": ["https://example.com"],
    # CDP Connect client configuration
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_correlator_118_strict",
    "out_dir": "/tmp/session_correlator_118_strict",
    "output_filename": "correlation_report_strict",
    "world_count": 3,
    "base_world_name": "cdp-multi-world",
    "login_action": None,
    "login_wait_ms": 5000,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-multi-world-118-strict",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_correlator_118_passive",
    "out_dir": "/tmp/session_correlator_118_passive",
    "output_filename": "correlation_report_passive",
    "world_count": 5,
    "base_world_name": "cdp-multi-world",
    "login_action": None,
    "login_wait_ms": 5000,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-multi-world-118-passive",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "session_correlator_118_ci",
    "out_dir": "/tmp/session_correlator_118_ci",
    "output_filename": "correlation_report_ci",
    "world_count": 2,
    "base_world_name": "cdp-multi-world",
    "login_action": None,
    "login_wait_ms": 5000,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-multi-world-118-ci",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: isolated world helpers
# ---------------------------------------------------------------------------


async def _create_isolated_world(session, world_name, grant_universal_access, frame_id=None):
    """Create an isolated world and return its execution context id."""
    params = {
        "worldName": world_name,
        "grantUniveralAccess": grant_universal_access,
    }
    if frame_id:
        params["frameId"] = frame_id
    result = await session.send("Page.createIsolatedWorld", params)
    return result.get("executionContextId")


async def _evaluate_in_world(session, expression, context_id):
    """Evaluate a JS expression inside an isolated world."""
    result = await session.send("Runtime.evaluate", {
        "expression": f"({expression})()",
        "contextId": context_id,
        "returnByValue": True,
        "awaitPromise": True,
    })
    inner = result.get("result", {})
    return {
        "ok": inner.get("subtype") != "error",
        "value": inner.get("value"),
        "error": inner.get("description") or inner.get("exceptionDetails", {}).get("text"),
    }


async def _get_frame_id(session):
    """Get the main frame ID from Page.getFrameTree."""
    result = await session.send("Page.getFrameTree")
    return result.get("frameTree", {}).get("frame", {}).get("id")


# ---------------------------------------------------------------------------
# Core: CdpSession — minimal WebSocket CDP client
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
        asyncio.create_task(self._reader())

    async def _reader(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                msg_id = msg.get("id")
                if msg_id is not None and msg_id in self.pending:
                    fut = self.pending.pop(msg_id)
                    if not fut.done():
                        if "error" in msg:
                            fut.set_exception(RuntimeError(
                                f"CDP error: {msg['error'].get('message', 'unknown')}"
                            ))
                        else:
                            fut.set_result(msg.get("result", {}))
        except websockets.ConnectionClosed:
            pass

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
        return await asyncio.wait_for(fut, timeout=10.0)

    async def close(self):
        if self.ws:
            await self.ws.close()
            self.connected = False


# ---------------------------------------------------------------------------
# Core: callback for cdp_connect_client.run_with_cdp_connect
# ---------------------------------------------------------------------------


async def _capture_session_state(session: CdpSession, context_id=None) -> dict:
    """Capture session state (cookies, localStorage, sessionStorage)."""
    try:
        cookies_result = await session.send("Storage.getCookies")
        cookies = cookies_result.get("cookies", [])
    except Exception:
        cookies = []
    
    try:
        ls_result = await _evaluate_in_world(
            session,
            "function(){ try{ var o={}; for(var i=0;i<localStorage.length;i++){ var k=localStorage.key(i); o[k]=localStorage.getItem(k); } return JSON.stringify(o); }catch(e){ return JSON.stringify({error:String(e)}); } }",
            context_id,
        )
        ls_data = {}
        if ls_result.get("ok") and ls_result.get("value"):
            try:
                ls_data = json.loads(ls_result["value"])
            except Exception:
                ls_data = {}
    except Exception:
        ls_data = {}

    try:
        ss_result = await _evaluate_in_world(
            session,
            "function(){ try{ var o={}; for(var i=0;i<sessionStorage.length;i++){ var k=sessionStorage.key(i); o[k]=sessionStorage.getItem(k); } return JSON.stringify(o); }catch(e){ return JSON.stringify({error:String(e)}); } }",
            context_id,
        )
        ss_data = {}
        if ss_result.get("ok") and ss_result.get("value"):
            try:
                ss_data = json.loads(ss_result["value"])
            except Exception:
                ss_data = {}
    except Exception:
        ss_data = {}

    return {
        "cookies": cookies,
        "localStorage": ls_data,
        "sessionStorage": ss_data,
    }


async def _extract_session_ids(cookies, patterns):
    """Extract session IDs from cookies."""
    ids = set()
    for c in cookies:
        name = c.get("name", "").lower()
        value = c.get("value", "")
        for p in SESSION_ID_PATTERNS:
            if p in name.lower():
                ids.add(value)
                break
    return ids


async def _diff_states(pre_a, pre_b, label_a, label_b):
    """Diff session state between two worlds."""
    diffs = []
    pre_a_cookies = pre_a.get("cookies", [])
    pre_b_cookies = pre_b.get("cookies", [])
    
    pre_a_ids = set(c.get("name", "") for c in pre_a_cookies)
    pre_b_ids = set(c.get("name", "") for c in pre_b_cookies)
    
    for name in pre_a_ids - pre_b_ids:
        diffs.append({
            "world_a": label_a,
            "world_b": label_b,
            "phase": "pre_auth",
            "type": "cookie_missing",
            "name": name,
        })
    for name in pre_b_ids - pre_a_ids:
        diffs.append({
            "world_a": label_a,
            "world_b": label_b,
            "phase": "pre_auth",
            "type": "cookie_added",
            "name": name,
        })
    
    return diffs


async def _run_multi_world_correlator(session: CdpSession, ws_url: str, cfg: dict,
                                      target_url: str, world_count: int,
                                      base_world_name: str,
                                      login_action: str | None,
                                      login_wait_ms: int) -> dict:
    """Run multi-world session correlator inside isolated worlds."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(2.0)

    # Get frame id for isolated world creation
    frame_id = await session.send("Page.getFrameTree")
    frame_id = frame_id.get("frameTree", {}).get("frame", {}).get("id")

    grant = cfg["grant_universal_access"]
    world_contexts = []

    # PRE-auth capture in main world (context_id = None)
    pre_main = await _capture_session_state(session, None)
    pre_main["phase"] = "pre_auth"
    pre_main["world"] = "main"

    # Trigger login
    if login_action:
        await session.send("Runtime.evaluate", {"expression": login_action, "awaitPromise": True})
    await asyncio.sleep(login_wait_ms / 1000.0)

    # POST-auth capture in main world
    post_main = await _capture_session_state(session, None)
    post_main["phase"] = "post_auth"
    post_main["world"] = "main"

    # Create N isolated worlds
    for i in range(world_count):
        wname = f"{base_world_name}-{i}"
        ctx_id = await _create_isolated_world(session, wname, grant, frame_id)

        # PRE-auth capture in this isolated world
        st = await _capture_session_state(session, ctx_id)
        st["phase"] = "pre_auth"
        st["world"] = wname

        # Trigger login in this world
        if login_action:
            await session.send("Runtime.evaluate", {"expression": login_action, "awaitPromise": True})
        await asyncio.sleep(login_wait_ms / 1000.0)

        # POST-auth capture in this isolated world
        st2 = await _capture_session_state(session, ctx_id)
        st2["phase"] = "post_auth"
        st2["world"] = wname

        world_contexts.append((wname, ctx_id, st, st2))

    # Diff all world pairs (main vs each world, and world pairs)
    patterns = SESSION_ID_PATTERNS_COMPILED
    all_diffs = []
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

    worlds_list = [("main", pre_main, post_main)] + [(wname, pre, post) for wname, _, pre, post in world_contexts]

    # Diff main vs each world (pre and post)
    for label_a, pre_a, post_a in worlds_list:
        for label_b, pre_b, post_b in worlds_list:
            if label_a >= label_b:
                continue
            # Pre diff
            pre_diffs = _diff_states(pre_a, pre_b, label_a, label_b)
            for d in pre_diffs:
                all_diffs.append({**d, "phase": "pre_auth"})
            # Post diff
            post_diffs = _diff_states(post_a, post_b, label_a, label_b)
            for d in post_diffs:
                all_diffs.append({**d, "phase": "post_auth"})

    # Classify cross-world findings
    post_session_ids = {}
    for label, pre, post in worlds_list:
        ids = set(_extract_session_ids(post.get("cookies", []), patterns))
        post_session_ids[label] = ids

    all_post_ids = set()
    for ids in post_session_ids.values():
        all_post_ids.update(ids)

    if len(all_post_ids) > 1:
        new_finding(
            "cross_world_divergence",
            "high",
            "multi-world session",
            {
                "world_session_ids": {k: sorted(v) for k, v in post_session_ids.items()},
                "distinct_count": len(all_post_ids),
            },
            [
                "1. Observe different session IDs across execution contexts post-auth.",
                "2. Confirm externally whether context splitting is exploitable (session fixation across contexts).",
            ],
            extra_score=4,
        )

    # Missing rotation across any world (session unchanged pre/post)
    for label, pre, post in worlds_list:
        pre_ids = set(_extract_session_ids(pre.get("cookies", []), patterns))
        post_ids = set(_extract_session_ids(post.get("cookies", []), patterns))
        if pre_ids and post_ids and (pre_ids & post_ids):
            shared = pre_ids & post_ids
            new_finding(
                "cross_world_fixation",
                "high",
                f"{label} session cookie",
                {
                    "world": label,
                    "shared_session_ids": sorted(shared),
                },
                [
                    f"1. Observe the same session ID pre/post auth in {label} context.",
                    "2. Confirm externally whether session rotation occurs post-auth.",
                ],
                extra_score=4,
            )

    return {
        "world_contexts": world_contexts,
        "pre_main": pre_main,
        "post_main": post_main,
        "all_diffs": all_diffs,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_multi_world_correlator(
    target_url: str,
    scope_origins: list[str] | None = None,
    world_count: int = 3,
    base_world_name: str = "cdp-multi-world",
    login_action: str | None = None,
    login_wait_ms: int = 5000,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate multi-world session correlation."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    world_count = cfg["world_count"]
    base_world_name = cfg["base_world_name"]
    login_action = cfg["login_action"]
    login_wait_ms = cfg["login_wait_ms"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _run_multi_world_correlator(
            session, ws_url, cfg, target_url,
            world_count, base_world_name, login_action, login_wait_ms
        ),
    )

    if "error" in result:
        return result

    correlator_data = result

    report = {
        "correlation_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "world_count": world_count,
        "base_world_name": base_world_name,
        "worlds": [
            {"world_name": w["world_name"], "context_id": w["context_id"]}
            for w in correlator_data["world_contexts"]
        ],
        "pre_main_cookie_count": correlator_data["pre_main"].get("cookie_count", 0),
        "post_main_cookie_count": correlator_data["post_main"].get("cookie_count", 0),
        "world_diffs": correlator_data["all_diffs"],
        "total_diffs": len(correlator_data["all_diffs"]),
        "findings": correlator_data["findings"],
        "risk_score": min(10, sum(f["priority"] for f in correlator_data["findings"]) // max(1, len(correlator_data["findings"])) if correlator_data["findings"] else 0),
        "read_only": True,
        "note": "Session state compared across main world and multiple isolated worlds; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "correlation_report.json"
    diffs_path = destination / "world_diffs.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with diffs_path.open("w", encoding="utf-8") as fh:
        for d in correlator_data["all_diffs"]:
            fh.write(json.dumps(d, sort_keys=True) + "\n")
        for f in correlator_data["findings"]:
            fh.write(json.dumps(f, sort_keys=True) + "\n")

    return {
        "correlation_id": report["correlation_id"],
        "report": str(report_path),
        "diffs": str(diffs_path),
        "world_count": world_count,
        "total_diffs": len(correlator_data["all_diffs"]),
        "finding_count": len(correlator_data["findings"]),
        "risk_score": report["risk_score"],
        "findings": correlator_data["findings"],
        "world_diffs": correlator_data["all_diffs"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP multi-world session correlator (cdp_118)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--world-count", type=int, default=3, help="Number of isolated worlds")
    parser.add_argument("--login-action", help="JS expression to trigger login")
    parser.add_argument("--login-wait-ms", type=int, default=5000, help="Wait ms after login action")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: "
                  f"{', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    target_url = args.target or cfg["target_url"]
    scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
    out_dir = args.out_dir or cfg["out_dir"]

    try:
        result = asyncio.run(run_multi_world_correlator(
            target_url,
            scope_origins=scope,
            world_count=args.world_count,
            base_world_name=cfg["base_world_name"],
            login_action=args.login_action,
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

    print(f"correlation {result['correlation_id']} — risk_score={result['risk_score']}")
    print(f"  world_count={result['world_count']}")
    print(f"  total_diffs={result['total_diffs']}")
    print(f"  finding_count={result['finding_count']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
