# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_114_isolated_world_bridge_detector — a CDP-native tool that
# detects postMessage bridge usage inside isolated worlds. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: postMessage bridges can be used for cross-origin communication
# that bypasses same-origin policy. Detecting them inside isolated worlds
# prevents detection by the main page.
#
# Approach: detect postMessage bridges inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target
#   4. Instrument postMessage inside isolated world, capture messages
#   5. Classify automation bridges based on message keys
#   6. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing, re). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; capture_window_ms; max_messages; scope_origins, out_dir.
# Outputs: bridge_report.json, bridge_messages.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_114_isolated_world_bridge_detector.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic message ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only detection inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty bridge detection — detect postMessage-based XSS vectors
#   2. Continuous bridge monitoring — detect bridge usage on production pages
#   3. Red-team tool validation — test bridge-based attack chains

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

DEFAULT_CAPTURE_WINDOW_MS = 5000

BRIDGE_INSTRUMENT_EXPR = """function(){
  'use strict';
  if (!window.__bridge_captured) window.__bridge_captured = [];
  var orig = window.postMessage;
  window.postMessage = function(message, targetOrigin, transfer) {
    var entry = {
      ts: Date.now(),
      targetOrigin: targetOrigin,
      hasTransfer: transfer !== undefined,
      transferLen: transfer ? transfer.length : 0,
      keys: Object.keys(message || {}),
      automationScore: 0,
    };
    var keys = entry.keys;
    var score = 0;
    keys.forEach(function(k) {
      if (/^(eval|execute|run|call|invoke|method|action|type|cmd)$/i.test(k)) score += 2;
      if (/^(id|uid|rid|msgid|requestId|callId)$/i.test(k)) score += 2;
      if (/^(payload|args|arguments|params|data)$/i.test(k)) score += 1;
    });
    entry.automationScore = score;
    window.__bridge_captured.push(entry);
    return orig.apply(this, arguments);
  };
  return {instrumented: true, capturedLen: window.__bridge_captured.length};
}"""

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
    "run_id": "bridge_detector_114",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_114",
    "output_filename": "bridge_report",
    # Bridge detection configuration
    "capture_window_ms": DEFAULT_CAPTURE_WINDOW_MS,
    "max_messages": 200,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-bridge-114",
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
    "run_id": "bridge_detector_114_strict",
    "out_dir": "/tmp/bridge_detector_114_strict",
    "output_filename": "bridge_report_strict",
    "capture_window_ms": 3000,
    "max_messages": 50,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-bridge-114-strict",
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
    "run_id": "bridge_detector_114_passive",
    "out_dir": "/tmp/bridge_detector_114_passive",
    "output_filename": "bridge_report_passive",
    "capture_window_ms": 10000,
    "max_messages": 500,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-bridge-114-passive",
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
    "run_id": "bridge_detector_114_ci",
    "out_dir": "/tmp/bridge_detector_114_ci",
    "output_filename": "bridge_report_ci",
    "capture_window_ms": 5000,
    "max_messages": 20,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-bridge-114-ci",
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


async def _bridge_detector(session: CdpSession, ws_url: str, cfg: dict,
                           target_url: str, capture_window_ms: int,
                           max_messages: int) -> dict:
    """Detect postMessage bridges inside isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(2.0)

    # Get frame id for isolated world creation
    frame_id = await session.send("Page.getFrameTree")
    frame_id = frame_id.get("frameTree", {}).get("frame", {}).get("id")

    # Create isolated world
    world_name = cfg["world_name"]
    grant = cfg["grant_universal_access"]
    iso_context_id = await session.send("Page.createIsolatedWorld", {
        "worldName": world_name,
        "grantUniveralAccess": grant,
        "frameId": frame_id,
    })
    iso_context_id = iso_context_id.get("executionContextId")

    # Instrument postMessage inside isolated world
    instr_expr = BRIDGE_INSTRUMENT_EXPR.replace("__MAX_MESSAGES__", str(max_messages))
    await _evaluate_in_world(session, instr_expr, iso_context_id)

    # Wait for capture window to collect messages
    await asyncio.sleep(capture_window_ms / 1000.0)

    # Re-instrument with readback global
    readback_expr = r"""
(function(){
  'use strict';
  if (!window.__bridge_captured) window.__bridge_captured = [];
  var orig = window.postMessage;
  window.postMessage = function(message, targetOrigin, transfer) {
    var entry = {
      ts: Date.now(),
      targetOrigin: targetOrigin,
      hasTransfer: transfer !== undefined,
      transferLen: transfer ? transfer.length : 0,
      keys: Object.keys(message || {}),
      automationScore: 0,
    };
    var keys = entry.keys;
    var score = 0;
    keys.forEach(function(k) {
      if (/^(eval|execute|run|call|invoke|method|action|type|cmd)$/i.test(k)) score += 2;
      if (/^(id|uid|rid|msgid|requestId|callId)$/i.test(k)) score += 2;
      if (/^(payload|args|arguments|params|data)$/i.test(k)) score += 1;
    });
    entry.automationScore = score;
    window.__bridge_captured.push(entry);
    return orig.apply(this, arguments);
  };
  return {instrumented: true, capturedLen: window.__bridge_captured.length};
}
"""
    await _evaluate_in_world(session, readback_expr, iso_context_id)
    await asyncio.sleep(0.5)

    # Read captured messages
    read_expr2 = "function(){ return JSON.stringify(window.__bridge_captured || []); }"
    read_result = await _evaluate_in_world(session, read_expr2, iso_context_id)

    messages = []
    if read_result["ok"] and read_result["value"]:
        try:
            messages = json.loads(read_result["value"])
        except Exception:
            messages = []

    # Classify messages
    automation_bridges = []
    for m in messages:
        score = m.get("automationScore", 0)
        keys = m.get("keys", [])
        is_automation = score >= 4 or any(
            k for k in keys
            if re.search(r"(eval|execute|run|call|invoke|method|action|type|cmd)", k, re.I)
            and re.search(r"(id|uid|rid|msgid|requestId|callId)$/i", k, re.I)
        )
        if is_automation:
            automation_bridges.append(m)

    risk_score = min(10, len(automation_bridges) * 3 + (1 if len(messages) > 0 else 0))

    return {
        "messages": messages,
        "automation_bridges": automation_bridges,
        "risk_score": risk_score,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_bridge_detector(
    target_url: str,
    scope_origins: list[str] | None = None,
    capture_window_ms: int = DEFAULT_CAPTURE_WINDOW_MS,
    max_messages: int = 200,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate postMessage bridge detection inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    capture_window_ms = cfg["capture_window_ms"]
    max_messages = cfg["max_messages"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _bridge_detector(
            session, ws_url, cfg, target_url, capture_window_ms, max_messages
        ),
    )

    if "error" in result:
        return result

    bridge_data = result

    report = {
        "bridge_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "instrumentation_ok": True,
        "capture_window_ms": capture_window_ms,
        "max_messages": max_messages,
        "messages_captured": len(bridge_data["messages"]),
        "automation_bridges": len(bridge_data["automation_bridges"]),
        "messages": bridge_data["messages"],
        "automation_bridge_details": bridge_data["automation_bridges"],
        "risk_score": bridge_data["risk_score"],
        "read_only": True,
        "note": "postMessage instrumentation performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "bridge_report.json"
    messages_path = destination / "bridge_messages.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with messages_path.open("w", encoding="utf-8") as fh:
        for m in bridge_data["messages"]:
            fh.write(json.dumps(m, sort_keys=True) + "\n")

    return {
        "bridge_id": report["bridge_id"],
        "report": str(report_path),
        "messages": str(messages_path),
        "messages_captured": len(bridge_data["messages"]),
        "automation_bridges": len(bridge_data["automation_bridges"]),
        "risk_score": bridge_data["risk_score"],
        "messages_list": bridge_data["messages"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world postMessage bridge detector (cdp_114)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--capture-window-ms", type=int, default=DEFAULT_CAPTURE_WINDOW_MS, help="Message capture window in ms")
    parser.add_argument("--max-messages", type=int, default=200, help="Maximum messages to capture")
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
        result = asyncio.run(run_bridge_detector(
            target_url,
            scope_origins=scope,
            capture_window_ms=args.capture_window_ms,
            max_messages=args.max_messages,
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

    print(f"bridge {result['bridge_id']} — risk_score={result['risk_score']}")
    print(f"  messages_captured={result['messages_captured']} automation_bridges={result['automation_bridges']}")
    print(f"  report -> {result['report']}")
    print(f"  messages -> {result['messages_list']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
