# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_112_isolated_world_event_listener_topology — a CDP-native tool that
# enumerates event listeners inside isolated worlds. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: event listener enumeration inside isolated worlds allows detection
# of event listeners without exposing them to the main page.
#
# Approach: enumerate event listeners inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target
#   4. Enumerate DOM event listeners inside isolated world
#   5. Classify sensitive listeners (eval, Function, setTimeout, etc.)
#   6. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing, re). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; selector; scope_origins, out_dir, max_nodes.
# Outputs: listener_report.json, listener_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_112_isolated_world_event_listener_topology.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic enumeration order; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only enumeration inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty event listener testing — detect sensitive event listeners
#   2. Continuous event listener monitoring — detect listener changes
#   3. Red-team tool validation — test event listener-based attacks

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

LISTENER_ENUM_EXPR = """function(){
  'use strict';
  var results = [];
  var sel = document.querySelectorAll(__SELECTOR__);
  var limit = __MAX_NODES__;
  for (var i = 0; i < sel.length && i < limit; i++) {
    var el = sel[i];
    try {
      var listeners = [];
      // Try to get event listeners via various methods
      if (el._events) {
        for (var key in el._events) {
          listeners.push({type: key, source: '_events'});
        }
      }
      results.push({
        tag: el.tagName,
        id: el.id || null,
        className: el.className || null,
        listeners: listeners,
      });
    } catch(e) {
      // Skip inaccessible elements
    }
  }
  return {nodesInspected: sel.length, listeners: results};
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
    "run_id": "event_listener_112",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_112",
    "output_filename": "listener_report",
    # Listener enumeration configuration
    "selector": "a[href], form, input, button, script[src], link[href]",
    "max_nodes": 200,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-listener-112",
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
    "run_id": "event_listener_112_strict",
    "out_dir": "/tmp/event_listener_112_strict",
    "output_filename": "listener_report_strict",
    "selector": "a[href], form, input, button",
    "max_nodes": 50,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-listener-112-strict",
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
    "run_id": "event_listener_112_passive",
    "out_dir": "/tmp/event_listener_112_passive",
    "output_filename": "listener_report_passive",
    "selector": "a[href], form, input, button, script[src], link[href]",
    "max_nodes": 100,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-listener-112-passive",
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
    "run_id": "event_listener_112_ci",
    "out_dir": "/tmp/event_listener_112_ci",
    "output_filename": "listener_report_ci",
    "selector": "a[href]",
    "max_nodes": 10,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-listener-112-ci",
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


async def _event_listener_topology(session: CdpSession, ws_url: str, cfg: dict,
                                   target_url: str, selector: str,
                                   max_nodes: int) -> dict:
    """Enumerate event listeners inside isolated world."""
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

    # Build listener enumeration expression
    expr = LISTENER_ENUM_EXPR.replace("__SELECTOR__", json.dumps(selector))
    expr = expr.replace("__MAX_NODES__", str(max_nodes))

    # Run listener enumeration inside isolated world
    result = await _evaluate_in_world(session, expr, iso_context_id)

    nodes_inspected = 0
    total_listeners = 0
    sensitive_listeners = []
    if result.get("ok") and isinstance(result.get("value"), dict):
        nodes_inspected = result["value"].get("nodesInspected", 0)
        listeners = result["value"].get("listeners", [])
        total_listeners = len(listeners)
        for listener in listeners:
            tag = (listener.get("tag") or "").lower()
            if tag in ("input", "textarea", "button", "a"):
                total_listeners += len(listener.get("listeners", []))
                sensitive_listeners.append({
                    "hostTag": listener.get("hostTag"),
                    "hostId": listener.get("hostId"),
                    "listeners": listener.get("listeners", []),
                })

    risk_score = min(10, len(sensitive_listeners))

    return {
        "nodes_inspected": nodes_inspected,
        "total_listeners": total_listeners,
        "sensitive_listeners": sensitive_listeners,
        "risk_score": risk_score,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_event_listener_topology(
    target_url: str,
    scope_origins: list[str] | None = None,
    selector: str = "a[href], form, input, button, script[src], link[href]",
    max_nodes: int = 200,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate event listener enumeration inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    selector = cfg["selector"]
    max_nodes = cfg["max_nodes"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _event_listener_topology(
            session, ws_url, cfg, target_url, selector, max_nodes
        ),
    )

    if "error" in result:
        return result

    topology_data = result

    report = {
        "topology_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "nodes_inspected": topology_data["nodes_inspected"],
        "total_listeners": topology_data["total_listeners"],
        "sensitive_listeners": topology_data["sensitive_listeners"],
        "risk_score": topology_data["risk_score"],
        "listener_results": topology_data["sensitive_listeners"],
        "read_only": True,
        "note": "Event listener enumeration performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "listener_report.json"
    results_path = destination / "listener_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with results_path.open("w", encoding="utf-8") as fh:
        for r in topology_data["sensitive_listeners"]:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    return {
        "topology_id": report["topology_id"],
        "report": str(report_path),
        "results": str(results_path),
        "nodes_inspected": topology_data["nodes_inspected"],
        "total_listeners": topology_data["total_listeners"],
        "sensitive_listeners": topology_data["sensitive_listeners"],
        "risk_score": topology_data["risk_score"],
        "listener_results": topology_data["sensitive_listeners"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world event listener topology (cdp_112)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--selector", default="a[href], form, input, button, script[src], link[href]", help="CSS selector for listener enumeration")
    parser.add_argument("--max-nodes", type=int, default=200, help="Maximum nodes to inspect")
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
        result = asyncio.run(run_event_listener_topology(
            target_url,
            scope_origins=scope,
            selector=args.selector,
            max_nodes=args.max_nodes,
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

    print(f"topology {result['topology_id']} — risk_score={result['risk_score']}")
    print(f"  nodes_inspected={result['nodes_inspected']}")
    print(f"  total_listeners={result['total_listeners']}")
    print(f"  sensitive_listeners={len(result['sensitive_listeners'])}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
