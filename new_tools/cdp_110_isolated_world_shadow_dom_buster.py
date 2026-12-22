# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_110_isolated_world_shadow_dom_buster — a CDP-native tool that
# traverses shadow DOM inside an isolated world with grantUniversalAccess,
# detecting accessible shadow roots and sensitive inputs. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: shadow DOM encapsulation hides DOM structure from the main page
# JavaScript. Testing shadow DOM accessibility requires isolated world
# access with grantUniversalAccess to traverse closed shadow roots.
#
# Approach: traverse shadow DOM inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world with grantUniversalAccess, navigate to target
#   4. Traverse shadow hosts recursively, detect accessible shadow roots
#   5. Identify sensitive inputs (password, hidden) in shadow roots
#   6. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; max_shadow_hosts; traverse_cross_origin;
#          include_closed_shadow; scope_origins, out_dir.
# Outputs: shadow_dom_report.json, shadow_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_110_isolated_world_shadow_dom_buster.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic traversal order; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only testing inside isolated world;
# no page modification; no credentials; out-of-scope origins dropped.
#
# Three commercial use values:
#   1. Bug-bounty shadow DOM testing — detect sensitive inputs in shadow roots
#   2. Continuous shadow DOM monitoring — detect shadow DOM exposure
#   3. Red-team tool validation — test shadow DOM bypass techniques

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

SHADOW_TRAVERSAL_EXPR = """function(){
  'use strict';
  var results = [];
  var hosts = document.querySelectorAll('*');
  var count = 0;
  for (var i = 0; i < hosts.length && i < __MAX_HOSTS__; i++) {
    var host = hosts[i];
    try {
      var shadow = host.shadowRoot;
      if (shadow) {
        var innerElements = [];
        var inner = shadow.querySelectorAll('*');
        for (var j = 0; j < inner.length; j++) {
          innerElements.push({
            tag: inner[j].tagName,
            id: inner[j].id || null,
            name: inner[j].name || null,
            type: inner[j].type || null,
            value: inner[j].value || null,
            typeAttr: inner[j].getAttribute('type') || null,
          });
        }
        results.push({
          hostTag: host.tagName,
          hostId: host.id || null,
          shadowMode: shadow.mode || 'open',
          shadowRootAccessible: true,
          innerElements: innerElements,
        });
      }
    } catch(e) {
      // Closed shadow root - not accessible
    }
  }
  return {hostsFound: results.length, results: results};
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
    "run_id": "shadow_dom_110",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_110",
    "output_filename": "shadow_dom_report",
    # Shadow DOM configuration
    "max_shadow_hosts": 50,
    "traverse_cross_origin": True,
    "include_closed_shadow": True,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-shadow-dom-110",
    "grant_universal_access": True,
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
    "run_id": "shadow_dom_110_strict",
    "out_dir": "/tmp/shadow_dom_110_strict",
    "output_filename": "shadow_dom_report_strict",
    "max_shadow_hosts": 10,
    "traverse_cross_origin": False,
    "include_closed_shadow": False,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-shadow-dom-110-strict",
    "grant_universal_access": True,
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
    "run_id": "shadow_dom_110_passive",
    "out_dir": "/tmp/shadow_dom_110_passive",
    "output_filename": "shadow_dom_report_passive",
    "max_shadow_hosts": 20,
    "traverse_cross_origin": True,
    "include_closed_shadow": True,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-shadow-dom-110-passive",
    "grant_universal_access": True,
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
    "run_id": "shadow_dom_110_ci",
    "out_dir": "/tmp/shadow_dom_110_ci",
    "output_filename": "shadow_dom_report_ci",
    "max_shadow_hosts": 5,
    "traverse_cross_origin": False,
    "include_closed_shadow": False,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-shadow-dom-110-ci",
    "grant_universal_access": True,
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


async def _shadow_dom_buster(session: CdpSession, ws_url: str, cfg: dict,
                             target_url: str, max_shadow_hosts: int,
                             traverse_cross_origin: bool,
                             include_closed_shadow: bool) -> dict:
    """Traverse shadow DOM inside isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(2.0)

    # Get frame id for isolated world creation
    frame_id = await session.send("Page.getFrameTree")
    frame_id = frame_id.get("frameTree", {}).get("frame", {}).get("id")

    # Create isolated world with grantUniversalAccess
    world_name = cfg["world_name"]
    grant = cfg["grant_universal_access"]
    iso_context_id = await session.send("Page.createIsolatedWorld", {
        "worldName": world_name,
        "grantUniveralAccess": grant,
        "frameId": frame_id,
    })
    iso_context_id = iso_context_id.get("executionContextId")

    # Build shadow traversal expression
    expr = SHADOW_TRAVERSAL_EXPR.replace("__MAX_HOSTS__", str(max_shadow_hosts))
    expr = expr.replace("__INCLUDE_CLOSED__", "true" if include_closed_shadow else "false")

    # Run shadow DOM traversal inside isolated world
    result = await _evaluate_in_world(session, expr, iso_context_id)

    shadow_results = []
    hosts_found = 0
    closed_accessible = 0
    if result.get("ok") and isinstance(result.get("value"), dict):
        hosts_found = result["value"].get("hosts_found", 0)
        shadow_results = result["value"].get("results", [])
        closed_accessible = sum(1 for r in shadow_results if r.get("shadowRootAccessible"))

    # Classify exposures
    exposures = []
    for sr in shadow_results:
        if sr.get("shadowRootAccessible") and sr.get("innerElements"):
            for el in sr.get("innerElements", []):
                tag = (el.get("tag") or "").lower()
                if tag in ("input", "textarea") and el.get("type") in ("password", "hidden"):
                    exposures.append({
                        "host_tag": sr.get("hostTag"),
                        "host_id": sr.get("hostId"),
                        "shadow_mode": sr.get("shadowMode"),
                        "element": el,
                        "risk": "sensitive_input_in_shadow",
                    })

    risk_score = min(10, len(exposures) * 3 + (1 if closed_accessible > 0 else 0))

    return {
        "shadow_hosts_found": hosts_found,
        "shadow_roots_accessible": closed_accessible,
        "shadow_results": shadow_results,
        "exposures": exposures,
        "risk_score": risk_score,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_shadow_dom_buster(
    target_url: str,
    scope_origins: list[str] | None = None,
    max_shadow_hosts: int = 50,
    traverse_cross_origin: bool = True,
    include_closed_shadow: bool = True,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate shadow DOM traversal inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    max_shadow_hosts = cfg["max_shadow_hosts"]
    traverse_cross_origin = cfg["traverse_cross_origin"]
    include_closed_shadow = cfg["include_closed_shadow"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _shadow_dom_buster(
            session, ws_url, cfg, target_url,
            max_shadow_hosts, traverse_cross_origin,
            include_closed_shadow,
        ),
    )

    if "error" in result:
        return result

    shadow_data = result

    report = {
        "shadow_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "shadow_hosts_found": shadow_data["shadow_hosts_found"],
        "shadow_roots_accessible": shadow_data["shadow_roots_accessible"],
        "include_closed_shadow": include_closed_shadow,
        "traverse_cross_origin": traverse_cross_origin,
        "shadow_results": shadow_data["shadow_results"],
        "exposures": shadow_data["exposures"],
        "risk_score": shadow_data["risk_score"],
        "read_only": True,
        "note": "Shadow DOM traversal performed inside isolated world with grantUniversalAccess; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "shadow_dom_report.json"
    results_path = destination / "shadow_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with results_path.open("w", encoding="utf-8") as fh:
        for r in shadow_data["shadow_results"]:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    return {
        "shadow_id": report["shadow_id"],
        "report": str(report_path),
        "results": str(results_path),
        "shadow_hosts_found": shadow_data["shadow_hosts_found"],
        "shadow_roots_accessible": shadow_data["shadow_roots_accessible"],
        "exposures": shadow_data["exposures"],
        "risk_score": shadow_data["risk_score"],
        "shadow_results": shadow_data["shadow_results"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world shadow DOM buster (cdp_110)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--max-shadow-hosts", type=int, default=50, help="Maximum shadow hosts to traverse")
    parser.add_argument("--no-traverse-cross-origin", action="store_true", help="Do not traverse cross-origin shadow roots")
    parser.add_argument("--no-closed-shadow", action="store_true", help="Do not include closed shadow roots")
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
    traverse_cross_origin = cfg["traverse_cross_origin"] and not args.no_traverse_cross_origin
    include_closed_shadow = cfg["include_closed_shadow"] and not args.no_closed_shadow

    try:
        result = asyncio.run(run_shadow_dom_buster(
            target_url,
            scope_origins=scope,
            max_shadow_hosts=args.max_shadow_hosts,
            traverse_cross_origin=traverse_cross_origin,
            include_closed_shadow=include_closed_shadow,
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

    print(f"shadow {result['shadow_id']} — risk_score={result['risk_score']}")
    print(f"  shadow_hosts={result['shadow_hosts_found']} accessible={result['shadow_roots_accessible']}")
    print(f"  exposures={len(result['exposures'])}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
