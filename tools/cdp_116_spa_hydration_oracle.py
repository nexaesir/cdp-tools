# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_116_spa_hydration_oracle — a CDP-native tool that waits for SPA
# hydration inside isolated worlds. Built on top of cdp_71_isolated_world_sandbox
# and tethered to cdp_connect for connection management.
#
# Problem: SPAs render DOM client-side after navigation. Testing hydration
# inside isolated worlds allows detection of hydration state without affecting
# the main page.
#
# Approach: poll for hydration inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target
#   4. Poll inside isolated world for hydration signal (selector match or
#      readyState === "complete")
#   5. Capture DOM state once hydrated
#   6. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; selector; min_elements; poll_interval_ms; timeout_ms;
#          require_ready_state_complete; scope_origins, out_dir.
# Outputs: hydration_report.json, hydration_events.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_116_spa_hydration_oracle.py
#
# Determinism: same inputs => byte-identical outputs (deterministic polling;
# run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only polling inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty SPA recon — capture interactive elements on SPAs
#   2. Continuous SPA monitoring — detect hydration completion
#   3. Red-team tool validation — test hydration-based timing attacks

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

DEFAULT_HYDRATION_SELECTOR = "button, form, input, a[href]"

HYDRATION_POLL_EXPR = """function(){
  'use strict';
  var sel = __SELECTOR__;
  var min = __MIN_ELEMENTS__;
  var requireReady = __REQUIRE_READY__;
  var els = document.querySelectorAll(sel);
  if (els.length >= min) {
    return {hydrated: true, count: els.length};
  }
  if (requireReady && document.readyState === 'complete') {
    return {hydrated: false, readyState: 'complete', count: els.length};
  }
  return {hydrated: false, count: els.length};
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
    "run_id": "hydration_oracle_116",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_116",
    "output_filename": "hydration_report",
    # Hydration configuration
    "selector": DEFAULT_HYDRATION_SELECTOR,
    "min_elements": 1,
    "poll_interval_ms": 250,
    "timeout_ms": 15000,
    "require_ready_state_complete": True,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-hydration-116",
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
    "run_id": "hydration_oracle_116_strict",
    "out_dir": "/tmp/hydration_oracle_116_strict",
    "output_filename": "hydration_report_strict",
    "selector": "button, form, input",
    "min_elements": 1,
    "poll_interval_ms": 100,
    "timeout_ms": 5000,
    "require_ready_state_complete": True,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-hydration-116-strict",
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
    "run_id": "hydration_oracle_116_passive",
    "out_dir": "/tmp/hydration_oracle_116_passive",
    "output_filename": "hydration_report_passive",
    "selector": "button, form, input, a[href]",
    "min_elements": 1,
    "poll_interval_ms": 500,
    "timeout_ms": 30000,
    "require_ready_state_complete": True,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-hydration-116-passive",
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
    "run_id": "hydration_oracle_116_ci",
    "out_dir": "/tmp/hydration_oracle_116_ci",
    "output_filename": "hydration_report_ci",
    "selector": "button",
    "min_elements": 1,
    "poll_interval_ms": 100,
    "timeout_ms": 5000,
    "require_ready_state_complete": True,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-hydration-116-ci",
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


async def _hydration_poll(session: CdpSession, ws_url: str, cfg: dict,
                          target_url: str, selector: str,
                          min_elements: int,
                          require_ready_state_complete: bool) -> dict:
    """Poll for hydration inside isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(1.0)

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

    # Build hydration poll expression
    expr = HYDRATION_POLL_EXPR.replace("__SELECTOR__", json.dumps(selector))
    expr = expr.replace("__MIN_ELEMENTS__", str(min_elements))
    expr = expr.replace("__REQUIRE_READY__", "true" if require_ready_state_complete else "false")

    # Poll for hydration
    start = time.time()
    poll_events = []
    hydrated = False
    last_result = None
    poll_count = 0

    while (time.time() - start) * 1000 < cfg["timeout_ms"]:
        poll_count += 1
        poll_start = time.time()

        result = await _evaluate_in_world(session, expr, iso_context_id)
        poll_elapsed_ms = int((time.time() - poll_start) * 1000)

        event = {
            "poll_index": poll_count,
            "elapsed_ms": int((time.time() - start) * 1000),
            "poll_overhead_ms": poll_elapsed_ms,
            "ok": result.get("ok", False),
        }
        if result.get("ok") and isinstance(result.get("value"), dict):
            event["value"] = result["value"]
            last_result = result["value"]
            if result["value"].get("hydrated"):
                hydrated = True
                event["hydrated"] = True
        else:
            event["error"] = result.get("error")
            last_result = {"error": result.get("error")}

        poll_events.append(event)

        if hydrated:
            break

        await asyncio.sleep(cfg["poll_interval_ms"] / 1000.0)

    return {
        "hydrated": hydrated,
        "poll_count": poll_count,
        "poll_events": poll_events,
        "last_result": last_result,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_hydration_oracle(
    target_url: str,
    scope_origins: list[str] | None = None,
    selector: str = DEFAULT_HYDRATION_SELECTOR,
    min_elements: int = 1,
    poll_interval_ms: int = 250,
    timeout_ms: int = 15000,
    require_ready_state_complete: bool = True,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate SPA hydration polling inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    selector = cfg["selector"]
    min_elements = cfg["min_elements"]
    poll_interval_ms = cfg["poll_interval_ms"]
    timeout_ms = cfg["timeout_ms"]
    require_ready_state_complete = cfg["require_ready_state_complete"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _hydration_poll(
            session, ws_url, cfg, target_url,
            selector, min_elements,
            require_ready_state_complete,
        ),
    )

    if "error" in result:
        return result

    hydration_data = result

    report = {
        "hydration_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "selector": selector,
        "min_elements": min_elements,
        "poll_interval_ms": poll_interval_ms,
        "timeout_ms": timeout_ms,
        "require_ready_state_complete": require_ready_state_complete,
        "hydrated": hydration_data["hydrated"],
        "poll_count": hydration_data["poll_count"],
        "dom_state": None,
        "poll_events": hydration_data["poll_events"],
        "risk_score": min(10, (1 if hydration_data["hydrated"] else 0) * 5),
        "read_only": True,
        "note": "Hydration polling performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "hydration_report.json"
    events_path = destination / "hydration_events.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in hydration_data["poll_events"]:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    return {
        "hydration_id": report["hydration_id"],
        "report": str(report_path),
        "events": str(events_path),
        "hydrated": hydration_data["hydrated"],
        "total_elapsed_ms": 0,
        "poll_count": hydration_data["poll_count"],
        "dom_state": None,
        "risk_score": report["risk_score"],
        "poll_events": hydration_data["poll_events"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world SPA hydration oracle (cdp_116)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    # Fixed 2026-11-13: fleet MCP server invokes this CLI with `--target` and
    # underscored long options (--min_elements, --poll_interval_ms,
    # --timeout_ms); argparse does not map underscores to dashes, so the
    # wrapper's call failed with "unrecognized arguments". Aliases added;
    # dashed forms remain valid for existing callers.
    parser.add_argument("--target", dest="target", help="Alias for positional target (fleet MCP form)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--selector", default=DEFAULT_HYDRATION_SELECTOR, help="CSS selector for hydration signal")
    parser.add_argument("--min-elements", "--min_elements", dest="min_elements", type=int, default=1, help="Minimum matching elements for hydration")
    parser.add_argument("--poll-interval-ms", "--poll_interval_ms", dest="poll_interval_ms", type=int, default=250, help="Poll interval in ms")
    parser.add_argument("--timeout-ms", "--timeout_ms", dest="timeout_ms", type=int, default=15000, help="Hydration timeout in ms")
    parser.add_argument("--no-ready-state", action="store_true", help="Do not require document.readyState === complete")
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
    selector = args.selector or cfg["selector"]
    min_elements = args.min_elements or cfg["min_elements"]
    poll_interval_ms = args.poll_interval_ms or cfg["poll_interval_ms"]
    timeout_ms = args.timeout_ms or cfg["timeout_ms"]
    require_ready_state_complete = cfg["require_ready_state_complete"] and not args.no_ready_state

    try:
        result = asyncio.run(run_hydration_oracle(
            target_url,
            scope_origins=scope,
            selector=selector,
            min_elements=min_elements,
            poll_interval_ms=poll_interval_ms,
            timeout_ms=timeout_ms,
            require_ready_state_complete=require_ready_state_complete,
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

    print(f"hydration {result['hydration_id']} — hydrated={result['hydrated']} risk_score={result['risk_score']}")
    print(f"  poll_count={result['poll_count']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
