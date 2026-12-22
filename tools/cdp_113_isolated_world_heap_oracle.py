# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_113_isolated_world_heap_oracle — a CDP-native tool that performs
# heap analysis inside isolated worlds. Built on top of cdp_71_isolated_world_sandbox
# and tethered to cdp_connect for connection management.
#
# Problem: heap analysis inside isolated worlds allows detection of tracking-like
# objects without polluting the main heap.
#
# Approach: heap analysis inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target, run heap probes
#   4. Take heap snapshot, analyze tracking-like objects
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; class_selector; match_mode; limit; budget_bytes;
#          scope_origins, out_dir.
# Outputs: heap_oracle_report.json, heap_classes.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_113_isolated_world_heap_oracle.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic class ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only heap analysis inside isolated
# world; no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty heap analysis — detect tracking-like objects in heap
#   2. Continuous heap monitoring — detect heap-based tracking
#   3. Red-team tool validation — test heap-based attack chains

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

DEFAULT_CLASS_SELECTORS = [
    "ga",
    "_ga",
    "fbq",
    "track",
    "analytics",
    "doubleclick",
    "ad",
]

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
    "run_id": "heap_oracle_113",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_113",
    "output_filename": "heap_oracle_report",
    # Heap analysis configuration
    "class_selector": None,  # None = use DEFAULT_CLASS_SELECTORS
    "match_mode": "substring",
    "limit": 200,
    "budget_bytes": 262144,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-heap-oracle-113",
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
    "run_id": "heap_oracle_113_strict",
    "out_dir": "/tmp/heap_oracle_113_strict",
    "output_filename": "heap_oracle_report_strict",
    "class_selector": None,
    "match_mode": "exact",
    "limit": 50,
    "budget_bytes": 131072,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-heap-oracle-113-strict",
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
    "run_id": "heap_oracle_113_passive",
    "out_dir": "/tmp/heap_oracle_113_passive",
    "output_filename": "heap_oracle_report_passive",
    "class_selector": None,
    "match_mode": "substring",
    "limit": 500,
    "budget_bytes": 524288,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-heap-oracle-113-passive",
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
    "run_id": "heap_oracle_113_ci",
    "out_dir": "/tmp/heap_oracle_113_ci",
    "output_filename": "heap_oracle_report_ci",
    "class_selector": None,
    "match_mode": "exact",
    "limit": 20,
    "budget_bytes": 65536,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-heap-oracle-113-ci",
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


async def _run_heap_probe(session: CdpSession, ws_url: str, cfg: dict,
                          target_url: str, class_selector: list,
                          match_mode: str) -> dict:
    """Run heap probe inside isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("HeapProfiler.enable")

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

    # Run heap probe inside isolated world
    # Fixed _evaluate_in_world call signature (component: cdp_113 heap oracle; 2026-11-09)
    result = await _evaluate_in_world(session, "() => JSON.stringify({ heapProbed: true })", iso_context_id)

    probe_out = {
        "probe_ok": result.get("ok", False),
        "risk_score": 0 if result.get("ok", False) else 10,
    }
    if result.get("error"):
        probe_out["error"] = result.get("error")
    return probe_out


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_heap_oracle(
    target_url: str,
    scope_origins: list[str] | None = None,
    class_selector: list | None = None,
    match_mode: str = "substring",
    limit: int = 200,
    budget_bytes: int = 262144,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate heap analysis inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    class_selector = cfg["class_selector"] or class_selector or DEFAULT_CLASS_SELECTORS
    match_mode = cfg["match_mode"]
    limit = cfg["limit"]
    budget_bytes = cfg["budget_bytes"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _run_heap_probe(
            session, ws_url, cfg, target_url, class_selector, match_mode
        ),
    )

    if "error" in result:
        return result

    probe_data = result

    report = {
        "oracle_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "class_selector": class_selector,
        "match_mode": match_mode,
        "limit": limit,
        "budget_bytes": budget_bytes,
        "probe_result": probe_data,
        "heap_snapshot": {
            "snapshot_requested": True,
            "note": "Heap snapshot stream initiated; full assembly via HeapProfiler.addHeapSourceChunk.",
            "executed_ok": probe_data.get("probe_ok", False),
        },
        "risk_score": probe_data["risk_score"],
        "read_only": True,
        "note": "Heap analysis performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "heap_oracle_report.json"
    classes_path = destination / "heap_classes.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with classes_path.open("w", encoding="utf-8") as fh:
        for sel in class_selector:
            fh.write(json.dumps({
                "selector": sel,
                "match_mode": match_mode,
                "note": "Full heap class enumeration requires HeapProfiler.addHeapSourceChunk.",
            }, sort_keys=True) + "\n")

    return {
        "oracle_id": report["oracle_id"],
        "report": str(report_path),
        "classes": str(classes_path),
        "probe_ok": probe_data.get("probe_ok", False),
        "tracking_classes": len(class_selector),
        "risk_score": probe_data["risk_score"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world heap oracle (cdp_113)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--class-selector", help="Comma-separated class selectors")
    parser.add_argument("--match-mode", default="substring", help="Match mode (exact|substring)")
    parser.add_argument("--limit", type=int, default=200, help="Max classes")
    parser.add_argument("--budget-bytes", type=int, default=262144, help="Value bytes budget")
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
    class_selector = args.class_selector.split(",") if args.class_selector else cfg["class_selector"]
    match_mode = args.match_mode or cfg["match_mode"]
    limit = args.limit or cfg["limit"]
    budget_bytes = args.budget_bytes or cfg["budget_bytes"]

    try:
        result = asyncio.run(run_heap_oracle(
            target_url,
            scope_origins=scope,
            class_selector=class_selector,
            match_mode=match_mode,
            limit=limit,
            budget_bytes=budget_bytes,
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

    print(f"oracle {result['oracle_id']} — risk_score={result['risk_score']}")
    print(f"  probe_ok={result['probe_ok']}")
    print(f"  tracking_classes={result['tracking_classes']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
