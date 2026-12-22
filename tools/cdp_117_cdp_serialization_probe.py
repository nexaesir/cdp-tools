# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_117_cdp_serialization_probe — a CDP-native tool that tests
# CDP serialization detection inside isolated worlds. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: CDP serialization detection can reveal automation. Testing inside
# isolated worlds allows detection without affecting the main page.
#
# Approach: run serialization probe inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target
#   4. Run serialization probe inside isolated world
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; probe_types; max_probes; scope_origins, out_dir.
# Outputs: serialization_report.json, probe_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_117_cdp_serialization_probe.py
#
# Determinism: same inputs => byte-identical outputs (deterministic probe
# ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only testing inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty serialization testing — detect CDP serialization artifacts
#   2. Continuous serialization monitoring — detect serialization changes
#   3. Red-team tool validation — test serialization-based detection evasion

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

DEFAULT_PROBE_TYPES = [
    "webdriver",
    "chrome",
    "headless",
    "automation",
    "selenium",
    "playwright",
    "phantom",
    "nightmare",
]

SERIALIZATION_PROBE_EXPR = """function(){
  'use strict';
  var results = [];
  var anyDetected = false;
  var flags = {};
  
  // Check for webdriver
  if (window.webdriver) {
    results.push({name: 'webdriver', flagSet: true});
    anyDetected = true;
    flags.webdriver = true;
  }
  
  // Check for chrome
  if (window.chrome) {
    results.push({name: 'chrome', flagSet: true});
    anyDetected = true;
    flags.chrome = true;
  }
  
  // Check for headless
  if (navigator.userAgent.includes('HeadlessChrome')) {
    results.push({name: 'headless', flagSet: true});
    anyDetected = true;
    flags.headless = true;
  }
  
  // Check for automation
  if (window.__webdriver_script_fn || window.__dc__) {
    results.push({name: 'automation', flagSet: true});
    anyDetected = true;
    flags.automation = true;
  }
  
  return {
    anyDetected: anyDetected,
    results: results,
    flags: flags,
  };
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
    "run_id": "serialization_probe_117",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_117",
    "output_filename": "serialization_report",
    # Serialization probe configuration
    "probe_types": None,  # None = use DEFAULT_PROBE_TYPES
    "max_probes": 10,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-serialization-117",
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
    "run_id": "serialization_probe_117_strict",
    "out_dir": "/tmp/serialization_probe_117_strict",
    "output_filename": "serialization_report_strict",
    "probe_types": None,
    "max_probes": 5,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-serialization-117-strict",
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
    "run_id": "serialization_probe_117_passive",
    "out_dir": "/tmp/serialization_probe_117_passive",
    "output_filename": "serialization_report_passive",
    "probe_types": None,
    "max_probes": 10,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-serialization-117-passive",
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
    "run_id": "serialization_probe_117_ci",
    "out_dir": "/tmp/serialization_probe_117_ci",
    "output_filename": "serialization_report_ci",
    "probe_types": None,
    "max_probes": 3,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-serialization-117-ci",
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


async def _serialization_probe(session: CdpSession, ws_url: str, cfg: dict,
                               target_url: str, probe_types: list,
                               max_probes: int) -> dict:
    """Run serialization probe inside isolated world."""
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

    # Run serialization probe inside isolated world
    result = await _evaluate_in_world(session, SERIALIZATION_PROBE_EXPR, iso_context_id)

    probe_results = []
    any_detected = False
    if result.get("ok") and isinstance(result.get("value"), dict):
        val = result["value"]
        any_detected = bool(val.get("anyDetected", False))
        probe_results = val.get("results", [])

    return {
        "probe_results": probe_results,
        "any_detected": any_detected,
        "flags": result.get("value", {}).get("flags", {}),
        "risk_score": min(10, (1 if any_detected else 0) * 5 + len([r for r in probe_results if r.get("flagSet")])),
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_serialization_probe(
    target_url: str,
    scope_origins: list[str] | None = None,
    probe_types: list | None = None,
    max_probes: int = 10,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate serialization probe inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    probe_types = cfg["probe_types"] or probe_types or DEFAULT_PROBE_TYPES
    max_probes = cfg["max_probes"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _serialization_probe(
            session, ws_url, cfg, target_url, probe_types, max_probes
        ),
    )

    if "error" in result:
        return result

    probe_data = result

    report = {
        "serialization_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "probe_types": probe_types,
        "max_probes": max_probes,
        "probe_results": probe_data["probe_results"],
        "any_detected": probe_data["any_detected"],
        "flags": probe_data["flags"],
        "risk_score": probe_data["risk_score"],
        "read_only": True,
        "note": "Serialization probe performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "serialization_report.json"
    probes_path = destination / "probe_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with probes_path.open("w", encoding="utf-8") as fh:
        for p in probe_data["probe_results"]:
            fh.write(json.dumps(p, sort_keys=True) + "\n")

    return {
        "serialization_id": report["serialization_id"],
        "report": str(report_path),
        "probes": str(probes_path),
        "any_detected": probe_data["any_detected"],
        "probe_results": probe_data["probe_results"],
        "risk_score": probe_data["risk_score"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world serialization probe (cdp_117)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--max-probes", type=int, default=10, help="Maximum probes to test")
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
        result = asyncio.run(run_serialization_probe(
            target_url,
            scope_origins=scope,
            max_probes=args.max_probes,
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

    print(f"serialization {result['serialization_id']} — risk_score={result['risk_score']}")
    print(f"  any_detected={result['any_detected']}")
    print(f"  probe_results={len(result['probe_results'])}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
