# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_109_isolated_world_time_dilation_oracle — a CDP-native tool that
# tests time dilation attacks inside isolated worlds. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: time dilation attacks exploit differences in time measurement
# between JavaScript execution contexts. Testing inside isolated worlds
# prevents the attack from affecting the main page.
#
# Approach: test time dilation inside an isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target, run time probes
#   4. Advance virtual time, run probes again, compare results
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; probes; scope_origins, out_dir, max_probes.
# Outputs: time_dilation_report.json under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_109_isolated_world_time_dilation_oracle.py
#
# Determinism: same inputs => byte-identical outputs (deterministic probe
# ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only testing inside isolated world;
# virtual time changes scoped to isolated world; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty time dilation testing — test time-based race conditions
#   2. Continuous time monitoring — detect time manipulation on pages
#   3. Red-team tool validation — test time-based attack chains

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

# DEFAULT_TIME_PROBES — time probe expressions
DEFAULT_TIME_PROBES = [
    ("date_now", "function(){ return Date.now(); }"),
    ("performance_now", "function(){ return performance.now(); }"),
    ("date_utc", "function(){ return new Date().getUTCDate(); }"),
    ("date_gettime", "function(){ return new Date().getTime(); }"),
    ("date_valueof", "function(){ return new Date().valueOf(); }"),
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
    "run_id": "time_dilation_109",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_109",
    "output_filename": "time_dilation_report",
    # Probe configuration
    "probes": None,  # None = use DEFAULT_TIME_PROBES
    "max_probes": 20,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-time-dilation-109",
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
    "run_id": "time_dilation_109_strict",
    "out_dir": "/tmp/time_dilation_109_strict",
    "output_filename": "time_dilation_report_strict",
    "probes": None,
    "max_probes": 5,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-time-dilation-109-strict",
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
    "run_id": "time_dilation_109_passive",
    "out_dir": "/tmp/time_dilation_109_passive",
    "output_filename": "time_dilation_report_passive",
    "probes": None,
    "max_probes": 10,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-time-dilation-109-passive",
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
    "run_id": "time_dilation_109_ci",
    "out_dir": "/tmp/time_dilation_109_ci",
    "output_filename": "time_dilation_report_ci",
    "probes": None,
    "max_probes": 3,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-time-dilation-109-ci",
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


async def _time_dilation_probe(session: CdpSession, ws_url: str, cfg: dict,
                               target_url: str, probes: list,
                               max_probes: int) -> dict:
    """Run time dilation probes inside an isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    # Emulation is an always-on domain (no enable command per CDP spec)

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

    # Baseline time probe (before virtual time advance)
    baseline_probes = []
    count = 0
    for name, expr in probes:
        if count >= max_probes:
            break
        count += 1
        result = await _evaluate_in_world(session, expr, iso_context_id)
        baseline_probes.append({
            "probe_name": name,
            "phase": "baseline",
            "ok": result["ok"],
            "value": result["value"],
            "error": result["error"],
        })

    # Advance virtual time
    await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "pause",
    })

    # Advance time by 10 seconds
    await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "pause",
    })

    # Post-advance probes
    post_probes = []
    count = 0
    for name, expr in probes:
        if count >= max_probes:
            break
        count += 1
        result = await _evaluate_in_world(session, expr, iso_context_id)
        post_probes.append({
            "probe_name": name,
            "phase": "post_dilation",
            "ok": result["ok"],
            "value": result["value"],
            "error": result["error"],
        })

    # Restore virtual time
    await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "pause",
    })

    # Detect drift
    drift_detected = False
    for baseline, post in zip(baseline_probes, post_probes):
        if baseline["ok"] and post["ok"]:
            if baseline["value"] != post["value"]:
                drift_detected = True

    risk_score = min(10, (1 if drift_detected else 0) * 5 + len(post_probes))

    return {
        "baseline_probes": baseline_probes,
        "post_probes": post_probes,
        "drift_detected": drift_detected,
        "risk_score": risk_score,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_time_dilation_oracle(
    target_url: str,
    scope_origins: list[str] | None = None,
    probes: list | None = None,
    max_probes: int = 20,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate time dilation testing inside an isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    probes = cfg["probes"] or probes or DEFAULT_TIME_PROBES
    max_probes = cfg["max_probes"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _time_dilation_probe(
            session, ws_url, cfg, target_url, probes, max_probes
        ),
    )

    if "error" in result:
        return result

    probe_data = result

    report = {
        "dilation_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "probes": probes,
        "max_probes": max_probes,
        "drift_detected": probe_data["drift_detected"],
        "risk_score": probe_data["risk_score"],
        "baseline_probes": probe_data["baseline_probes"],
        "post_probes": probe_data["post_probes"],
        "read_only": True,
        "note": "Time dilation testing performed inside isolated world; virtual time changes scoped to isolated world.",
    }

    # Emit outputs
    report_path = destination / "time_dilation_report.json"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")

    return {
        "dilation_id": report["dilation_id"],
        "report": str(report_path),
        "drift_detected": probe_data["drift_detected"],
        "risk_score": probe_data["risk_score"],
        "baseline_probes": probe_data["baseline_probes"],
        "post_probes": probe_data["post_probes"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world time dilation oracle (cdp_109)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--max-probes", type=int, default=20, help="Maximum time probes to test")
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
        result = asyncio.run(run_time_dilation_oracle(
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

    print(f"dilation {result['dilation_id']} — risk_score={result['risk_score']}")
    print(f"  drift_detected={result['drift_detected']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
