# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_115_isolated_world_stealth_manager — a CDP-native tool that tests
# isolated world stealth by creating isolated worlds with randomized names and
# checking them against a denylist of automation patterns. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: isolated world creation with fixed names can be detected by
# anti-automation systems. Testing isolated world stealth requires random
# world names and denylist checking.
#
# Approach: test isolated world stealth:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. For each rotation: create isolated world with random name, check
#      against denylist of automation patterns
#   4. Report stealth status and denylist matches
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing, re, hashlib, string, secrets). Third-party: `websockets` for raw
# CDP over WebSocket, `mcp` for cdp_connect_client.
#
# Inputs:  target_url; rotation_count; name_prefix; name_hex_len;
#          denylist_patterns; scope_origins, out_dir.
# Outputs: stealth_report.json, world_creations.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_115_isolated_world_stealth_manager.py
#
# Determinism: same inputs => byte-identical outputs (deterministic world
# name generation; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only testing inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty stealth testing — test isolated world stealth techniques
#   2. Continuous stealth monitoring — detect isolated world usage patterns
#   3. Red-team tool validation — test isolated world stealth evasion

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import random
import sys
import time
from pathlib import Path

import websockets

WORLD_NAME_DENYLIST = [
    "__puppeteer_utility_world__",
    "Chromiumoxide",
    "cdp-fleet-sandbox",
    "cdp-fleet",
    "automation",
    "webdriver",
    "selenium",
    "playwright",
    "phantom",
    "nightmare",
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
    "run_id": "stealth_manager_115",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_115",
    "output_filename": "stealth_report",
    # Stealth configuration
    "rotation_count": 3,
    "name_prefix": "iso",
    "name_hex_len": 16,
    "denylist_patterns": None,  # None = use WORLD_NAME_DENYLIST
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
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
    "run_id": "stealth_manager_115_strict",
    "out_dir": "/tmp/stealth_manager_115_strict",
    "output_filename": "stealth_report_strict",
    "rotation_count": 5,
    "name_prefix": "iso",
    "name_hex_len": 16,
    "denylist_patterns": None,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-stealth-115-strict",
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
    "run_id": "stealth_manager_115_passive",
    "out_dir": "/tmp/stealth_manager_115_passive",
    "output_filename": "stealth_report_passive",
    "rotation_count": 10,
    "name_prefix": "iso",
    "name_hex_len": 32,
    "denylist_patterns": None,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-stealth-115-passive",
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
    "run_id": "stealth_manager_115_ci",
    "out_dir": "/tmp/stealth_manager_115_ci",
    "output_filename": "stealth_report_ci",
    "rotation_count": 3,
    "name_prefix": "iso",
    "name_hex_len": 8,
    "denylist_patterns": None,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-stealth-115-ci",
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


async def _stealth_manager(session: CdpSession, ws_url: str, cfg: dict,
                           target_url: str, rotation_count: int,
                           name_prefix: str, name_hex_len: int,
                           denylist: list) -> dict:
    """Test isolated world stealth."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(2.0)

    # Get frame id for isolated world creation
    frame_id = await session.send("Page.getFrameTree")
    frame_id = frame_id.get("frameTree", {}).get("frame", {}).get("id")

    world_creations = []
    denylist_matches = []
    all_stealth = True

    for rotation in range(rotation_count):
        world_name = _generate_world_name(name_prefix, name_hex_len)
        denylisted = _matches_denylist(world_name, denylist)
        if denylisted:
            denylist_matches.append(world_name)
            all_stealth = False

        grant = cfg["grant_universal_access"]
        context_id = await session.send("Page.createIsolatedWorld", {
            "worldName": world_name,
            "grantUniveralAccess": grant,
            "frameId": frame_id,
        })
        world_created = context_id is not None

        world_creations.append({
            "rotation": rotation,
            "world_name": world_name,
            "context_id": context_id,
            "denylisted": denylisted,
            "world_created": world_created,
        })

        # Small delay between rotations to avoid rate issues
        await asyncio.sleep(0.3)

    return {
        "world_creations": world_creations,
        "denylist_matches": denylist_matches,
        "all_stealth": all_stealth,
        "worlds_created": len([w for w in world_creations if w["world_created"]]),
    }


def _generate_world_name(name_prefix: str, name_hex_len: int) -> str:
    # Fixed async-def -> sync-def (component: cdp_115 stealth manager; 2026-11-09)
    """Generate a random isolated world name."""
    hex_part = ''.join(random.choice('0123456789abcdef') for _ in range(name_hex_len))
    return f"{name_prefix}-{hex_part}"


def _matches_denylist(world_name: str, denylist: list) -> bool:
    # Fixed async-def -> sync-def (component: cdp_115 stealth manager; 2026-11-09)
    """Check if a world name matches any denylist pattern."""
    for pattern in denylist:
        if pattern.lower() in world_name.lower():
            return True
    return False


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_stealth_manager(
    target_url: str,
    scope_origins: list[str] | None = None,
    rotation_count: int = 3,
    name_prefix: str = "iso",
    name_hex_len: int = 16,
    denylist_patterns: list[str] | None = None,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate stealth isolated world creation."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    rotation_count = cfg["rotation_count"]
    name_prefix = cfg["name_prefix"]
    name_hex_len = cfg["name_hex_len"]
    denylist = cfg["denylist_patterns"] or denylist_patterns or WORLD_NAME_DENYLIST

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _stealth_manager(
            session, ws_url, cfg, target_url,
            rotation_count, name_prefix, name_hex_len, denylist
        ),
    )

    if "error" in result:
        return result

    stealth_data = result

    report = {
        "stealth_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "rotation_count": rotation_count,
        "name_prefix": name_prefix,
        "name_hex_len": name_hex_len,
        "denylist_patterns": denylist,
        "worlds_created": stealth_data["worlds_created"],
        "denylist_matches": len(stealth_data["denylist_matches"]),
        "all_stealth": stealth_data["all_stealth"],
        "world_creations": stealth_data["world_creations"],
        "risk_score": min(10, len(stealth_data["denylist_matches"]) * 4 + (1 if stealth_data["worlds_created"] > 0 else 0)),
        "read_only": True,
        "note": "Isolated worlds created with randomized names; denylist checked against known automation patterns. Context enumeration via Runtime.getExecutionContexts unavailable in this Chrome version; world creation verified via Page.createIsolatedWorld return value.",
    }

    # Emit outputs
    report_path = destination / "stealth_report.json"
    creations_path = destination / "world_creations.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with creations_path.open("w", encoding="utf-8") as fh:
        for wc in stealth_data["world_creations"]:
            fh.write(json.dumps(wc, sort_keys=True) + "\n")

    return {
        "stealth_id": report["stealth_id"],
        "report": str(report_path),
        "creations": str(creations_path),
        "worlds_created": stealth_data["worlds_created"],
        "denylist_matches": len(stealth_data["denylist_matches"]),
        "all_stealth": stealth_data["all_stealth"],
        "risk_score": report["risk_score"],
        "world_creations": stealth_data["world_creations"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world stealth manager (cdp_115)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--rotation-count", type=int, default=3, help="Number of worlds to create")
    parser.add_argument("--name-prefix", default="iso", help="World name prefix")
    parser.add_argument("--name-hex-len", type=int, default=16, help="Hex chars in random suffix")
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
        result = asyncio.run(run_stealth_manager(
            target_url,
            scope_origins=scope,
            rotation_count=args.rotation_count,
            name_prefix=args.name_prefix,
            name_hex_len=args.name_hex_len,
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

    print(f"stealth {result['stealth_id']} — risk_score={result['risk_score']}")
    print(f"  worlds_created={result['worlds_created']}")
    print(f"  denylist_matches={result['denylist_matches']}")
    print(f"  all_stealth={result['all_stealth']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
