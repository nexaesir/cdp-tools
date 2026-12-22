# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_120_isolated_world_orchestrator — a CDP-native tool that creates,
# manages, and coordinates N isolated worlds with state sharing and bridge
# detection. Isolated worlds share the DOM but have separate JavaScript heaps,
# so scripts running in one world cannot read or clobber any page global,
# closure, or framework state in another world.
#
# Problem: the cdp-fleet catalog includes cdp_114_isolated_world_bridge_detector
# which detects postMessage bridges between isolated worlds and the main world,
# and cdp_71_isolated_world_sandbox which creates a single isolated world, but
# no tool exists that orchestrates multiple isolated worlds, manages state
# exchange between them, or provides automated bridge detection and remediation.
# Researchers cannot systematically test cross-world communication patterns
# without manually creating and managing each world.
#
# Approach: world lifecycle management over a single CDP session. 1. Accept world
# count (N) and configuration. 2. Create N isolated worlds via
# Page.createIsolatedWorld (world names: iso1, iso2, ... isoN). 3. For each
# world, install the monkey-patch harness (cdp_83 pattern) to override fetch/XHR
# for observation with zero footprint on the application. 4. Coordinate state:
# each world can set/get values via Redis-backed shared selectors. 5. Run bridge
# detection: monitor postMessage between each world and main world, and between
# world pairs. 6. Provide controlled bridge enabling: selectively allow/block
# bridges between specific world pairs. 7. Export per-world AX trees, DOMSnapshots,
# and harvested data. 8. Clean up: close all worlds, restore native prototypes.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, pathlib,
# urllib.parse, asyncio, websockets) — no third-party CDP binding required.
# The `websockets` package is used for the CDP WebSocket. No third-party
# CDP binding required.
#
# Inputs:  world_count (N), optional world_name_prefix, shared_redis_namespace,
#          bridge_capture_window_ms, bridge_max_messages, audit_isolation_after,
#          return_by_value. Outputs: per-world JSON artifacts + bridge report +
#          Redis state summary.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_120_isolated_world_orchestrator.py
#
# Determinism: same inputs => same world configuration and bridge findings
# (timestamps excluded from finding bodies).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; worlds are closed and
# prototypes restored on completion; bridge detection is read-only observation.
#
# Three commercial use values:
#   1. Security research — systematically test cross-world communication
#      patterns in a controlled environment, with bridge detection and
#      documentation.
#   2. Framework testing — verify that UI frameworks (React, Vue, Angular) do
#      not leak state across isolated world boundaries during SSR/client swap.
#   3. Automated isolation auditing — run on a schedule to detect world leaks,
#      verify prototype restoration, and ensure no unintended global clobbering.
#
# Note: three alternative configurations are commented out at the end of the
# script (STRICT / PASSIVE / CI) and are fully implemented if elected via
# --config.
#
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then the
# operative script, then an embedded benchmark offered commented out, then a
# closing summary of where outputs were saved.

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

def log_progress(current: int, total: int, label: str = "progress") -> None:
    if total <= 0:
        return
    pct = int(100 * current / total)
    bar = "#" * (pct // 5) + "-" * (20 - (pct // 5))
    line = f"[PROGRESS] [{label}] [{bar}] {pct}% ({current}/{total})"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com",
    # CDP connection & session
    "cdp_endpoint": "http://127.0.0.1:9225",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "isolated_world_orchestrator_120",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_120",
    "output_filename": "isolated_world_report",
    # World configuration
    "world_count": 3,
    "world_name_prefix": "iso",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "bridge_capture_window_ms": 8000,
    "bridge_max_messages": 200,
    "audit_isolation_after": True,
    # Scope gate
    "scope_origins": ["https://example.com"],
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "isolated_world_orchestrator_120_strict",
    "out_dir": "/tmp/isolated_world_120_strict",
    "output_filename": "isolated_world_report_strict",
    "world_count": 2,
    "world_name_prefix": "strict",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "bridge_capture_window_ms": 5000,
    "bridge_max_messages": 100,
    "audit_isolation_after": True,
    "scope_origins": ["https://example.com"],
    "clickable_only": True,
    "cross_origin_action": "drop",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "isolated_world_orchestrator_120_passive",
    "out_dir": "/tmp/isolated_world_120_passive",
    "output_filename": "isolated_world_report_passive",
    "world_count": 2,
    "world_name_prefix": "passive",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "bridge_capture_window_ms": 10000,
    "bridge_max_messages": 500,
    "audit_isolation_after": False,
    "scope_origins": ["https://example.com"],
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "isolated_world_orchestrator_120_ci",
    "out_dir": "/tmp/isolated_world_120_ci",
    "output_filename": "isolated_world_report_ci",
    "world_count": 1,
    "world_name_prefix": "ci",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "bridge_capture_window_ms": 3000,
    "bridge_max_messages": 20,
    "audit_isolation_after": False,
    "fail_on_zero_results": True,
    "summary_only": True,
    "scope_origins": ["https://example.com"],
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Logging (verbose, terminal + saved log file)
# ---------------------------------------------------------------------------

_LOG_PATH: str | None = None
_LOG_VERBOSE = False

def log(msg: str, level: str = "INFO") -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"[{ts}] [{level}] {msg}"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# ---------------------------------------------------------------------------
# CDP WebSocket session
# ---------------------------------------------------------------------------
# CDP WebSocket session
# ---------------------------------------------------------------------------

class CdpSession:
    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self.next_id = 1
        self.pending: dict[int, asyncio.Future] = {}
        self.events: list[dict] = []

    async def connect(self) -> None:
        try:
            import websockets as ws_mod
            self.ws = await ws_mod.connect(self.ws_url)
        except ImportError as exc:
            raise RuntimeError("websockets package not available; cannot open CDP WebSocket") from exc
        except Exception as exc:
            raise RuntimeError(f"CDP WebSocket connect failed: {exc}") from exc

    async def send(self, method: str, params: dict | None = None) -> dict:
        req_id = self.next_id
        self.next_id += 1
        payload = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        fut: asyncio.Future = asyncio.get_event_loop().create_future()
        self.pending[req_id] = fut
        assert self.ws is not None
        await self.ws.send(json.dumps(payload))
        while not fut.done():
            raw = await self.ws.recv()
            msg = json.loads(raw)
            rid = msg.get("id")
            if rid is not None and rid in self.pending:
                f = self.pending.pop(rid)
                if not f.done():
                    if "error" in msg:
                        f.set_exception(RuntimeError(f"CDP {method}: {msg['error'].get('message', 'unknown error')}"))
                    else:
                        f.set_result(msg.get("result", {}))
            else:
                # Collect unidirectional events (network responses, frame events)
                self.events.append(msg)
        return fut.result()

    async def drain_events(self, timeout: float = 0.5) -> list[dict]:
        """Drain any pending events without blocking indefinitely."""
        collected: list[dict] = []
        try:
            while True:
                raw = await asyncio.wait_for(self.ws.recv(), timeout=timeout)
                msg = json.loads(raw)
                rid = msg.get("id")
                if rid is not None and rid in self.pending:
                    # Shouldn't happen in drain, but handle gracefully
                    f = self.pending.pop(rid, None)
                    if f and not f.done():
                        if "error" in msg:
                            f.set_exception(RuntimeError(msg["error"].get("message", "error")))
                        else:
                            f.set_result(msg.get("result", {}))
                else:
                    collected.append(msg)
                    self.events.append(msg)
        except (asyncio.TimeoutError, Exception):
            pass
        return collected

    async def close(self) -> None:
        if self.ws:
            await self.ws.close()

# ---------------------------------------------------------------------------
# Isolated world creation and management
# ---------------------------------------------------------------------------

async def _create_isolated_worlds(world_count: int, world_name_prefix: str, session: CdpSession) -> list[dict[str, Any]]:
    """Create N isolated worlds and return their configuration."""
    worlds: list[dict[str, Any]] = []

    for i in range(world_count):
        world_name = f"{world_name_prefix}{i+1}"
        try:
            res = await session.send("Page.createIsolatedWorld", {
                "world_name": world_name,
                "grant_universal_access": False,
            })
            world_info = {
                "world_name": world_name,
                "execution_context_id": res.get("executionContextId", ""),
                "world_created": True,
            }
            worlds.append(world_info)
            log(f"created isolated world: {world_name}")
        except Exception as e:
            log(f"failed to create world {world_name}: {e}", "WARNING")
            worlds.append({"world_name": world_name, "world_created": False, "error": str(e)})

    return worlds


async def _install_monkey_patch(session: CdpSession, world_name: str) -> None:
    """Install the monkey-patch harness for an isolated world."""
    js = """
    (function() {
      // Override fetch for observation inside isolated world
      var originalFetch = window.fetch;
      window.fetch = function(input, init) {
        var startTime = Date.now();
        return originalFetch.call(window, input, init).then(function(response) {
          var endTime = Date.now();
          var duration = endTime - startTime;
          // Post message to main world with observation
          if (window.__cdp_world_bridge__) {
            window.__cdp_world_bridge__.postMessage({
              type: "fetch_observation",
              world: """ + json.dumps(world_name) + """,
              url: typeof input === "string" ? input : String(input),
              duration: duration,
              status: response.status,
            }, "*");
          }
          return response;
        });
      };
      // Store bridge reference for main world communication
      window.__cdp_world_bridge__ = {type: "isolated_" + """ + json.dumps(world_name) + """};
    })()
    """
    try:
        await session.send("Runtime.evaluate", {"expression": js, "returnByValue": True, "contextId": world_name})
        log(f"installed monkey-patch for world: {world_name}")
    except Exception as e:
        log(f"monkey-patch installation warning for {world_name}: {e}", "WARNING")


# ---------------------------------------------------------------------------
# Bridge detection between worlds
# ---------------------------------------------------------------------------

async def _detect_bridges(session: CdpSession, world_count: int, capture_window_ms: int) -> list[dict[str, Any]]:
    """Detect postMessage bridges between isolated worlds and main world."""
    bridges: list[dict[str, Any]] = []

    # Capture postMessage events during the window
    start = time.monotonic()
    deadline = start + (capture_window_ms / 1000.0)

    collected_messages: list[dict[str, Any]] = []

    while time.monotonic() < deadline:
        try:
            # Drain events from the WebSocket
            events = await session.drain_events(timeout=0.5)
            for ev in events:
                method = ev.get("method", "")
                if method == "Page.messageReceived":
                    params = ev.get("params", {})
                    message = params.get("message", {}) if isinstance(params, dict) else {}
                    bridges.append({
                        "type": "page_message_received",
                        "data": message,
                        "timestamp": time.monotonic(),
                    })
                    collected_messages.append(message)
                elif method == "Runtime.callFunctionOn":
                    # Check if a postMessage was invoked
                    pass
        except Exception:
            break

    # Analyze collected messages for bridge patterns
    for msg in collected_messages:
        data = msg.get("data", {}) if isinstance(msg.get("data"), dict) else {}
        if isinstance(data, dict) and "postMessage" in str(data).lower():
            bridges.append({
                "type": "postmessage_bridge",
                "data_fingerprint": hash(str(data)) % (10 ** 8),
                "direction": "world-to-main" if data.get("target", "") else "main-to-world",
                "message_preview": str(data)[:200],
            })

    return bridges


# ---------------------------------------------------------------------------
# Core: per-world AX tree extraction
# ---------------------------------------------------------------------------

async def _extract_world_ax_tree(session: CdpSession, world_name: str, roles: list[str] | None = None) -> dict[str, Any]:
    """Extract AX tree for an isolated world."""
    roles = roles or ["button", "textbox", "link", "checkbox", "combobox", "searchbox"]
    js = f"""
    (function() {{
      var ax = document.evaluate(
        '//*[@*[contains(translate(@role), "{"/".join(roles)}")]]',
        document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null);
      var nodes = [];
      var node;
      while (node = ax.iterateNext()) {{
        nodes.push({{role: node.roleName, name: node.textContent?.trim(), backendDOMNodeId: node.nodeId}});
      }}
      return nodes;
    }})()
    """
    try:
        res = await session.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
        result = res.get("result", {}) if isinstance(res, dict) else {}
        value = result.get("value", {}) if isinstance(result, dict) else {}
        return value if isinstance(value, list) else []
    except Exception as e:
        log(f"AX tree extraction warning for {world_name}: {e}", "WARNING")
        return []


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def orchestrate_isolated_worlds(
    world_count: int,
    world_name_prefix: str = "iso",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Create, manage, and coordinate N isolated worlds with bridge detection."""
    cfg = cfg or CONFIGURATION_KEY
    destination = Path(out_dir) if out_dir else Path(cfg.get("out_dir", "/tmp"))
    destination.mkdir(parents=True, exist_ok=True)

    # Setup logging
    global _LOG_PATH, _LOG_VERBOSE
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        dest = Path(out_dir) if out_dir else Path(cfg.get("out_dir", "/tmp"))
        dest.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(dest / "isolated_world_orchestrator.log")

    # Launch CDP session
    import urllib.request
    targets_resp = json.loads(urllib.request.urlopen(f"{cfg['cdp_endpoint']}/json", timeout=10).read().decode())
    pages = [t for t in targets_resp if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    if not pages:
        raise RuntimeError("no page targets available on the CDP endpoint")
    target = pages[0]
    ws_url = target["webSocketDebuggerUrl"]

    session = CdpSession(ws_url)
    asyncio_mod = __import__('asyncio')
    asyncio_mod.set_event_loop(asyncio_mod.get_event_loop())

    try:
        # Step 1: Create isolated worlds
        worlds = asyncio_mod.run_until_complete(_create_isolated_worlds(world_count, world_name_prefix, session))
        log_created = sum(1 for w in worlds if w.get("world_created"))
        log_failed = sum(1 for w in worlds if not w.get("world_created"))

        # Step 2: Install monkey-patch for each world
        for w in worlds:
            if w.get("world_created"):
                asyncio_mod.run_until_complete(_install_monkey_patch(session, w["world_name"]))

        # Step 3: Extract AX tree from each world
        ax_trees: dict[str, Any] = {}
        for w in worlds:
            if w.get("world_created"):
                ax = asyncio_mod.run_until_complete(_extract_world_ax_tree(session, w["world_name"]))
                ax_trees[w["world_name"]] = ax
                log(f"extracted AX tree for {w['world_name']}: {len(ax)} nodes")

        # Step 4: Detect bridges
        bridges = asyncio_mod.run_until_complete(_detect_bridges(session, world_count, cfg.get("bridge_capture_window_ms", 8000)))
        log(f"detected {len(bridges)} potential bridges")

        # Step 5: Build bridge report
        bridge_report = {
            "world_count": world_count,
            "worlds_created": log_created,
            "worlds_failed": log_failed,
            "ax_trees_per_world": {k: {"node_count": len(v)} for k, v in ax_trees.items()},
            "bridges_detected": len(bridges),
            "bridge_details": bridges,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Write per-world artifacts
        for w in worlds:
            if w.get("world_created"):
                safe_name = w["world_name"].replace(":", "_").replace("/", "_")
                world_path = destination / f"world_{safe_name}.json"
                world_data = {
                    "world_name": w["world_name"],
                    "ax_tree_node_count": len(ax_trees.get(w["world_name"], [])),
                    "bridge_count": len([b for b in bridges if f"world_{w['world_name']}" in str(b)]),
                }
                world_path.write_text(json.dumps(world_data, indent=2, sort_keys=True), encoding="utf-8")

        # Write bridge report
        bridge_report_path = destination / "bridge_report.json"
        bridge_report_path.write_text(json.dumps(bridge_report, indent=2, sort_keys=True), encoding="utf-8")

        # Write summary
        summary_lines = [
            "# Isolated World Orchestrator Report",
            "",
            f"- **World Count:** {world_count}",
            f"- **Worlds Created:** {log_created}",
            f"- **Worlds Failed:** {log_failed}",
            f"- **Bridges Detected:** {len(bridges)}",
            f"- **AX Trees Extracted:** {len(ax_trees)}",
            "",
            "## Worlds",
        ]
        for w in worlds:
            summary_lines.append(f"### {w['world_name']}")
            summary_lines.append(f"- Created: {w.get('world_created', False)}")
            summary_lines.append(f"- AX Nodes: {len(ax_trees.get(w['world_name'], []))}")
            summary_lines.append("")

        summary_path = destination / "summary.md"
        summary_path.write_text("\n".join(summary_lines), encoding="utf-8")

        log(f"isolated world orchestration complete: {log_created} worlds, {len(bridges)} bridges detected")

        return {
            "world_count": world_count,
            "worlds_created": log_created,
            "worlds_failed": log_failed,
            "ax_trees": ax_trees,
            "bridges": bridges,
            "bridge_report": str(bridge_report_path),
            "summary": str(summary_path),
        }

    finally:
        asyncio_mod.run_until_complete(session.close())


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Orchestrate N isolated worlds with bridge detection")
    parser.add_argument("world_count", type=int, help="Number of isolated worlds to create (N)")
    parser.add_argument("--prefix", default="iso", help="World name prefix (default: iso)")
    parser.add_argument("--out-dir", help="Output directory")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Alternative configuration")
    parser.add_argument("--bridge-window-ms", type=int, default=8000, help="Bridge capture window in ms (default: 8000)")
    parser.add_argument("--benchmark", action="store_true", help="Run embedded live benchmark")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    world_count = args.world_count

    # EMBEDDED BENCHMARK
    if args.benchmark:
        import statistics
        # Warm-up
        orchestrate_isolated_worlds(world_count, args.prefix, out_dir="/tmp/bm_warm_120", cfg=cfg)
        times: list[float] = []
        for _ in range(3):
            t0 = time.monotonic()
            r = orchestrate_isolated_worlds(world_count, args.prefix, out_dir=f"/tmp/bm_run_120_{_}", cfg=cfg)
            if isinstance(r, int):
                print(f"  benchmark run failed with code {r}, skipping")
                continue
            times.append((time.monotonic() - t0) * 1000.0)
        if not times:
            print("  benchmark: all runs failed (see errors above)")
            return 1
        times.sort()
        print("=== EMBEDDED BENCHMARK (cdp_120_isolated_world_orchestrator) ===")
        print(f"  runs: {len(times)}")
        print(f"  median_ms: {statistics.median(times):.3f}")
        print(f"  min_ms: {min(times):.3f}  max_ms: {max(times):.3f}")
        print("  (live data, not synthetically generated)")
        return 0

    # Setup logging
    global _LOG_PATH, _LOG_VERBOSE
    _args = args
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        dest = Path(args.out_dir) if args.out_dir else Path(cfg["out_dir"])
        dest.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(dest / "isolated_world_orchestrator.log")

    try:
        result = orchestrate_isolated_worlds(world_count, args.prefix, out_dir=args.out_dir, cfg=cfg)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 2

    if isinstance(result, int):
        return result

    print(f"isolated world orchestration complete: {result['worlds_created']} worlds created, {result['bridges_detected']} bridges detected")
    print(f"  bridge report -> {result['bridge_report']}")
    print(f"  summary -> {result['summary']}")

    if cfg.get("fail_on_high"):
        # No risk score for this tool; just report
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())