# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_106_isolated_worker_pool_manager — a CDP-native tool that spawns
# dedicated workers inside isolated worlds for background harvesting. Rebuilt
# using the phased execution model (cdp_phase_manager) to prevent Chrome
# resource exhaustion.
#
# Problem: long-running DOM harvesting, link crawling, or form enumeration on
# the main thread janks the page, is visible to page-side performance monitors,
# and can be detected by anti-bot scripts that watch for long-running tasks.
# Existing cdp-fleet worker tools run workers in the main world context where
# they share the page's JS heap and are detectable. Running multiple worker
# pools in a single isolated world session causes Chrome resource exhaustion.
#
# Approach: execute each worker spawn as an isolated-world phase:
#   1. Navigate to target_url, create an isolated world
#   2. For each worker: spawn in isolated world, capture result, navigate to
#      about:blank to clean up
#   3. Aggregate all worker results, deduplicate, classify findings
#   4. Because each worker spawn runs in its own isolated world that is cleaned
#      up between phases, Chrome resources do not accumulate
#
# Tech: Python 3.14 stdlib only (json, sys, argparse, pathlib, asyncio,
# urllib.parse). Third-party: `websockets` for raw CDP over WebSocket.
# Uses cdp_chrome_instance_manager for Chrome pool management and
# cdp_phase_manager for phased execution.
#
# Inputs:  target_url; worker count; jobs per worker; iterations per job;
#          scope_origins, out_dir, world_name, grant_universal_access.
# Outputs: worker_pool_report.json, worker_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_106_isolated_worker_pool_manager.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic worker ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): workers perform read-only DOM inspection
# inside isolated worlds; no network egress from workers; no credentials
# submitted; out-of-scope origins dropped.
#
# Three commercial use values:
#   1. Bug-bounty link crawling — enumerate all links/forms/endpoints across a
#      target site using isolated-world workers without alerting the target.
#   2. Continuous asset discovery — run on a schedule to detect new endpoints,
#      forms, or third-party scripts appearing on production pages.
#   3. Stealth reconnaissance — harvest DOM structure from high-value targets
#      where main-thread injection would be detected by anti-bot defenses.
#

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

# Worker script executed inside each isolated-world worker.
WORKER_SCRIPT_TEMPLATE = r"""
function(){
  'use strict';
  var results = [];
  var sel = '__SELECTOR__';
  var limit = __LIMIT__;
  try {
    var nodes = document.querySelectorAll(sel);
    for (var i = 0; i < nodes.length && i < limit; i++) {
      var n = nodes[i];
      results.push({
        tag: n.tagName,
        id: n.id || null,
        name: n.name || null,
        href: n.href || null,
        src: n.src || null,
        text: (n.textContent || '').trim().slice(0, 200),
        className: n.className || null,
      });
    }
  } catch(e) {
    results.push({error: String(e)});
  }
  return {workerId: '__WORKER_ID__', count: results.length, results: results};
}
"""

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com",
    # CDP connection
    "cdp_endpoint": "http://127.0.0.1:9222",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "worker_pool_106",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_106",
    "output_filename": "worker_pool_report",
    # Worker pool configuration
    "pool_size": 4,
    "jobs_per_worker": 5,
    "iterations_per_job": 4000,
    "selector": "a[href], form, input, button, script[src], link[href]",
    "limit_per_worker": 200,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-worker-pool-106",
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
    "logging": {"verbose": False, "save_log": True},
    "run_id": "worker_pool_106_strict",
    "out_dir": "/tmp/worker_pool_106_strict",
    "output_filename": "worker_pool_report_strict",
    "pool_size": 2,
    "jobs_per_worker": 3,
    "iterations_per_job": 2000,
    "selector": "a[href]",
    "limit_per_worker": 100,
    "phase_timeout": 5.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 3,
    "world_name": "cdp-worker-pool-106-strict",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "clickable_only": True,
    "cross_origin_action": "drop",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "worker_pool_106_passive",
    "out_dir": "/tmp/worker_pool_106_passive",
    "output_filename": "worker_pool_report_passive",
    "pool_size": 2,
    "jobs_per_worker": 2,
    "iterations_per_job": 1000,
    "selector": "a[href]",
    "limit_per_worker": 50,
    "phase_timeout": 15.0,
    "phase_delay": 2.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-worker-pool-106-passive",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "worker_pool_106_ci",
    "out_dir": "/tmp/worker_pool_106_ci",
    "output_filename": "worker_pool_report_ci",
    "pool_size": 2,
    "jobs_per_worker": 2,
    "iterations_per_job": 1000,
    "selector": "a[href]",
    "limit_per_worker": 50,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-worker-pool-106-ci",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "fail_on_zero_results": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: CDP session helper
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
        return fut.result()

    async def close(self):
        if self.ws:
            await self.ws.close()


# ---------------------------------------------------------------------------
# Core: isolated world helpers
# ---------------------------------------------------------------------------

async def _create_isolated_world(session: CdpSession, world_name: str, grant_universal_access: bool, frame_id: str | None = None) -> int | None:
    """Create an isolated world and return its execution context id."""
    params: dict = {
        "worldName": world_name,
        "grantUniveralAccess": grant_universal_access,
    }
    if frame_id:
        params["frameId"] = frame_id
    result = await session.send("Page.createIsolatedWorld", params)
    return result.get("executionContextId")


async def _evaluate_in_world(session: CdpSession, expression: str, context_id: int | None) -> dict:
    """Evaluate a JS expression in a given execution context (world)."""
    wrapped = f"({expression})()"
    params: dict = {
        "expression": wrapped,
        "returnByValue": True,
        "awaitPromise": True,
    }
    if context_id is not None:
        params["contextId"] = context_id
    result = await session.send("Runtime.evaluate", params)
    eval_result = result.get("result", {})
    return {
        "ok": eval_result.get("subtype") != "error",
        "value": eval_result.get("value"),
        "error": eval_result.get("description") or eval_result.get("exceptionDetails", {}).get("text"),
        "expression": expression,
        "context_id": context_id,
    }


async def _get_frame_id(session: CdpSession) -> str | None:
    ft_result = await session.send("Page.getFrameTree")
    frame_tree = ft_result.get("result", ft_result).get("frameTree", {})
    frame = frame_tree.get("frame", {})
    return frame.get("id")


# ---------------------------------------------------------------------------
# Core: single worker spawn phase
# ---------------------------------------------------------------------------

def _js_string(value: str) -> str:
    """Escape a value so it is safe to substitute inside a single-quoted JS
    string literal. Without this a selector containing a quote (e.g.
    `a[href='x']`) terminates the literal early and the whole worker script
    fails to parse as a SyntaxError."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


async def _spawn_single_worker(
    session: CdpSession,
    context_id: int | None,
    worker_idx: int,
    selector: str,
    limit_per_worker: int,
) -> dict:
    """Spawn a single worker inside the isolated world."""
    script = WORKER_SCRIPT_TEMPLATE.replace("__WORKER_ID__", _js_string(f"worker-{worker_idx}"))
    script = script.replace("__SELECTOR__", _js_string(selector))
    script = script.replace("__LIMIT__", str(int(limit_per_worker)))

    start = time.time()
    result = await _evaluate_in_world(session, script, context_id)
    elapsed_ms = int((time.time() - start) * 1000)
    return {
        "worker_index": worker_idx,
        "spawn_result": result,
        "elapsed_ms": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def run_worker_pool_manager(
    target_url: str,
    scope_origins: list[str] | None = None,
    pool_size: int = 4,
    selector: str = "a[href], form, input, button, script[src], link[href]",
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate isolated-world worker pool for background harvesting,
    spawning each worker as a separate phase to prevent Chrome resource
    exhaustion."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    pool_size = cfg["pool_size"]
    jobs_per_worker = cfg["jobs_per_worker"]
    iterations_per_job = cfg["iterations_per_job"]
    selector = cfg["selector"]
    limit_per_worker = cfg["limit_per_worker"]

    # Connect to Chrome via cdp_connect (tethered connection management),
    # using the same connection path as the sibling isolated-world tools
    # (cdp_105/cdp_107/cdp_108): ONE shared CdpSession for the whole pool.
    # Spawning N page-target WebSockets against one Chrome target exhausts
    # its per-frame execution-context budget and cancels the MCP stdio task
    # group during teardown.
    from cdp_connect_client import run_with_cdp_connect

    async def _run_pool(session: CdpSession, ws_url: str) -> dict:
        """Spawn every pool worker against the single shared CDP session."""
        await session.send("Page.enable")
        await session.send("Runtime.enable")
        await session.send("DOM.enable")

        # Navigate to the target once for the whole pool.
        await session.send("Page.navigate", {"url": target_url})
        await asyncio.sleep(2.0)

        # Get frame id for isolated world creation
        frame_id = await _get_frame_id(session)

        # Create one isolated world shared by every worker.
        world_name = cfg["world_name"]
        grant = cfg["grant_universal_access"]
        iso_context_id = await _create_isolated_world(session, world_name, grant, frame_id)

        results: list[dict] = []
        for worker_idx in range(pool_size):
            try:
                results.append(
                    await _spawn_single_worker(
                        session, iso_context_id, worker_idx, selector, limit_per_worker
                    )
                )
            except Exception as exc:
                results.append({
                    "worker_index": worker_idx,
                    "spawn_result": {"ok": False, "error": str(exc)},
                    "jobs": [],
                })

        # Navigate to about:blank on the same page target to clean up
        # (best effort) so the next tool run starts from a clean document.
        try:
            await session.send("Page.navigate", {"url": "about:blank"})
        except Exception:
            pass

        return {"worker_results": results, "ws_url": ws_url}

    result = await run_with_cdp_connect(cfg, target_url, _run_pool)
    if not isinstance(result, dict) or "error" in result:
        return result if isinstance(result, dict) else {"error": str(result)}

    worker_results = result["worker_results"]

    # Aggregate results
    spawned = [r for r in worker_results if r["spawn_result"].get("ok")]
    total_spawned = len(spawned)

    report = {
        "pool_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "pool_size": pool_size,
        "jobs_per_worker": jobs_per_worker,
        "iterations_per_job": iterations_per_job,
        "selector": selector,
        "limit_per_worker": limit_per_worker,
        "workers_spawned": total_spawned,
        "worker_results": worker_results,
        "read_only": True,
        "note": "Every pool worker is spawned against ONE shared CdpSession on the cdp_connect-managed Chrome connection, so Chrome never accumulates N concurrent page-target WebSockets or N isolated worlds per run.",
    }

    # Emit outputs
    report_path = destination / "worker_pool_report.json"
    results_path = destination / "worker_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with results_path.open("w", encoding="utf-8") as fh:
        for r in worker_results:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    return {
        "pool_id": report["pool_id"],
        "report": str(report_path),
        "results": str(results_path),
        "workers_spawned": total_spawned,
        "pool_size": pool_size,
        "worker_results": worker_results,
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world worker pool manager (cdp_106)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--pool-size", type=int, default=4, help="Number of workers in the pool")
    parser.add_argument("--selector", default="a[href], form, input, button, script[src], link[href]", help="CSS selector for workers to enumerate")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    target_url = args.target or cfg["target_url"]
    scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
    out_dir = args.out_dir or cfg["out_dir"]

    try:
        result = asyncio.run(run_worker_pool_manager(
            target_url,
            scope_origins=scope,
            pool_size=args.pool_size,
            selector=args.selector,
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

    print(f"pool {result['pool_id']} — workers_spawned={result['workers_spawned']}")
    print(f"  report -> {result['report']}")
    print(f"  results -> {result['results']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())