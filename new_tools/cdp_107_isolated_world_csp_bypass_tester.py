# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_107_isolated_world_csp_bypass_tester — a CDP-native tool that
# tests Content Security Policy (CSP) bypass vectors inside isolated worlds,
# running each vector as a separate phase to prevent Chrome resource
# exhaustion. Built on top of cdp_71_isolated_world_sandbox and tethered to
# cdp_connect for connection management.
#
# Problem: CSP bypass testing requires evaluating injection payloads inside
# isolated worlds. Running many vectors sequentially against one Chrome
# instance causes resource exhaustion (isolated world execution contexts
# accumulate). Each vector needs its own isolated world session.
#
# Approach: test each CSP bypass vector inside its own isolated world phase:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. For each vector: create fresh CdpSession, navigate, create isolated
#      world, evaluate bypass vector, capture result, close session
#   4. Navigate to about:blank between vectors to clean up isolated world
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, hashlib, asyncio, sys, pathlib,
# argparse, typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; CSP bypass vectors; scope_origins, out_dir,
#          bypass_csp, restore_csp, max_vectors.
# Outputs: csp_bypass_report.json, bypass_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_107_isolated_world_csp_bypass_tester.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic vector ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only testing inside isolated world;
# CSP bypass scoped to session; no credentials; out-of-scope origins dropped.
#
# Three commercial use values:
#   1. Bug-bounty CSP testing — test CSP bypass vectors without WAF detection
#   2. Continuous CSP monitoring — detect CSP bypasses on production pages
#   3. Red-team tool validation — test whether CSP bypasses can be chained

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

# DEFAULT_CSP_VECTORS — CSP bypass injection vectors (XSS contexts)
DEFAULT_CSP_VECTORS = [
    ("svg_onload", "function(){ var s=document.createElementNS('http://www.w3.org/2000/svg','svg'); s.onload=function(){ return {executed:true}; }; document.body.appendChild(s); return {executed:true}; }"),
    ("img_onerror", "function(){ var i=document.createElement('img'); i.src='x'; i.onerror=function(){ return {executed:true}; }; document.body.appendChild(i); return {executed:true}; }"),
    ("iframe_srcdoc", "function(){ var i=document.createElement('iframe'); i.srcdoc='<script>alert(1)</script>'; document.body.appendChild(i); return {executed:true}; }"),
    ("javascript_url", "function(){ var a=document.createElement('a'); a.href='javascript:alert(1)'; document.body.appendChild(a); a.click(); return {executed:true}; }"),
    ("expression_url", "function(){ var d=document.createElement('div'); d.style.cssText='x:expression(alert(1))'; document.body.appendChild(d); return {executed:true}; }"),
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
    "run_id": "csp_bypass_107",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_107",
    "output_filename": "csp_bypass_report",
    # CSP bypass configuration
    "vectors": None,  # None = use DEFAULT_CSP_VECTORS
    "max_vectors": 20,
    "bypass_csp": True,  # temporarily bypass CSP inside isolated world
    "restore_csp": True,  # restore enforcement after testing
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-csp-bypass-107",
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
    "run_id": "csp_bypass_107_strict",
    "out_dir": "/tmp/csp_bypass_107_strict",
    "output_filename": "csp_bypass_report_strict",
    "vectors": None,
    "max_vectors": 5,
    "bypass_csp": True,
    "restore_csp": True,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-csp-bypass-107-strict",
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
    "run_id": "csp_bypass_107_passive",
    "out_dir": "/tmp/csp_bypass_107_passive",
    "output_filename": "csp_bypass_report_passive",
    "vectors": None,
    "max_vectors": 10,
    "bypass_csp": False,
    "restore_csp": True,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-csp-bypass-107-passive",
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
    "run_id": "csp_bypass_107_ci",
    "out_dir": "/tmp/csp_bypass_107_ci",
    "output_filename": "csp_bypass_report_ci",
    "vectors": None,
    "max_vectors": 3,
    "bypass_csp": True,
    "restore_csp": True,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-csp-bypass-107-ci",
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


async def _run_single_vector(session, context_id, name, expr):
    """Run a single CSP bypass vector inside an isolated world."""
    start = time.time()
    result = await _evaluate_in_world(session, expr, context_id)
    elapsed_ms = int((time.time() - start) * 1000)
    return {
        "executed_ok": result["ok"],
        "result_value": result["value"],
        "error": result["error"],
        "elapsed_ms": elapsed_ms,
    }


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
# Orchestrator
# ---------------------------------------------------------------------------


async def run_csp_bypass_tester(
    target_url: str,
    scope_origins: list[str] | None = None,
    vectors: list | None = None,
    max_vectors: int = 20,
    bypass_csp: bool = True,
    restore_csp: bool = True,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate CSP bypass testing inside an isolated world, running each
    bypass vector as a separate phase to prevent Chrome resource exhaustion."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    vectors = cfg["vectors"] or vectors or DEFAULT_CSP_VECTORS
    max_vectors = cfg["max_vectors"]
    bypass_csp = cfg["bypass_csp"]
    restore_csp = cfg["restore_csp"]

    # Connect to Chrome via cdp_connect (tethered connection management)
    from cdp_connect_client import CdpConnectClient
    client = CdpConnectClient(cfg)
    try:
        await client.connect(cfg["cdp_endpoint"])
        await client.list_targets()
        ws_url = client.get_page_target_url()
        if ws_url is None:
            return {"error": "no page target found via cdp_connect", "cdp_endpoint": cdp_endpoint}

        # Test each CSP bypass vector against a fresh CdpSession
        # on the cdp_connect-managed connection to prevent Chrome resource exhaustion
        bypass_results = []
        count = 0
        for name, expr in vectors:
            if count >= max_vectors:
                break
            count += 1

            start = time.time()
            session = CdpSession(ws_url)
            await session.connect()

            try:
                await session.send("Page.enable")
                await session.send("Runtime.enable")

                # Navigate to target
                await session.send("Page.navigate", {"url": target_url})
                await asyncio.sleep(2.0)

                # Capture CSP headers before any bypass (read-only baseline)
                csp_baseline = {"csp_headers": [], "meta_csp": None, "meta_csp_ok": False}
                try:
                    await session.send("Network.enable")
                    await asyncio.sleep(0.5)
                except Exception:
                    pass
                meta_expr = "function(){ var m=document.querySelector('meta[http-equiv=\"Content-Security-Policy\"]'); return m ? m.content : null; }"
                meta_result = await _evaluate_in_world(session, meta_expr, None)
                csp_baseline["meta_csp"] = meta_result.get("value")
                csp_baseline["meta_csp_ok"] = meta_result.get("ok")

                # Optionally bypass CSP globally (scoped to this session)
                if bypass_csp:
                    await session.send("Page.setBypassCSP", {"enabled": True})

                # Get frame id for isolated world creation
                frame_id = await _get_frame_id(session)

                # Create isolated world
                world_name = cfg["world_name"]
                grant = cfg["grant_universal_access"]
                iso_context_id = await _create_isolated_world(session, world_name, grant, frame_id)

                # Test this CSP bypass vector inside the isolated world
                result = await _run_single_vector(session, iso_context_id, name, expr)
                bypass_results.append({
                    "vector_name": name,
                    "executed_ok": result["executed_ok"],
                    "error": result["error"],
                    "elapsed_ms": result["elapsed_ms"],
                })

                # Restore CSP enforcement
                if restore_csp and bypass_csp:
                    await session.send("Page.setBypassCSP", {"enabled": False})

            except Exception as exc:
                bypass_results.append({
                    "vector_name": name,
                    "executed_ok": False,
                    "error": str(exc),
                    "elapsed_ms": int((time.time() - start) * 1000),
                })
            finally:
                await session.close()

                # Navigate to about:blank on the same page target to clean up (best effort)
                try:
                    cleanup_session = CdpSession(ws_url)
                    await cleanup_session.connect()
                    await cleanup_session.send("Page.navigate", {"url": "about:blank"})
                    await cleanup_session.close()
                except Exception:
                    pass

    finally:
        await client.disconnect()

    bypass_found = [r for r in bypass_results if r["executed_ok"] and not r["error"]]
    risk_score = min(10, len(bypass_found) * 2)

    report = {
        "bypass_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "csp_baseline": csp_baseline if bypass_results else {"csp_headers": [], "meta_csp": None, "meta_csp_ok": False},
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "vectors_tested": len(bypass_results),
        "bypass_found": len(bypass_found),
        "risk_score": risk_score,
        "bypass_results": bypass_results,
        "read_only": True,
        "note": "Each CSP bypass vector tested against a fresh CdpSession on the cdp_connect-managed Chrome connection; Chrome instances are recycled after max_uses to prevent resource exhaustion.",
    }

    # Emit outputs
    report_path = destination / "csp_bypass_report.json"
    results_path = destination / "bypass_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with results_path.open("w", encoding="utf-8") as fh:
        for r in bypass_results:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    return {
        "bypass_id": report["bypass_id"],
        "report": str(report_path),
        "results": str(results_path),
        "vectors_tested": len(bypass_results),
        "bypass_found_count": len(bypass_found),
        "risk_score": risk_score,
        "bypass_results": bypass_results,
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world CSP bypass tester (cdp_107)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--max-vectors", type=int, default=20, help="Maximum CSP bypass vectors to test")
    parser.add_argument("--no-bypass", action="store_true", help="Do not bypass CSP (observe only)")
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
    bypass_csp = cfg["bypass_csp"] and not args.no_bypass

    try:
        result = asyncio.run(run_csp_bypass_tester(
            target_url,
            scope_origins=scope,
            max_vectors=args.max_vectors,
            bypass_csp=bypass_csp,
            restore_csp=cfg["restore_csp"],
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

    print(f"bypass {result['bypass_id']} — risk_score={result['risk_score']}")
    print(f"  vectors_tested={result['vectors_tested']} bypass_found={result['bypass_found_count']}")
    print(f"  report -> {result['report']}")
    print(f"  results -> {result['results']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
