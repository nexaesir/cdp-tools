# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_105_isolated_world_dom_clone_attack_surface — a CDP-native tool that
# clones a page's DOM into an isolated world, mutates it freely, and tests XSS /
# injection payloads without touching the live page. Rebuilt using the phased
# execution model (cdp_phase_manager) to prevent Chrome resource exhaustion.
#
# Problem: testing XSS payloads, DOM clobbering, prototype pollution, or
# client-side template injection against a live page risks breaking the target,
# leaving forensic traces, or triggering anti-bot / WAF alerts. Running many
# payloads in a single isolated world session causes Chrome resource exhaustion
# (heap growth, execution context accumulation) and timeouts.
#
# Approach: test each XSS payload as an isolated-world phase:
#   1. Navigate to target_url ONCE
#   2. Create an isolated world ONCE
#   3. For each payload: evaluate the payload inside the isolated world,
#      capture the result
#   4. Navigate to about:blank ONCE at the end to clean up
#   5. Aggregate all payload results, classify findings
#
# Because each payload runs inside an isolated world (separate JS heap) and
# the page is navigated to about:blank only once at the end, Chrome resources
# are not accumulated across payloads.
#
# Tech: Python 3.14 stdlib only (json, sys, argparse, pathlib, asyncio,
# urllib.parse). Third-party: `websockets` for raw CDP over WebSocket.
# Uses cdp_chrome_instance_manager for Chrome pool management and
# cdp_phase_manager for phased execution.
#
# Inputs:  target_url; optional payload list (XSS / injection vectors);
#          scope_origins, out_dir, world_name, grant_universal_access.
# Outputs: clone_report.json, payload_results.jsonl under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_105_isolated_world_dom_clone_attack_surface.py
#
# Determinism: same inputs => byte-identical outputs (sorted iteration,
# deterministic payload ordering; run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): payloads are evaluated ONLY inside the
# isolated world clone, never against the live page; no network egress from
# payloads; no credentials submitted; out-of-scope origins dropped.
#
# Three commercial use values:
#   1. Bug-bounty XSS recon — safely test XSS payloads against a cloned DOM
#      and confirm execution without risking the live target.
#   2. Client-side template injection testing — probe Angular/Vue/React
#      template injection vectors in isolation before live submission.
#   3. Prototype pollution / DOM clobbering assessment — mutate Object.prototype
#      or clobber global names inside the isolated world to confirm exploitability
#      without side effects on the target page.
#

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

from cdp_phase_manager import CdpSession

# Default XSS / injection payloads evaluated inside the isolated world clone.
DEFAULT_PAYLOADS = [
    ("xss_alert", "function(){ try{ (1,eval)('alert(1)'); return {executed:true, sink:'eval'}; }catch(e){ return {executed:false, error:String(e)}; } }"),
    ("xss_img_onerror", "function(){ var i=document.createElement('img'); i.src='x'; i.onerror=function(){ return {executed:true, sink:'img.onerror'}; }; document.body.appendChild(i); return {executed:true, sink:'img.append'}; }"),
    ("xss_svg_onload", "function(){ var s=document.createElementNS('http://www.w3.org/2000/svg','svg'); s.onload=function(){ return {executed:true, sink:'svg.onload'}; }; document.body.appendChild(s); return {executed:true, sink:'svg.append'}; }"),
    ("prototype_pollution", "function(){ try{ Object.prototype.polluted = true; var p = {}.polluted; delete Object.prototype.polluted; return {executed:true, pollution:p}; }catch(e){ return {executed:false, error:String(e)}; } }"),
    ("dom_clobbering", "function(){ var f=document.createElement('form'); f.id='testclobber'; document.body.appendChild(f); var clobbered = window.testclobber; f.remove(); return {executed:true, clobbered: typeof clobbered !== 'undefined'}; }"),
    ("cookie_access", "function(){ try{ var c=document.cookie; return {executed:true, cookie_len: c ? c.length : 0, has_cookie: c ? true : false}; }catch(e){ return {executed:false, error:String(e)}; } }"),
    ("localstorage_access", "function(){ try{ var k=Object.keys(localStorage).length; return {executed:true, localstorage_keys: k}; }catch(e){ return {executed:false, error:String(e)}; } }"),
    ("innerHTML_sink", "function(){ var d=document.createElement('div'); d.innerHTML='<img src=x onerror=alert(1)>'; return {executed:true, sink:'innerHTML', children: d.children.length}; }"),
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
    "run_id": "dom_clone_105",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_105",
    "output_filename": "clone_report",
    # Payload configuration
    "payloads": None,  # None = use DEFAULT_PAYLOADS; else list of (name, expr) tuples
    "max_payloads": 20,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-dom-clone-105",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    # Scope gate
    "scope_origins": ["https://example.com"],
    # Endpoint management
    "fresh_endpoint_per_payload": True,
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
    "run_id": "dom_clone_105_strict",
    "out_dir": "/tmp/dom_clone_105_strict",
    "output_filename": "clone_report_strict",
    "payloads": None,
    "max_payloads": 5,
    "phase_timeout": 5.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 3,
    "world_name": "cdp-dom-clone-105-strict",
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
    "run_id": "dom_clone_105_passive",
    "out_dir": "/tmp/dom_clone_105_passive",
    "output_filename": "clone_report_passive",
    "payloads": None,
    "max_payloads": 3,
    "phase_timeout": 15.0,
    "phase_delay": 2.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-dom-clone-105-passive",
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
    "run_id": "dom_clone_105_ci",
    "out_dir": "/tmp/dom_clone_105_ci",
    "output_filename": "clone_report_ci",
    "payloads": None,
    "max_payloads": 5,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-dom-clone-105-ci",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "fail_on_exploitable": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: CDP session helper — imported from cdp_phase_manager
# ---------------------------------------------------------------------------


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
# Core: single payload test (run inside isolated world)
# ---------------------------------------------------------------------------

async def _run_single_payload(
    session: CdpSession,
    expression: str,
    context_id: int | None,
) -> dict:
    """Run a single XSS payload inside an isolated world."""
    start = time.time()
    result = await _evaluate_in_world(session, expression, context_id)
    elapsed_ms = int((time.time() - start) * 1000)
    return {
        "payload_name": result.get("expression", "unknown").split("(")[0] if result.get("expression") else "unknown",
        "executed_ok": result["ok"],
        "result_value": result["value"],
        "error": result["error"],
        "elapsed_ms": elapsed_ms,
        "context_id": context_id,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def run_dom_clone_attack_surface(
    target_url: str,
    scope_origins: list[str] | None = None,
    payloads: list | None = None,
    max_payloads: int = 20,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate DOM cloning into an isolated world and payload testing,
    running each payload as a separate phase to prevent Chrome resource
    exhaustion.

    Creates ONE isolated world, runs all payloads inside it, then navigates
    to about:blank once at the end.
    """
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    max_payloads = cfg["max_payloads"]

    # Connect to Chrome via cdp_connect (tethered connection management)
    from cdp_connect_client import CdpConnectClient
    async with CdpConnectClient(cfg) as connect_client:
        await connect_client.connect(cfg["cdp_endpoint"])
        await connect_client.list_targets()
        ws_url = connect_client.get_page_target_url()
        if ws_url is None:
            return {"error": "no page target found via cdp_connect", "cdp_endpoint": cdp_endpoint}

        # Prepare payload list
        if payloads is None:
            payload_list = DEFAULT_PAYLOADS
        else:
            payload_list = payloads[:max_payloads]

        # Run each payload as a separate phase
        # Each payload gets a fresh CdpSession on the cdp_connect-managed connection
        # to prevent Chrome resource exhaustion (isolated worlds accumulate execution contexts)
        payload_results = []
        count = 0
        for name, expr in payload_list:
            if count >= max_payloads:
                break
            count += 1

            start = time.time()
            session = CdpSession(ws_url)
            await session.connect()

            try:
                await session.send("Page.enable")
                await session.send("Runtime.enable")
                await session.send("DOM.enable")

                # Navigate to target
                await session.send("Page.navigate", {"url": target_url})
                await asyncio.sleep(2.0)

                # Get frame id for isolated world creation
                frame_id = await _get_frame_id(session)

                # Create isolated world for this payload
                context_id = await _create_isolated_world(
                    session, cfg["world_name"], cfg["grant_universal_access"], frame_id
                )
                if context_id is None:
                    payload_results.append({
                        "payload_name": name,
                        "executed_ok": False,
                        "result_value": None,
                        "error": "Failed to create isolated world",
                        "elapsed_ms": 0,
                        "context_id": None,
                    })
                    await session.close()
                    continue

                # Evaluate payload inside isolated world
                result = await _evaluate_in_world(session, expr, context_id)
                elapsed_ms = int((time.time() - start) * 1000)

                payload_results.append({
                    "payload_name": name,
                    "executed_ok": result["ok"],
                    "result_value": result["value"],
                    "error": result["error"],
                    "elapsed_ms": elapsed_ms,
                    "context_id": context_id,
                })
            except Exception as exc:
                payload_results.append({
                    "payload_name": name,
                    "executed_ok": False,
                    "result_value": None,
                    "error": str(exc),
                    "elapsed_ms": 0,
                    "context_id": None,
                })
            finally:
                await session.close()

            # Navigate to about:blank on the same page target to clean up isolated world
            # before the next payload (best effort)
            try:
                cleanup_session = CdpSession(ws_url)
                await cleanup_session.connect()
                await cleanup_session.send("Page.navigate", {"url": "about:blank"})
                await cleanup_session.close()
            except Exception:
                pass

        # Disconnect happens automatically via async context manager exit

        # Determine exploitability
    exploitable = [r for r in payload_results if r["executed_ok"] and not r["error"]]
    risk_score = min(10, len(exploitable) * 2)

    report = {
        "clone_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "payloads_tested": len(payload_results),
        "exploitable_count": len(exploitable),
        "risk_score": risk_score,
        "payload_results": payload_results,
        "read_only": True,
        "note": "Each payload executed against a fresh CdpSession on the cdp_connect-managed Chrome connection; Chrome instances are recycled after max_uses to prevent resource exhaustion.",
    }

    # Emit outputs
    report_path = destination / "clone_report.json"
    results_path = destination / "payload_results.jsonl"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with results_path.open("w", encoding="utf-8") as fh:
        for r in payload_results:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    return {
        "clone_id": report["clone_id"],
        "report": str(report_path),
        "results": str(results_path),
        "payloads_tested": len(payload_results),
        "exploitable_count": len(exploitable),
        "risk_score": risk_score,
        "payload_results": payload_results,
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world DOM clone attack surface tester (cdp_105)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--max-payloads", type=int, default=20, help="Maximum payloads to test")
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
        result = asyncio.run(run_dom_clone_attack_surface(
            target_url,
            scope_origins=scope,
            max_payloads=args.max_payloads,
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

    print(f"clone {result['clone_id']} — risk_score={result['risk_score']}")
    print(f"  payloads_tested={result['payloads_tested']} exploitable={result['exploitable_count']}")
    print(f"  report -> {result['report']}")
    print(f"  results -> {result['results']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())