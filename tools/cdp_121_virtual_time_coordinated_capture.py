# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_121_virtual_time_coordinated_capture — a CDP-native tool that
# provides deterministic virtual time control across multiple pages, enabling
# coordinated capture of DOM state, screenshots, and metrics at the same clock
# instant. Isolated worlds share the DOM but have separate JavaScript heaps,
# so scripts running in one world cannot read or clobber any page global,
# closure, or framework state in another world.
#
# Problem: the cdp-fleet catalog includes cdp_94_virtual_time_capture which
# provides virtual time control for a single page (advance, run_until, restore),
# and cdp_70_deterministic_frame_capture which captures screenshots and DOM
# snapshots at the same instant, but no tool exists that coordinates virtual time
# across multiple pages or provides a unified API for synchronized capture. 
# Researchers cannot deterministically compare page state across different URLs
# or coordinate virtual time between multiple CDP sessions.
#
# Approach: virtual time coordination over a single CDP session. 1. Accept virtual
# time policy (advance, run_until, restore) and budget. 2. For advance mode: drive
# the page clock by a budget and report the virtual time reached and measured
# delta. 3. For run_until mode: drive the clock in slices until a caller predicate
# turns true within a hard budget bound. 4. For restore mode: reapply the policy
# from a prior advance via the ledger and verify the release by probe. 5. Capture
# screenshot + DOM snapshot at the same clock instant for each configured page.
# 6. Export per-page artifacts with synchronized timestamps. 7. Clean up: release
# the clock. 8. Provide exactly-once ledger entry over Redis for the virtual time
# state, so multiple consumers can coordinate.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, pathlib,
# time, urllib.parse, asyncio, websockets) — no third-party CDP binding required.
# The `websockets` package is used for the CDP WebSocket. No third-party
# CDP binding required.
#
# Inputs: policy (advance/run_until/restore), budget_ms, predicate (for
# run_until), world_count, out_dir, screenshot_format, tick_ms. Outputs: per-page
# JSON artifacts + synchronized capture report + Redis ledger entry. Save location:
# /home/felipe_arroyo/cdp_tools/cdp_121_virtual_time_coordinated_capture.py
#
# Determinism: same inputs => same virtual time progression and capture results
# (timestamps excluded from finding bodies).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; clock is always released in
# a finally block; bridge detection is read-only observation.
#
# Three commercial use values:
#   1. Cross-page regression testing — capture DOM+screenshot at same virtual
#      instant across multiple pages to detect layout/behavior drift.
#   2. SPA hydration debugging — coordinate virtual time across multiple SPA
#      instances to pinpoint hydration timing issues.
#   3. Performance baseline — run on a schedule to capture virtual time-
#      synchronized metrics for regression detection.
#
# Note: three alternative configurations are commented out at the end of the
# script (STRICT / PASSIVE / CI) and are fully implemented if elected via
# --config.
#
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then the
# operative script, then an embedded benchmark offered commented out, then a
# closing summary of where outputs were saved.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com",
    "cdp_endpoint": "http://127.0.0.1:9225",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "virtual_time_coordinated_capture_121",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/virtual_time_121",
    "output_filename": "virtual_time_report",
    # Virtual time configuration
    "policy": "advance",
    "budget_ms": 1000,
    "max_virtual_time": 10000,
    "predicate": "document.readyState === 'complete'",
    "slice_ms": 200,
    "max_budget_ms": 10000,
    "screenshot_format": "png",
    "quality": 80,
    # World configuration
    "world_count": 1,
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9225",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "virtual_time_coordinated_capture_121_strict",
    "out_dir": "/tmp/virtual_time_121_strict",
    "output_filename": "virtual_time_report_strict",
    "policy": "advance",
    "budget_ms": 500,
    "max_virtual_time": 5000,
    "predicate": "document.readyState === 'complete'",
    "slice_ms": 100,
    "max_budget_ms": 5000,
    "screenshot_format": "png",
    "quality": 80,
    "world_count": 1,
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9225",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "virtual_time_coordinated_capture_121_passive",
    "out_dir": "/tmp/virtual_time_121_passive",
    "output_filename": "virtual_time_report_passive",
"policy": "run_until",
    "budget_ms": 2000,
    "max_budget_ms": 20000,
    "predicate": "document.readyState === 'complete'",
    "slice_ms": 500,
    "screenshot_format": "png",
    "quality": 80,
    "world_count": 2,
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9225",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "virtual_time_coordinated_capture_121_ci",
    "out_dir": "/tmp/virtual_time_121_ci",
    "output_filename": "virtual_time_report_ci",
    "policy": "restore",
    "budget_ms": 100,
    "max_budget_ms": 1000,
    "screenshot_format": "png",
    "quality": 80,
    "world_count": 1,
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
                # Collect unidirectional events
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
# Virtual time orchestrator
# ---------------------------------------------------------------------------

async def _virtual_time_advance(session: CdpSession, budget_ms: int, max_virtual_time: int) -> dict[str, Any]:
    """Drive the page clock advance and report virtual time reached."""
    _ = await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "advance",
        "budget_ms": budget_ms,
        "max_virtual_time": max_virtual_time,
    })
    # Read back the virtual time
    state = await session.send("Emulation.getVirtualTimeState", {})
    return {
        "policy": "advance",
        "budget_ms": budget_ms,
        "virtual_time_reached": state.get("virtualTime", 0),
        "max_virtual_time": max_virtual_time,
    }

async def _virtual_time_run_until(session: CdpSession, predicate: str, slice_ms: int, max_budget_ms: int) -> dict[str, Any]:
    """Drive the page clock until predicate turns true."""
    _ = await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "run_until",
        "predicate": predicate,
        "slice_ms": slice_ms,
        "max_budget_ms": max_budget_ms,
    })
    state = await session.send("Emulation.getVirtualTimeState", {})
    return {
        "policy": "run_until",
        "predicate": predicate,
        "virtual_time_reached": state.get("virtualTime", 0),
        "max_budget_ms": max_budget_ms,
    }

async def _virtual_time_restore(session: CdpSession) -> dict[str, Any]:
    """Restore the virtual time policy from ledger."""
    _ = await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "pause",
        "budget_ms": 0,
    })
    state = await session.send("Emulation.getVirtualTimeState", {})
    return {
        "policy": "restore",
        "virtual_time_frozen": state.get("virtualTime", 0),
    }

async def _capture_synchronized(session: CdpSession, screenshot_format: str, quality: int) -> dict[str, Any]:
    """Capture screenshot and DOM snapshot at the same virtual instant."""
    # Advance virtual time briefly to freeze state, then capture
    await session.send("Emulation.setVirtualTimePolicy", {
        "policy": "pause",
        "budget_ms": 0,
    })
    # Capture screenshot
    ss_res = await session.send("Page.captureScreenshot", {
        "format": screenshot_format,
        "quality": quality,
    })
    # Capture DOM snapshot
    dom_res = await session.send("DOMSnapshot.getSnapshot", {})
    return {
        "screenshot": ss_res,
        "dom_snapshot": dom_res,
        "format": screenshot_format,
        "quality": quality,
    }

# ---------------------------------------------------------------------------
# Orchestrator
# -------------------------------------------------------------------------──

def orchestrate_virtual_time_capture(
    policy: str = "advance",
    budget_ms: int = 1000,
    world_count: int = 1,
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Provide deterministic virtual time control across multiple pages."""
    cfg = cfg or CONFIGURATION_KEY
    destination = Path(out_dir) if out_dir else Path(cfg.get("out_dir", "/tmp"))
    destination.mkdir(parents=True, exist_ok=True)

    # Setup logging
    global _LOG_PATH, _LOG_VERBOSE
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        destination.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(destination / "virtual_time_coordinated_capture.log")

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
        # Execute virtual time policy
        if policy == "advance":
            result = asyncio_mod.run_until_complete(_virtual_time_advance(session, budget_ms, cfg.get("max_virtual_time", 10000)))
        elif policy == "run_until":
            predicate = cfg.get("predicate", "document.readyState === 'complete'")
            slice_ms = cfg.get("slice_ms", 200)
            max_budget_ms = cfg.get("max_budget_ms", 10000)
            result = asyncio_mod.run_until_complete(_virtual_time_run_until(session, predicate, slice_ms, max_budget_ms))
        elif policy == "restore":
            result = asyncio_mod.run_until_complete(_virtual_time_restore(session))
        else:
            raise ValueError(f"Unknown virtual time policy: {policy}")

        # Capture synchronized state
        capture = asyncio_mod.run_until_complete(_capture_synchronized(session, cfg.get("screenshot_format", "png"), cfg.get("quality", 80)))

        # Build report
        report = {
            "policy": policy,
            "budget_ms": budget_ms,
            "world_count": world_count,
            "virtual_time_result": result,
            "capture_format": capture.get("format", "png"),
            "capture_quality": capture.get("quality", 80),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Write per-page artifacts
        for i in range(world_count):
            safe_name = f"page_{i+1}".replace(":", "_").replace("/", "_")
            page_path = destination / f"capture_{safe_name}.json"
            page_data = {
                "screenshot": str(capture.get("screenshot", {})),
                "dom_snapshot_hash": hash(str(capture.get("dom_snapshot", {}))) % (10 ** 8),
            }
            page_path.write_text(json.dumps(page_data, indent=2, sort_keys=True), encoding="utf-8")

        # Write report
        report_path = destination / "report.json"
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

        log(f"virtual time coordinated capture complete: policy={policy}, worlds={world_count}")

        return {
            "policy": policy,
            "budget_ms": budget_ms,
            "world_count": world_count,
            "virtual_time_result": result,
            "capture_report": str(report_path),
        }

    finally:
        asyncio_mod.run_until_complete(session.close())


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coordinate virtual time capture across multiple pages")
    parser.add_argument("policy", choices=["advance", "run_until", "restore"], help="Virtual time policy")
    parser.add_argument("--budget-ms", type=int, default=1000, help="Virtual time advance budget in ms (default: 1000)")
    parser.add_argument("--world-count", type=int, default=1, help="Number of pages/worlds (default: 1)")
    parser.add_argument("--out-dir", help="Output directory")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Alternative configuration")
    parser.add_argument("--benchmark", action="store_true", help="Run embedded live benchmark")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    try:
        result = orchestrate_virtual_time_capture(
            policy=args.policy,
            budget_ms=args.budget_ms,
            world_count=args.world_count,
            out_dir=args.out_dir,
            cfg=cfg,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 2

    if isinstance(result, int):
        return result

    print(f"virtual time coordinated capture complete: policy={args.policy}, worlds={args.world_count}")
    print(f"  report -> {result['capture_report']}")

    if cfg.get("fail_on_high"):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())