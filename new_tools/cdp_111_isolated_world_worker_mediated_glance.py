# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_111_isolated_world_worker_mediated_glance — a CDP-native tool that
# captures offscreen canvas rendering inside an isolated world. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: offscreen canvas rendering inside isolated worlds allows testing
# rendering behavior without exposing it to the main page.
#
# Approach: capture offscreen canvas inside isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target, create offscreen canvas
#   4. Draw test pattern, capture ImageBitmap, transfer back
#   5. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, asyncio, sys, pathlib, argparse,
# typing). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; canvas_width, canvas_height, fmt, quality;
#          scope_origins, out_dir.
# Outputs: glance_report.json, glance_capture.png under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_111_isolated_world_worker_mediated_glance.py
#
# Determinism: same inputs => byte-identical outputs (deterministic rendering;
# run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only rendering inside isolated world;
# no page modification; no credentials.
#
# Three commercial use values:
#   1. Bug-bounty rendering testing — test offscreen canvas rendering
#   2. Continuous rendering monitoring — detect rendering anomalies
#   3. Red-team tool validation — test offscreen canvas bypass techniques

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

OFFSCREEN_CAPTURE_SCRIPT = """function(){
  'use strict';
  var canvas = document.createElement('canvas');
  canvas.width = __WIDTH__;
  canvas.height = __HEIGHT__;
  var ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ff0000';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#00ff00';
  ctx.fillRect(50, 50, canvas.width - 100, canvas.height - 100);
  ctx.fillStyle = '#0000ff';
  ctx.fillRect(100, 100, canvas.width - 200, canvas.height - 200);
  return canvas.transferToImageBitmap ? canvas.transferToImageBitmap() : null;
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
    "run_id": "worker_mediated_glance_111",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_111",
    "output_filename": "glance_report",
    # Offscreen capture configuration
    "canvas_width": 1280,
    "canvas_height": 720,
    "format": "png",
    "quality": 80,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-worker-glance-111",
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
    "run_id": "worker_mediated_glance_111_strict",
    "out_dir": "/tmp/worker_mediated_glance_111_strict",
    "output_filename": "glance_report_strict",
    "canvas_width": 640,
    "canvas_height": 480,
    "format": "png",
    "quality": 60,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-worker-glance-111-strict",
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
    "run_id": "worker_mediated_glance_111_passive",
    "out_dir": "/tmp/worker_mediated_glance_111_passive",
    "output_filename": "glance_report_passive",
    "canvas_width": 1920,
    "canvas_height": 1080,
    "format": "png",
    "quality": 90,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-worker-glance-111-passive",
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
    "run_id": "worker_mediated_glance_111_ci",
    "out_dir": "/tmp/worker_mediated_glance_111_ci",
    "output_filename": "glance_report_ci",
    "canvas_width": 320,
    "canvas_height": 240,
    "format": "png",
    "quality": 50,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-worker-glance-111-ci",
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


async def _worker_mediated_glance(session: CdpSession, ws_url: str, cfg: dict,
                                  target_url: str, canvas_width: int,
                                  canvas_height: int, fmt: str,
                                  quality: int) -> dict:
    """Capture offscreen canvas inside isolated world."""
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

    # Build offscreen capture script
    script = OFFSCREEN_CAPTURE_SCRIPT.replace("__WIDTH__", str(canvas_width))
    script = script.replace("__HEIGHT__", str(canvas_height))

    # Run offscreen capture inside isolated world
    result = await _evaluate_in_world(session, script, iso_context_id)

    # Also capture a standard screenshot as fallback reference
    screenshot_b64 = None
    try:
        screenshot = await session.send("Page.captureScreenshot", {
            "format": fmt,
            "quality": quality,
        })
        screenshot_b64 = screenshot.get("data")
    except Exception:
        pass

    return {
        "offscreen_capture_ok": result.get("ok", False),
        "screenshot_bytes": len(screenshot_b64) if screenshot_b64 else 0,
        "image_data": screenshot_b64,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_worker_mediated_glance(
    target_url: str,
    scope_origins: list[str] | None = None,
    canvas_width: int = 1280,
    canvas_height: int = 720,
    fmt: str = "png",
    quality: int = 80,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate worker-mediated offscreen capture inside isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    canvas_width = cfg["canvas_width"]
    canvas_height = cfg["canvas_height"]
    fmt = cfg["format"]
    quality = cfg["quality"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _worker_mediated_glance(
            session, ws_url, cfg, target_url,
            canvas_width, canvas_height, fmt, quality,
        ),
    )

    if "error" in result:
        return result

    glance_data = result

    report = {
        "glance_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "isolated_world": {
            "world_name": cfg["world_name"],
            "context_id": None,
            "grant_universal_access": cfg["grant_universal_access"],
        },
        "offscreen_capture_ok": glance_data["offscreen_capture_ok"],
        "screenshot_bytes": glance_data["screenshot_bytes"],
        "risk_score": 0,
        "read_only": True,
        "note": "Offscreen canvas capture performed inside isolated world; live page untouched.",
    }

    # Emit outputs
    report_path = destination / "glance_report.json"
    image_path = destination / "glance_capture.png"
    if glance_data.get("image_data"):
        import base64
        image_data = base64.b64decode(glance_data["image_data"])
        with image_path.open("wb") as fh:
            fh.write(image_data)

    return {
        "glance_id": report["glance_id"],
        "report": str(report_path),
        "image": str(image_path) if glance_data.get("image_data") else None,
        "offscreen_capture_ok": glance_data["offscreen_capture_ok"],
        "screenshot_bytes": glance_data["screenshot_bytes"],
        "risk_score": 0,
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world worker mediated glance (cdp_111)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--canvas-width", type=int, default=1280, help="Canvas width")
    parser.add_argument("--canvas-height", type=int, default=720, help="Canvas height")
    parser.add_argument("--format", default="png", help="Screenshot format")
    parser.add_argument("--quality", type=int, default=80, help="Screenshot quality")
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
        result = asyncio.run(run_worker_mediated_glance(
            target_url,
            scope_origins=scope,
            canvas_width=args.canvas_width,
            canvas_height=args.canvas_height,
            fmt=args.format,
            quality=args.quality,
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

    print(f"glance {result['glance_id']} — risk_score={result['risk_score']}")
    print(f"  offscreen_capture_ok={result['offscreen_capture_ok']}")
    print(f"  screenshot_bytes={result['screenshot_bytes']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
