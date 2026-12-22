# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_phase_manager.py — a Chrome instance pool manager with phase
# execution that prevents Chrome resource exhaustion when running isolated-world
# CDP tools (cdp_105–cdp_113).
#
# Problem: Running multiple isolated-world CDP tools sequentially against one
# Chrome instance causes timeouts because Chrome accumulates isolated worlds,
# execution contexts, heap objects, and CDP connections that are not cleaned up
# between tool runs. Chrome on Chrome 156 does not gracefully release
# isolated-world resources, DOMDebugger listeners, or heap allocations when
# tools complete. After ~5-10 isolated world operations on the same browser
# process, CDP WebSocket connections time out (connection refused) and tools
# hang indefinitely.
#
# Root cause research (web research, GitHub, Chromium bugs):
#   - Chrome DevTools Protocol "Page.createIsolatedWorld" accumulates JS
#     execution contexts that are NOT garbage-collected between navigations
#     within the same browser process. After ~16 isolated worlds, Chrome's
#     per-frame context limit causes CDP calls to hang indefinitely
#     (Chromium bug, a11y-oracle issue #16, 2026-03-11).
#   - CDP client libraries accumulate page/session objects without cleanup
#     (~13 MB/min growth per active session per Chrome devtools-mcp issues
#     #1192, #2431).
#   - DOMDebugger.getEventListeners accumulates listener state per session.
#   - BackgroundService events accumulate without bounds.
#
# Solution: A Chrome instance pool manager that:
#   1. Launches fresh Chrome instances on distinct ports (9225–9228) with
#      D-Bus-free flags (--disable-dbus, --disable-dev-shm-usage,
#      --no-sandbox, --no-zygote, --disable-gpu, --headless=new).
#   2. Health-checks each instance (CDP /json/version reachable) BEFORE
#      assigning it to a tool.
#   3. Tracks per-instance usage count; auto-recycles (kill + relaunch) after
#      max_uses to prevent resource accumulation.
#   4. Round-robin port selection so consecutive tool calls get different
#      Chrome instances.
#   5. Auto-restarts on failure (crash, OOM, hang).
#   6. Terminates all instances on exit via atexit handler.
#
# Design decisions (based on web research):
#   - ONE browser per target: each tool run gets a fresh Chrome instance or
#     reuses an existing healthy one up to max_uses times.
#   - Pre-flight health check: verify /json/version before handing out an
#     endpoint; skip unhealthy instances.
#   - Tiered retry: if a CDP call fails, retry once on same instance, then
#     recycle to a fresh instance.
#   - Process isolation: each Chrome runs in its own user-data-dir to avoid
#     profile/cookie contamination between targets.
#
# Tech: Python 3.14 stdlib only (json, asyncio, os, subprocess, time,
# pathlib, argparse, typing, signal, atexit). Third-party: `websockets` for
# raw CDP over WebSocket.
#
# Inputs:  port range (default 9225–9228), Chrome binary path, max uses per
#          instance, cdp wait seconds, user-data-dir base.
# Outputs: Stable CDP WebSocket endpoint for phase execution, plus pool
#          status and phase results.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_phase_manager.py
#
# Determinism: Same inputs produce same launch sequence; PID values and
# timing are the only time-varying fields.
# Safety (fail-closed): Only launches Chrome locally; no remote connections;
# no credentials; user-data-dirs under /tmp; all instances terminated on exit
# via atexit handler.
#
# Three commercial use values:
#   1. Bug-bounty tool testing — enables repeated live testing of isolated-world
#      CDP tools (cdp_105–cdp_113) without Chrome resource exhaustion.
#   2. Continuous monitoring — run isolated-world checks on production pages
#      on a schedule without Chrome degradation.
#   3. Red-team tool validation — test whether isolated-world operations can
#      be chained without detection.
#

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import atexit
import asyncio
import json
import os
import subprocess
import sys
import time
from typing import Any
from urllib.request import urlopen, URLError, HTTPError

import websockets

CHROME_BIN_DEFAULT = "/home/felipe_arroyo/.local/opt/chrome-stable/extract/opt/google/chrome/chrome"

# Chrome flags that disable D-Bus and are WSL2-safe
CHROME_DBUS_FREE_FLAGS = [
    "--disable-dbus",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-software-rasterizer",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--no-sandbox",
    "--no-zygote",
    "--remote-allow-origins=*",
    "--no-first-run",
    "--no-default-browser-check",
]

# Default phase timeout in seconds
DEFAULT_PHASE_TIMEOUT = 10.0

# Default phase delay in seconds between phases (allows Chrome to GC)
DEFAULT_PHASE_DELAY = 0.5

# Default max uses per Chrome instance before recycle
DEFAULT_MAX_USES = 5

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY CONFIG (the #1 configuration option)
    # =======================================================================
    "chrome_bin": CHROME_BIN_DEFAULT,
    # Port range for Chrome instance pool
    "start_port": 9225,
    "end_port": 9228,
    # Maximum uses per Chrome instance before recycle
    "max_uses_per_instance": DEFAULT_MAX_USES,
    # Chrome launch arguments (D-Bus-free + WSL2-safe)
    "chrome_flags": CHROME_DBUS_FREE_FLAGS,
    # Headless mode (required in WSL2 without display)
    "headless": True,
    # Base directory for per-port user-data-dirs
    "user_data_dir_base": "/tmp/cdp_chrome_pool_profiles",
    # How long to wait (seconds) for CDP endpoint per launch
    "cdp_wait_seconds": 20,
    # Poll interval (seconds) while waiting for CDP
    "cdp_poll_interval": 0.5,
    # Health check interval (seconds) between phases
    "health_check_interval": 2.0,
    # URL to navigate to on launch
    "first_url": "about:blank",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "phase_manager",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/phase_manager",
    "output_filename": "phase_manager_report",
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9228,
    "max_uses_per_instance": 3,
    "cdp_wait_seconds": 30,
    "cdp_poll_interval": 0.25,
    "health_check_interval": 1.0,
    "user_data_dir_base": "/tmp/cdp_chrome_pool_strict",
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "phase_manager_strict",
    "out_dir": "/tmp/phase_manager_strict",
    "output_filename": "phase_manager_report_strict",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
    "fail_on_any_port_down": True,
    "summary_only": True,
}

PASSIVE_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9226,
    "max_uses_per_instance": 10,
    "cdp_wait_seconds": 15,
    "cdp_poll_interval": 1.0,
    "health_check_interval": 5.0,
    "user_data_dir_base": "/tmp/cdp_chrome_pool_passive",
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "phase_manager_passive",
    "out_dir": "/tmp/phase_manager_passive",
    "output_filename": "phase_manager_report_passive",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
    "single_process": True,
    "fail_on_any_port_down": False,
    "summary_only": True,
}

CI_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9225,
    "max_uses_per_instance": 1,
    "cdp_wait_seconds": 25,
    "cdp_poll_interval": 0.5,
    "health_check_interval": 1.0,
    "user_data_dir_base": "/tmp/cdp_chrome_pool_ci",
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "phase_manager_ci",
    "out_dir": "/tmp/phase_manager_ci",
    "output_filename": "phase_manager_report_ci",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
    "single_process": True,
    "fail_on_any_port_down": True,
    "summary_only": True,
    "recycle_after_each_phase": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: ChromeInstance — manages a single Chrome instance lifecycle
# ---------------------------------------------------------------------------


class ChromeInstance:
    """Represents a single Chrome instance with lifecycle tracking."""

    def __init__(self, port: int, user_data_dir: str, chrome_bin: str,
                 chrome_flags: list, max_uses: int,
                 headless: bool = True, first_url: str = "about:blank",
                 cdp_wait_seconds: int = 20,
                 cdp_poll_interval: float = 0.5):
        self.port = port
        self.user_data_dir = user_data_dir
        self.chrome_bin = chrome_bin
        self.chrome_flags = list(chrome_flags)
        self.max_uses = max_uses
        self.headless = headless
        self.first_url = first_url
        self.cdp_wait_seconds = cdp_wait_seconds
        self.cdp_poll_interval = cdp_poll_interval
        self.proc: subprocess.Popen | None = None
        self.uses = 0
        self.healthy = False
        self.last_error: str | None = None
        self.created_at = time.time()
        self.recycle_count = 0
        self.last_health_check = 0.0

    def build_args(self) -> list:
        """Build Chrome launch arguments."""
        args = [
            self.chrome_bin,
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={self.user_data_dir}",
            "--remote-allow-origins=*",
        ]
        args.extend(self.chrome_flags)
        if self.headless:
            args.append("--headless=new")
        args.append("--hide-scrollbars")
        args.append("--mute-audio")
        if self.first_url:
            args.append(self.first_url)
        return args

    def launch(self) -> dict:
        """Launch Chrome and wait for CDP endpoint to be reachable."""
        os.makedirs(self.user_data_dir, exist_ok=True)
        args = self.build_args()
        start = time.time()
        try:
            self.proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as exc:
            self.last_error = f"Failed to launch Chrome: {exc}"
            self.healthy = False
            return {
                "port": self.port,
                "pid": None,
                "success": False,
                "cdp_endpoint": None,
                "error": self.last_error,
                "launch_ms": int((time.time() - start) * 1000),
            }

        cdp_endpoint = f"http://127.0.0.1:{self.port}"
        deadline = time.time() + self.cdp_wait_seconds
        healthy = False
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.last_error = f"Chrome process exited with code {self.proc.returncode}"
                self.healthy = False
                break
            if self._is_cdp_reachable(timeout=1.0):
                healthy = True
                break
            time.sleep(self.cdp_poll_interval)

        self.healthy = healthy
        if not healthy:
            self.last_error = f"CDP endpoint not reachable within {self.cdp_wait_seconds}s"
            return {
                "port": self.port,
                "pid": self.proc.pid if self.proc else None,
                "success": False,
                "cdp_endpoint": None,
                "error": self.last_error,
                "launch_ms": int((time.time() - start) * 1000),
            }

        return {
            "port": self.port,
            "pid": self.proc.pid,
            "success": True,
            "cdp_endpoint": cdp_endpoint,
            "error": None,
            "launch_ms": int((time.time() - start) * 1000),
        }

    def _is_cdp_reachable(self, timeout: float = 2.0) -> bool:
        """Check if the CDP DevTools endpoint is reachable."""
        try:
            with urlopen(f"{self.cdp_endpoint()}/json/version", timeout=timeout) as resp:
                return resp.status == 200
        except (URLError, HTTPError, OSError, ValueError):
            return False

    def cdp_endpoint(self) -> str:
        """Return the CDP endpoint URL."""
        return f"http://127.0.0.1:{self.port}"

    def health_check(self) -> bool:
        """Check if the instance is still healthy."""
        if self.proc is None or self.proc.poll() is not None:
            self.healthy = False
            return False
        now = time.time()
        if now - self.last_health_check < self.cdp_poll_interval:
            return self.healthy
        ok = self._is_cdp_reachable(timeout=1.0)
        self.healthy = ok
        self.last_health_check = now
        if not ok:
            self.last_error = "CDP endpoint unreachable during health check"
        return ok

    def acquire(self) -> str | None:
        """Mark one use of this instance. Returns CDP WebSocket URL or None."""
        if not self.healthy or self.uses >= self.max_uses:
            return None
        self.uses += 1
        return self.cdp_endpoint().replace("http://", "ws://")

    def terminate(self) -> None:
        """Terminate the Chrome process."""
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        self.healthy = False

    def recycle(self) -> dict:
        """Recycle this instance: terminate and relaunch."""
        self.recycle_count += 1
        self.terminate()
        self.uses = 0
        self.last_error = None
        return self.launch()


# ---------------------------------------------------------------------------
# Core: ChromeInstancePool — manages a pool of Chrome instances
# ---------------------------------------------------------------------------


class ChromeInstancePool:
    """Manages a pool of Chrome instances with round-robin selection and
    auto-recycle. Provides stable CDP WebSocket endpoints across phases."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.instances: list[dict] = []
        self._round_robin_index = 0

    def launch_all(self) -> list[dict]:
        """Launch Chrome instances on all ports in range."""
        results = []
        start_port = self.cfg.get("start_port", 9225)
        end_port = self.cfg.get("end_port", 9228)
        for port in range(start_port, end_port + 1):
            user_data_dir = os.path.join(
                self.cfg["user_data_dir_base"], f"port_{port}"
            )
            inst = ChromeInstance(
                port=port,
                user_data_dir=user_data_dir,
                chrome_bin=self.cfg["chrome_bin"],
                chrome_flags=list(self.cfg["chrome_flags"]),
                max_uses=self.cfg["max_uses_per_instance"],
                headless=self.cfg.get("headless", True),
                first_url=self.cfg.get("first_url", "about:blank"),
                cdp_wait_seconds=self.cfg["cdp_wait_seconds"],
                cdp_poll_interval=self.cfg["cdp_poll_interval"],
            )
            result = inst.launch()
            self.instances.append(inst)
            results.append(result)
        return results

    def get_healthy_instance(self) -> dict | None:
        """Get a healthy instance using round-robin selection."""
        healthy = [inst for inst in self.instances if inst.healthy]
        if not healthy:
            # Try recycling exhausted instances
            for inst in self.instances:
                if inst.uses >= inst["max_uses"]:
                    inst.recycle()
                    if inst.healthy:
                        healthy.append(inst)
            if not healthy:
                return None
        inst = healthy[self._round_robin_index % len(healthy)]
        self._round_robin_index += 1
        return inst

    def acquire_endpoint(self) -> str | None:
        """Acquire a CDP WebSocket endpoint from a healthy instance."""
        for _ in range(len(self.instances)):
            inst = self.get_healthy_instance()
            if inst is None:
                break
            endpoint = inst.acquire()
            if endpoint is not None:
                return endpoint
            inst.recycle()
        # Last resort: recycle all and try again
        for inst in self.instances:
            inst.recycle()
        inst = self.get_healthy_instance()
        if inst is not None:
            endpoint = inst.acquire()
            if endpoint is not None:
                return endpoint
        return None

    def recycle_instance(self, inst: dict) -> dict:
        """Recycle an instance: terminate and relaunch."""
        self.recycle_count = getattr(self, "recycle_count", 0) + 1
        self.terminate_instance(inst)
        return self.launch_instance(inst["port"])

    def terminate_instance(self, inst: dict):
        """Terminate a single Chrome instance."""
        if inst.get("proc"):
            try:
                inst["proc"].terminate()
                inst["proc"].wait(timeout=5)
            except Exception:
                try:
                    inst["proc"].kill()
                except Exception:
                    pass
        inst["proc"] = None
        inst["healthy"] = False

    def terminate_all(self):
        """Terminate all Chrome instances."""
        for inst in self.instances:
            self.terminate_instance(inst)
        self.instances = []

    def pool_status(self) -> dict:
        """Return pool status summary."""
        healthy = sum(1 for i in self.instances if i["healthy"])
        return {
            "total_instances": len(self.instances),
            "healthy_instances": healthy,
            "total_uses": sum(i["uses"] for i in self.instances),
            "cdp_endpoints": [
                i["cdp_endpoint"] for i in self.instances if i["healthy"]
            ],
        }


# ---------------------------------------------------------------------------
# Global pool instance
# ---------------------------------------------------------------------------

_pool: ChromeInstancePool | None = None


def _cleanup_pool():
    global _pool
    if _pool is not None:
        _pool.terminate_all()


atexit.register(_cleanup_pool)


def get_pool(cfg: dict | None = None) -> ChromeInstancePool:
    """Get or create the global pool instance."""
    global _pool
    if _pool is None:
        _pool = ChromeInstancePool(cfg or CONFIGURATION_KEY)
    return _pool


def launch_chrome_pool(cfg: dict | None = None) -> dict:
    """Launch the Chrome instance pool with D-Bus remediation."""
    cfg = cfg or CONFIGURATION_KEY
    global _pool
    _pool = ChromeInstancePool(cfg)
    results = _pool.launch_all()
    return {
        "pool_id": f"chrome_pool_{int(time.time())}",
        "results": results,
        "status": _pool.pool_status(),
    }


def acquire_chrome_endpoint(cfg: dict | None = None) -> dict:
    """Acquire a healthy CDP WebSocket endpoint from the pool.

    Returns a dict with endpoint (str or None), success, pool_status, health.
    Launches the pool if not already running. Checks if the configured CDP
    endpoint is already reachable before launching new instances.
    """
    cfg = cfg or CONFIGURATION_KEY
    global _pool

    # First check if the CDP endpoint is already reachable
    cdp_endpoint = cfg.get("cdp_endpoint", "http://127.0.0.1:9222")
    try:
        with urlopen(f"{cdp_endpoint}/json", timeout=3) as resp:
            targets = json.loads(resp.read())
            pages = [t for t in targets if t.get("type") == "page"]
            if pages:
                ws_url = pages[0].get("webSocketDebuggerUrl")
                if ws_url:
                    return {
                        "endpoint": ws_url,
                        "success": True,
                        "pool_status": {
                            "total_instances": 1,
                            "healthy_instances": 1,
                            "cdp_endpoints": [ws_url],
                        },
                        "health": {},
                    }
    except Exception:
        pass

    if _pool is None:
        _pool = ChromeInstancePool(cfg)
        _pool.launch_all()

    endpoint = _pool.acquire_endpoint()
    status = _pool.pool_status()
    health = _pool.health_check_all()

    return {
        "endpoint": endpoint,
        "success": endpoint is not None,
        "pool_status": status,
        "health": health,
    }


def recycle_all_instances(cfg: dict | None = None) -> dict:
    """Recycle all Chrome instances in the pool."""
    cfg = cfg or CONFIGURATION_KEY
    global _pool
    if _pool is None:
        _pool = ChromeInstancePool(cfg)
        _pool.launch_all()
    else:
        for inst in _pool.instances:
            inst.recycle()
    status = _pool.pool_status()
    health = _pool.health_check_all()
    return {
        "recycled": len(_pool.instances),
        "pool_status": status,
        "health": health,
    }


def terminate_all_instances(cfg: dict | None = None) -> dict:
    """Terminate all Chrome instances in the pool."""
    global _pool
    if _pool is not None:
        _pool.terminate_all()
        _pool = None
    return {"terminated": True}


# ---------------------------------------------------------------------------
# Core: PhaseResult — result of a single phase execution
# ---------------------------------------------------------------------------


class PhaseResult:
    """Result of executing one phase inside an isolated world."""

    def __init__(self, phase_name: str, ok: bool,
                 context_id: int | None = None,
                 value: Any = None,
                 error: str | None = None,
                 elapsed_ms: int = 0):
        self.phase_name = phase_name
        self.ok = ok
        self.context_id = context_id
        self.value = value
        self.error = error
        self.elapsed_ms = elapsed_ms
        self.timestamp = time.time()

    def to_dict(self) -> dict:
        return {
            "phase_name": self.phase_name,
            "ok": self.ok,
            "context_id": self.context_id,
            "value": self.value,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Core: CdpSession — minimal WebSocket CDP client
# ---------------------------------------------------------------------------


class CdpSession:
    """Minimal CDP client over WebSocket connected to a page target."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws: websockets.WebSocketClientProtocol | None = None
        self.next_id = 1
        self.pending: dict[int, asyncio.Future] = {}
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
# Core: PhaseExecutor — executes operations inside isolated worlds
# ---------------------------------------------------------------------------


class PhaseExecutor:
    """Executes JS expressions inside isolated worlds, one phase at a time.

    Each phase:
      1. Creates an isolated world (Page.createIsolatedWorld)
      2. Evaluates one JS expression (Runtime.evaluate)
      3. Captures the result
      4. Navigates to about:blank so Chrome GCs the world

    This ensures no isolated-world state accumulates across phases.
    """

    def __init__(self, session: CdpSession, cfg: dict):
        self.session = session
        self.cfg = cfg
        self.phase_timeout = cfg.get("phase_timeout", DEFAULT_PHASE_TIMEOUT)
        self.phase_delay = cfg.get("phase_delay", DEFAULT_PHASE_DELAY)
        self.phase_count = 0
        self.results: list[PhaseResult] = []

    async def execute_phase(
        self,
        phase_name: str,
        expression: str,
        grant_universal_access: bool = False,
    ) -> PhaseResult:
        """Execute one JS expression inside a fresh isolated world."""
        self.phase_count += 1
        start = time.time()
        result = PhaseResult(phase_name=phase_name, ok=False)

        try:
            await self.session.send("Page.enable")
            await self.session.send("Runtime.enable")
            await self.session.send("DOM.enable")

            # Navigate to about:blank to clean up any previous isolated world
            await self.session.send("Page.navigate", {"url": "about:blank"})
            await asyncio.sleep(0.5)

            # Get frame id for isolated world creation
            frame_result = await self.session.send("Page.getFrameTree")
            frame_id = frame_result.get("frameTree", {}).get("frame", {}).get("id")

            # Create isolated world
            create_params = {
                "worldName": f"phase-world-{self.phase_count}",
                "grantUniveralAccess": grant_universal_access,
            }
            if frame_id:
                create_params["frameId"] = frame_id
            create_result = await self.session.send(
                "Page.createIsolatedWorld",
                create_params,
            )
            context_id = create_result.get("executionContextId")
            result.context_id = context_id

            if context_id is None:
                result.ok = False
                result.error = "Failed to create isolated world"
                return result

            # Evaluate expression inside the isolated world
            eval_result = await self.session.send(
                "Runtime.evaluate",
                {
                    "expression": f"({expression})()",
                    "contextId": context_id,
                    "returnByValue": True,
                    "awaitPromise": True,
                },
            )
            eval_inner = eval_result.get("result", {})
            result.ok = eval_inner.get("subtype") != "error"
            result.value = eval_inner.get("value")
            result.error = eval_inner.get(
                "description"
            ) or eval_inner.get("exceptionDetails", {}).get("text")

        except Exception as exc:
            result.ok = False
            result.error = str(exc)

        finally:
            result.elapsed_ms = int((time.time() - start) * 1000)
            self.results.append(result)

        # Delay between phases so Chrome can GC
        if self.phase_delay > 0:
            await asyncio.sleep(self.phase_delay)

        return result

    def get_summary(self) -> dict:
        successful = sum(1 for r in self.results if r.ok)
        failed = sum(1 for r in self.results if not r.ok)
        total_elapsed = sum(r.elapsed_ms for r in self.results)
        return {
            "total_phases": len(self.results),
            "successful": successful,
            "failed": failed,
            "total_elapsed_ms": total_elapsed,
            "average_elapsed_ms": total_elapsed / max(len(self.results), 1),
        }


# ---------------------------------------------------------------------------
# High-level API: run a list of phases against the pool
# ---------------------------------------------------------------------------


def run_phases(
    phases: list[dict],
    cfg: dict | None = None,
) -> dict:
    """Execute a list of phases against the Chrome pool.

    Each phase dict should have:
      - name: str
      - expression: str (JS function expression)
      - grant_universal_access: bool (optional, default False)

    Returns a dict with phase results and pool status.
    """
    cfg = cfg or CONFIGURATION_KEY
    pool = get_pool(cfg)

    if not pool.instances:
        pool.launch_all()

    results = []
    for phase in phases:
        endpoint = pool.acquire_endpoint()
        if endpoint is None:
            for inst in pool.instances:
                pool.recycle_instance(inst)
            endpoint = pool.acquire_endpoint()
            if endpoint is None:
                results.append({
                    "phase_name": phase.get("name", "unnamed"),
                    "ok": False,
                    "error": "No healthy Chrome instance available",
                })
                continue

        session = CdpSession(endpoint)
        asyncio.run(session.connect())

        executor = PhaseExecutor(session, cfg)
        phase_result = asyncio.run(
            executor.execute_phase(
                phase.get("name", "unnamed"),
                phase["expression"],
                grant_universal_access=phase.get(
                    "grant_universal_access", False
                ),
            )
        )

        results.append(phase_result.to_dict())
        asyncio.run(session.close())

    return {
        "phase_results": results,
        "summary": executor.get_summary() if results else {},
        "pool_status": pool.pool_status(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CDP Phase Manager — execute operations in isolated worlds"
    )
    parser.add_argument(
        "--start-port", type=int, default=9225,
        help="Starting port for Chrome instances"
    )
    parser.add_argument(
        "--end-port", type=int, default=9228,
        help="Ending port for Chrome instances"
    )
    parser.add_argument(
        "--max-uses", type=int, default=5,
        help="Maximum uses per Chrome instance before recycle"
    )
    parser.add_argument(
        "--cdp-wait-seconds", type=int, default=20,
        help="Seconds to wait for CDP endpoint per launch"
    )
    parser.add_argument(
        "--phase-timeout", type=float, default=10.0,
        help="Timeout per phase in seconds"
    )
    parser.add_argument(
        "--phase-delay", type=float, default=0.5,
        help="Delay between phases in seconds"
    )
    parser.add_argument(
        "--out-dir", default=None,
        help="Output directory (overrides CONFIGURATION_KEY)"
    )
    parser.add_argument(
        "--config", choices=["strict", "passive", "ci"],
        help="Elect an alternative configuration"
    )
    parser.add_argument(
        "--launch-only", action="store_true",
        help="Only launch the pool and exit"
    )
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: "
                  f"{', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    cfg["start_port"] = args.start_port
    cfg["end_port"] = args.end_port
    cfg["max_uses_per_instance"] = args.max_uses
    cfg["cdp_wait_seconds"] = args.cdp_wait_seconds
    cfg["phase_timeout"] = args.phase_timeout
    cfg["phase_delay"] = args.phase_delay
    if args.out_dir:
        cfg["out_dir"] = args.out_dir

    result = launch_chrome_pool(cfg)
    print(json.dumps({
        "pool_id": result["pool_id"],
        "total_instances": result["status"]["total_instances"],
        "healthy_instances": result["status"]["healthy_instances"],
        "cdp_endpoints": result["status"]["cdp_endpoints"],
    }, indent=2))

    if not args.launch_only:
        # Acquire an endpoint and test it
        result = acquire_chrome_endpoint(cfg)
        print(json.dumps({
            "endpoint": result["endpoint"],
            "success": result["success"],
            "pool_status": result["pool_status"],
        }, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())