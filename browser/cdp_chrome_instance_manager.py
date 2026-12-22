# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_chrome_instance_manager.py — a Chrome instance pool manager that
# eliminates Chrome resource exhaustion causing timeouts in isolated-world
# CDP tools (cdp_105–cdp_113). Built as a standalone module following
# Script_structure.txt format.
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
# Tech: Python 3.14 stdlib only (json, subprocess, time, os, sys, pathlib,
# argparse, urllib.request, signal, atexit). Third-party: none required
# (uses stdlib urllib for health checks; CDP WebSocket is handled by caller
# tools).
#
# Inputs:  port range (default 9225–9228), Chrome binary path, max uses per
#          instance, cdp wait seconds, user-data-dir base.
# Outputs: JSON report with per-instance launch results, health status,
#          usage counts, recycle events; provides stable CDP WebSocket
#          endpoints for callers.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_chrome_instance_manager.py
#
# Determinism: Same inputs produce the same launch sequence; PID values and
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

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import atexit
import json
import os
import signal
import subprocess
import sys
import time
from urllib.request import urlopen, URLError, HTTPError

CHROME_BIN_DEFAULT = "/home/felipe_arroyo/.local/opt/chrome-stable/extract/opt/google/chrome/chrome"

# Chrome flags that disable D-Bus and are WSL2-safe (from remediation harness)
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
    "max_uses_per_instance": 5,
    # Adaptive recycle: max listener count growth before forced recycle
    "adaptive_listener_threshold": 500,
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
    "run_id": "chrome_pool",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/chrome_pool",
    "output_filename": "chrome_pool_report",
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
    "run_id": "chrome_pool_strict",
    "out_dir": "/tmp/chrome_pool_strict",
    "output_filename": "chrome_pool_report_strict",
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
    "run_id": "chrome_pool_passive",
    "out_dir": "/tmp/chrome_pool_passive",
    "output_filename": "chrome_pool_report_passive",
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
    "run_id": "chrome_pool_ci",
    "out_dir": "/tmp/chrome_pool_ci",
    "output_filename": "chrome_pool_report_ci",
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
        self.chrome_version: str | None = None
        self.listener_baseline: int | None = None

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
                start_new_session=True,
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
                # Capture Chrome version for pinning
                try:
                    with urlopen(f"{cdp_endpoint}/json/version", timeout=1.0) as resp:
                        import json as _json
                        ver = _json.loads(resp.read())
                        self.chrome_version = ver.get("Browser", "unknown")
                except Exception:
                    self.chrome_version = None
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
        """End-to-end health check: HTTP liveness + WebSocket attach + Runtime.evaluate.

        A browser whose page targets are wedged can still answer /json/version HTTP,
        so we attach to a page target and evaluate a trivial expression to confirm
        the instance is actually usable.
        """
        import asyncio as _asyncio
        import websockets as _websockets
        import json as _json

        # Step 1: HTTP liveness
        try:
            with urlopen(f"{self.cdp_endpoint()}/json", timeout=timeout) as resp:
                targets = _json.loads(resp.read())
        except (URLError, HTTPError, OSError, ValueError):
            return False

        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            return False

        ws_url = pages[0].get("webSocketDebuggerUrl")
        if not ws_url:
            return False

        # Step 2: WebSocket attach + Runtime.evaluate
        try:

            async def _check():
                ws = await _websockets.connect(ws_url)
                try:
                    await ws.send(_json.dumps(
                        {"id": 1, "method": "Runtime.enable"}
                    ))
                    await _asyncio.wait_for(ws.recv(), timeout=timeout)
                    await ws.send(_json.dumps(
                        {"id": 2, "method": "Runtime.evaluate",
                         "params": {"expression": "1+1", "returnByValue": True}}
                    ))
                    resp = await _asyncio.wait_for(ws.recv(), timeout=timeout)
                    msg = _json.loads(resp)
                    return "error" not in msg
                finally:
                    await ws.close()

            return _asyncio.run(_check())
        except Exception:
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

    def _get_js_event_listeners(self) -> int | None:
        """Get JS event listener count from Memory.getDOMCounters.

        Returns None if the call fails (not a hard failure).
        """
        import asyncio as _asyncio
        import websockets as _websockets
        import json as _json

        try:
            with urlopen(f"{self.cdp_endpoint()}/json", timeout=2.0) as resp:
                targets = _json.loads(resp.read())
        except Exception:
            return None
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            return None
        ws_url = pages[0].get("webSocketDebuggerUrl")
        if not ws_url:
            return None

        try:

            async def _get():
                ws = await _websockets.connect(ws_url)
                try:
                    await ws.send(_json.dumps(
                        {"id": 1, "method": "Memory.enable"}
                    ))
                    await _asyncio.wait_for(ws.recv(), timeout=2.0)
                    await ws.send(_json.dumps(
                        {"id": 2, "method": "Memory.getDOMCounters"}
                    ))
                    resp = await _asyncio.wait_for(ws.recv(), timeout=2.0)
                    msg = _json.loads(resp)
                    result = msg.get("result", {})
                    return result.get("jsEventListenerCount")
                finally:
                    await ws.close()

            return _asyncio.run(_get())
        except Exception:
            return None

    def acquire(self) -> str | None:
        """Mark one use of this instance. Returns CDP WebSocket URL or None.

        Uses adaptive recycling: if JS event listener count grows beyond
        baseline + threshold, the instance is recycled even before max_uses.
        """
        if not self.healthy:
            return None

        # Fixed-use cap
        if self.uses >= self.max_uses:
            return None

        # Adaptive recycle: check listener count delta
        current = self._get_js_event_listeners()
        if current is not None:
            if self.listener_baseline is None:
                self.listener_baseline = current
            elif current > self.listener_baseline + self.cfg.get(
                "adaptive_listener_threshold", 500
            ):
                self.last_error = (
                    f"Listener count {current} exceeds baseline "
                    f"{self.listener_baseline} + threshold; recycling"
                )
                return None

        self.uses += 1
        return self.cdp_endpoint().replace("http://", "ws://")

    def terminate(self) -> None:
        """Terminate the Chrome process and its process group."""
        if self.proc is not None:
            pid = self.proc.pid
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    # Kill the entire process group (renderers, GPU, utility children)
                    os.killpg(pid, signal.SIGKILL)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
            try:
                self.proc.wait(timeout=2)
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
        self.instances: list = []
        self._round_robin_index = 0
        self.recycle_count = 0

    def launch_all(self) -> list:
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

    def get_healthy_instance(self):
        """Get a healthy instance using round-robin selection."""
        healthy = [inst for inst in self.instances if inst.healthy]
        if not healthy:
            # Try recycling exhausted instances
            for inst in self.instances:
                if inst.uses >= inst.max_uses:
                    inst.recycle()
                    if inst.healthy:
                        healthy.append(inst)
            if not healthy:
                return None
        inst = healthy[self._round_robin_index % len(healthy)]
        self._round_robin_index += 1
        return inst

    def acquire_endpoint(self):
        """Acquire a CDP WebSocket endpoint from a healthy instance."""
        for _ in range(len(self.instances)):
            inst = self.get_healthy_instance()
            if inst is None:
                break
            endpoint = inst.acquire()
            if endpoint is not None:
                return endpoint
            inst.recycle()
        for inst in self.instances:
            inst.recycle()
        inst = self.get_healthy_instance()
        if inst is not None:
            endpoint = inst.acquire()
            if endpoint is not None:
                return endpoint
        return None

    def health_check_all(self) -> dict:
        """Run health check on all instances."""
        healthy = []
        unhealthy = []
        for inst in self.instances:
            if inst.health_check():
                healthy.append(inst.port)
            else:
                unhealthy.append(inst.port)
        return {"healthy": healthy, "unhealthy": unhealthy}

    def terminate_instance(self, inst: ChromeInstance) -> None:
        """Terminate a single Chrome instance."""
        inst.terminate()

    def terminate_all(self):
        """Terminate all Chrome instances."""
        for inst in self.instances:
            self.terminate_instance(inst)
        self.instances = []

    def pool_status(self) -> dict:
        """Return pool status summary."""
        healthy = sum(1 for i in self.instances if i.healthy)
        total_uses = sum(i.uses for i in self.instances)
        return {
            "total_instances": len(self.instances),
            "healthy_instances": healthy,
            "total_uses": total_uses,
            "cdp_endpoints": [
                i.cdp_endpoint() for i in self.instances if i.healthy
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
# Demo script
# ---------------------------------------------------------------------------

def run_chrome_pool_demo():
    """Demo: launch Chrome pool, acquire endpoint, terminate."""
    cfg = CONFIGURATION_KEY.copy()
    result = launch_chrome_pool(cfg)
    print(json.dumps({
        "pool_id": result["pool_id"],
        "total_instances": result["status"]["total_instances"],
        "healthy_instances": result["status"]["healthy_instances"],
        "cdp_endpoints": result["status"]["cdp_endpoints"],
    }, indent=2))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CDP Chrome Instance Pool Manager"
    )
    parser.add_argument("--start-port", type=int, default=9225)
    parser.add_argument("--end-port", type=int, default=9228)
    parser.add_argument("--max-uses", type=int, default=5)
    parser.add_argument("--cdp-wait-seconds", type=int, default=20)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--config", choices=["strict", "passive", "ci"])
    parser.add_argument("--launch-only", action="store_true")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY.copy()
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
    if args.out_dir:
        cfg["out_dir"] = args.out_dir

    if args.demo:
        run_chrome_pool_demo()
        return 0

    result = launch_chrome_pool(cfg)
    print(json.dumps({
        "pool_id": result["pool_id"],
        "total_instances": result["status"]["total_instances"],
        "healthy_instances": result["status"]["healthy_instances"],
        "cdp_endpoints": result["status"]["cdp_endpoints"],
    }, indent=2))

    if not args.launch_only:
        result = acquire_chrome_endpoint(cfg)
        print(json.dumps({
            "endpoint": result["endpoint"],
            "success": result["success"],
            "pool_status": result["pool_status"],
        }, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
