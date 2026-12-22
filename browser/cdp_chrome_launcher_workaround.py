# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_chrome_launcher_workaround — a standalone Python script that
# launches fresh Chrome instances on ports 9225-9228 with D-Bus remediation
# flags to overcome DBus connection failures in WSL2 Linux environments.
#
# Problem: Launching Chrome with --remote-debugging-port on WSL2 Ubuntu fails
# with D-Bus errors:
#   "Failed to connect to the bus: Could not parse server address: Unknown
#   address type"
#   "Failed to call method: org.freedesktop.DBus.NameHasOwner: object_path= /
#   org/freedesktop/DBus: unknown error type"
# These errors prevent Chrome from binding to the remote-debugging port,
# making CDP tools (cdp_104-cdp_118) unable to connect to fresh Chrome
# instances for live testing.
#
# Root cause: Chrome attempts to connect to the D-Bus session bus on startup,
# but WSL2 Linux environments often lack a running D-Bus daemon or have an
# inaccessible/unknown bus address. Chrome treats D-Bus connection failure as
# non-fatal in some cases but it can prevent the DevTools endpoint from
# becoming reachable.
#
# Approach: Launch Chrome with D-Bus-disabling and WSL2-compatible flags so
# that Chrome starts without attempting D-Bus communication:
#   1. --disable-dbus — disables Chrome's D-Bus integration entirely.
#   2. --disable-dev-shm-usage — avoids /dev/shm issues common in WSL2.
#   3. --disable-gpu — disables GPU acceleration (headless-safe).
#   4. --disable-software-rasterizer — avoids software rendering fallback.
#   5. --disable-background-networking — reduces network chatter.
#   6. --disable-sync — disables Chrome sync service.
#   7. --no-sandbox — required in WSL2 without user namespace support.
#   8. --no-zygote — avoids zygote process issues in containers/WSL2.
#   9. --disable-background-timer-throttling — keeps timers alive in background.
#   10. --disable-renderer-backgrounding — prevents renderer suspension.
#
# Approach: For each port (9225-9228), launch Chrome with a unique user-data-dir
# so instances don't conflict, navigate to about:blank, wait for the CDP
# DevTools endpoint to become reachable on /json/version, and report success
# or failure per port.
#
# Tech: Python 3.14 stdlib only (json, subprocess, time, os, sys, pathlib,
# argparse, urllib.request). No third-party dependencies.
#
# Inputs:  port range (default 9225-9228), Chrome binary path, user-data-dir
#          base path, timeout seconds.
# Outputs: Per-port launch result (success/failure, PID, CDP endpoint URL,
#          error message), saved as JSON to --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_chrome_launcher_workaround.py
#
# Determinism: Same inputs produce the same set of launch attempts; PID values
# and timing are the only time-varying fields.
# Safety (fail-closed, charter §3): Only launches Chrome locally; no remote
# connections; no credentials; no state-changing requests; user-data-dirs are
# created under /tmp and can be cleaned up by the caller.
#
# Three commercial use values:
#   1. Bug-bounty tool testing — enables live testing of cdp_104-cdp_118
#      isolated-world tools against fresh Chrome instances.
#   2. CDP pipeline orchestration — the 4-agent pipeline (agent_i-iv) needs
#      dedicated Chrome instances on ports 9225-9228 for parallel tool testing.
#   3. WSL2 Chrome automation — provides a reusable D-Bus-free Chrome launch
#      pattern for any CDP-based workflow on WSL2 Linux.
#

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen, URLError, HTTPError

CHROME_BIN_DEFAULT = "/home/felipe_arroyo/.local/opt/chrome-stable/extract/opt/google/chrome/chrome"

# Chrome flags that disable D-Bus and are WSL2-safe.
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
    # Port range to launch Chrome instances on.
    "start_port": 9225,
    "end_port": 9228,
    # Chrome launch arguments (DBus-free + WSL2-safe).
    "chrome_flags": CHROME_DBUS_FREE_FLAGS,
    # Base directory for per-port user-data-dirs.
    "user_data_dir_base": "/tmp/cdp_chrome_profiles",
    # How long to wait (seconds) for the CDP endpoint per port.
    "cdp_wait_seconds": 15,
    # Poll interval (seconds) while waiting for CDP.
    "cdp_poll_interval": 0.5,
    # URL to navigate to on first launch (about:blank is D-Bus-free).
    "first_url": "about:blank",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "chrome_launcher_workaround",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/chrome_launcher_workaround",
    "output_filename": "chrome_launcher_report",
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9228,
    "chrome_flags": CHROME_DBUS_FREE_FLAGS,
    "user_data_dir_base": "/tmp/cdp_chrome_profiles_strict",
    "cdp_wait_seconds": 30,
    "cdp_poll_interval": 0.25,
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "chrome_launcher_workaround_strict",
    "out_dir": "/tmp/chrome_launcher_workaround_strict",
    "output_filename": "chrome_launcher_report_strict",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
}

PASSIVE_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9226,
    "chrome_flags": CHROME_DBUS_FREE_FLAGS,
    "user_data_dir_base": "/tmp/cdp_chrome_profiles_passive",
    "cdp_wait_seconds": 10,
    "cdp_poll_interval": 1.0,
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "chrome_launcher_workaround_passive",
    "out_dir": "/tmp/chrome_launcher_workaround_passive",
    "output_filename": "chrome_launcher_report_passive",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
    "single_process": True,
}

CI_CONFIG = {
    "chrome_bin": CHROME_BIN_DEFAULT,
    "start_port": 9225,
    "end_port": 9225,
    "chrome_flags": CHROME_DBUS_FREE_FLAGS,
    "user_data_dir_base": "/tmp/cdp_chrome_profiles_ci",
    "cdp_wait_seconds": 20,
    "cdp_poll_interval": 0.5,
    "first_url": "about:blank",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "chrome_launcher_workaround_ci",
    "out_dir": "/tmp/chrome_launcher_workaround_ci",
    "output_filename": "chrome_launcher_report_ci",
    "headless": True,
    "hide_scrollbars": True,
    "mute_audio": True,
    "fail_on_any_port_down": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: Chrome launcher with D-Bus remediation
# ---------------------------------------------------------------------------


def build_chrome_args(cfg: dict, port: int, user_data_dir: str) -> list:
    """Build Chrome launch arguments with D-Bus-free flags.

    The --disable-dbus flag is the key remediation for D-Bus connection
    failures in WSL2 Linux environments.
    """
    args = [
        cfg["chrome_bin"],
        f"--remote-debugging-port={port}",
        f"--user-data-dir={user_data_dir}",
        "--remote-allow-origins=*",
    ]
    args.extend(cfg["chrome_flags"])
    # Add headless/visibility flags if elected.
    if cfg.get("headless"):
        args.append("--headless=new")
    if cfg.get("hide_scrollbars"):
        args.append("--hide-scrollbars")
    if cfg.get("mute_audio"):
        args.append("--mute-audio")
    if cfg.get("single_process"):
        args.append("--single-process")
    # Navigate to first_url on launch.
    if cfg.get("first_url"):
        args.append(cfg["first_url"])
    return args


def is_cdp_reachable(port: int, timeout: float = 2.0) -> bool:
    """Check if the CDP DevTools endpoint is reachable on a port."""
    url = f"http://127.0.0.1:{port}/json/version"
    try:
        with urlopen(url, timeout=timeout) as resp:
            return resp.status == 200
    except (URLError, HTTPError, OSError, ValueError):
        return False


def launch_chrome_on_port(cfg: dict, port: int) -> dict:
    """Launch a Chrome instance on a specific port with D-Bus remediation.

    Returns a dict with port, pid, success, cdp_endpoint, error, and
    launch_ms.
    """
    user_data_dir = os.path.join(cfg["user_data_dir_base"], f"port_{port}")
    os.makedirs(user_data_dir, exist_ok=True)

    args = build_chrome_args(cfg, port, user_data_dir)

    if cfg["logging"]["verbose"]:
        print(f"[launch] port={port} args={' '.join(args[:3])}...")

    start = time.time()
    proc = None
    error = None
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception as exc:
        error = f"Failed to launch Chrome: {exc}"
        return {
            "port": port,
            "pid": None,
            "success": False,
            "cdp_endpoint": f"http://127.0.0.1:{port}",
            "error": error,
            "launch_ms": int((time.time() - start) * 1000),
            "user_data_dir": user_data_dir,
        }

    # Wait for CDP endpoint to become reachable.
    cdp_endpoint = f"http://127.0.0.1:{port}"
    cdp_ok = False
    deadline = time.time() + cfg["cdp_wait_seconds"]
    while time.time() < deadline:
        if proc.poll() is not None:
            # Chrome process exited.
            error = f"Chrome process exited with code {proc.returncode}"
            break
        if is_cdp_reachable(port, timeout=1.0):
            cdp_ok = True
            break
        time.sleep(cfg["cdp_poll_interval"])

    if not cdp_ok and error is None:
        error = f"CDP endpoint not reachable within {cfg['cdp_wait_seconds']}s"

    launch_ms = int((time.time() - start) * 1000)

    return {
        "port": port,
        "pid": proc.pid if proc else None,
        "success": cdp_ok,
        "cdp_endpoint": cdp_endpoint if cdp_ok else None,
        "error": error,
        "launch_ms": launch_ms,
        "user_data_dir": user_data_dir,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def launch_chrome_instances(cfg: dict | None = None) -> dict:
    """Launch Chrome instances on all ports in range with D-Bus remediation."""
    cfg = cfg or CONFIGURATION_KEY
    start_port = cfg["start_port"]
    end_port = cfg["end_port"]
    destination = Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    results = []
    for port in range(start_port, end_port + 1):
        result = launch_chrome_on_port(cfg, port)
        results.append(result)
        if cfg["logging"]["verbose"]:
            status = "SUCCESS" if result["success"] else "FAILED"
            print(f"[port {port}] {status} pid={result['pid']} "
                  f"error={result['error']} launch_ms={result['launch_ms']}")

    successful = [r for r in results if r["success"]]
    failed = [r for r in results if not r["success"]]

    report = {
        "launcher_id": __import__("hashlib").sha256(
            f"chrome_launcher:{time.time()}".encode()
        ).hexdigest()[:16],
        "start_port": start_port,
        "end_port": end_port,
        "total_ports": end_port - start_port + 1,
        "successful": len(successful),
        "failed": len(failed),
        "chrome_flags": cfg["chrome_flags"],
        "results": results,
        "cdp_endpoints": [r["cdp_endpoint"] for r in successful],
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "read_only": True,
        "note": "Chrome instances launched with --disable-dbus to remediate "
                "D-Bus connection failures in WSL2 Linux environments.",
    }

    # Emit outputs
    report_path = destination / f"{cfg['output_filename']}.json"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")

    return {
        "launcher_id": report["launcher_id"],
        "report": str(report_path),
        "total_ports": report["total_ports"],
        "successful": len(successful),
        "failed": len(failed),
        "results": results,
        "cdp_endpoints": report["cdp_endpoints"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Chrome launcher with D-Bus remediation for CDP tools"
    )
    parser.add_argument(
        "--start-port", type=int, default=9225,
        help="Starting port for Chrome instances (default 9225)"
    )
    parser.add_argument(
        "--end-port", type=int, default=9228,
        help="Ending port for Chrome instances (default 9228)"
    )
    parser.add_argument(
        "--chrome-bin", default=CHROME_BIN_DEFAULT,
        help="Path to Chrome binary"
    )
    parser.add_argument(
        "--user-data-dir-base", default="/tmp/cdp_chrome_profiles",
        help="Base directory for per-port user-data-dirs"
    )
    parser.add_argument(
        "--cdp-wait-seconds", type=int, default=15,
        help="Seconds to wait for CDP endpoint per port"
    )
    parser.add_argument(
        "--out-dir", default=None,
        help="Output directory (overrides CONFIGURATION_KEY)"
    )
    parser.add_argument(
        "--config", choices=["strict", "passive", "ci"],
        help="Elect an alternative configuration"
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
    cfg["chrome_bin"] = args.chrome_bin
    cfg["user_data_dir_base"] = args.user_data_dir_base
    cfg["cdp_wait_seconds"] = args.cdp_wait_seconds
    if args.out_dir:
        cfg["out_dir"] = args.out_dir

    try:
        result = asyncio.run(launch_chrome_instances(cfg))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"launcher {result['launcher_id']}")
    print(f"  ports {cfg['start_port']}-{cfg['end_port']}")
    print(f"  successful={result['successful']} failed={result['failed']}")
    print(f"  cdp_endpoints={result['cdp_endpoints']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())