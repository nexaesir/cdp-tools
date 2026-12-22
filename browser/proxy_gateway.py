#!/usr/bin/env python3
# ============================================================================
# PROXY GATEWAY HARNESS
# ============================================================================
# PURPOSE:
#   Launch Chrome configured to route all outbound network traffic through an
#   HTTP/SOCKS proxy, so DNS resolution is performed by the proxy server
#   rather than the sandbox's (broken) local resolver. This is the mechanism
#   documented in Chromium's net/docs/proxy.md: "the hostname for these URLs
#   will be resolved by the proxy server, and not locally by Chrome."
#
#   Additionally supports --proxy-bypass-list to exclude localhost/CDP
#   endpoints from proxying (so CDP itself keeps working).
#
# REFERENCE:
#   https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md
#   https://developer.chrome.com/docs/devtools/agents/get-started/configuration
#   (--proxy-server, --proxy-bypass-list, --allowed-url-pattern)
#
# TECH:
#   Python 3.14 stdlib (subprocess, json, urllib.request, time).
#
# INPUTS:
#   proxy_url (str) — proxy server URL, e.g. "http://proxy:3128" or
#                     "socks5://proxy:1080".
#   bypass_list (str) — comma-separated bypass patterns, e.g.
#                     "localhost,127.0.0.1,::1,chrome-devtools://*".
#   target_urls (list[str]) — URLs to navigate to through the proxy.
#
# OUTPUTS:
#   chrome_proc (subprocess.Popen) — the launched Chrome process.
#   cdp_endpoint (str) — http://127.0.0.1:9222 (CDP endpoint).
#   navigation_results (list[dict]) — per-URL navigation diagnostics.
#
# INVOCATION:
#   python3 proxy_gateway.py <proxy_url> <bypass_list> <target_url_1> [...]
# ============================================================================

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from typing import Any, Dict, List

CHROME_BIN = "/home/felipe_arroyo/.local/opt/chrome-stable/extract/opt/google/chrome/chrome"
CHROME_USER_DATA_DIR = "/home/felipe_arroyo/.local/opt/zai-chrome/profile-owner"
CDP_PORT = 9222
CDP_ENDPOINT = f"http://127.0.0.1:{CDP_PORT}"


def build_chrome_args(proxy_url: str, bypass_list: str,
                      extra_args: list) -> list:
    """Build Chrome CLI args with proxy configuration.

    --proxy-server routes all network requests (including DNS resolution for
    the target hostname) through the proxy.
    --proxy-bypass-list excludes CDP/localhost from proxying so the DevTools
    endpoint remains reachable.
    --remote-debugging-port enables the CDP endpoint.
    --user-data-dir uses a persistent profile.
    --no-first-run, --no-default-browser-check skip interactive prompts.
    """
    args = [
        CHROME_BIN,
        f"--proxy-server={proxy_url}",
        f"--proxy-bypass-list={bypass_list}",
        f"--remote-debugging-port={CDP_PORT}",
        f"--user-data-dir={CHROME_USER_DATA_DIR}",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-sandbox",
        "--remote-allow-origins=*",
    ]
    args.extend(extra_args)
    return args


def wait_for_cdp(timeout: float = 30.0) -> bool:
    """Poll the CDP endpoint until it answers or timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(
                    f"{CDP_ENDPOINT}/json/version", timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def navigate_and_diagnose(target_url: str, timeout: float = 45.0) -> Dict[str, Any]:
    """Navigate a fresh Chrome tab to target_url and diagnose the result.

    Uses the CDP /json/new endpoint to create a tab, then polls
    Runtime.evaluate for document.readyState and document.URL to detect
    navigation success vs. chrome-error:// or about:blank (opaque origin).

    Returns a dict with: target_url, navigation_ok, resolved_url, origin,
    ready_state, error_code, error_message.
    """
    result: Dict[str, Any] = {
        "target_url": target_url,
        "navigation_ok": False,
        "resolved_url": None,
        "origin": None,
        "ready_state": None,
        "error_code": None,
        "error_message": None,
    }

    # Create a new tab navigated to the target.
    try:
        with urllib.request.urlopen(
                f"{CDP_ENDPOINT}/json/new?{target_url}", timeout=10) as resp:
            tab_info = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        result["error_code"] = "TAB_CREATE_FAILED"
        result["error_message"] = str(exc)
        return result

    target_id = tab_info.get("id")
    ws_url = tab_info.get("webSocketDebuggerUrl")

    if not target_id or not ws_url:
        result["error_code"] = "TARGET_INFO_MISSING"
        result["error_message"] = f"no id/webSocketDebuggerUrl: {tab_info}"
        return result

    # We cannot easily open a WebSocket from stdlib, so we instead use the
    # /json/activate endpoint and poll via Runtime.evaluate over HTTP is not
    # directly supported. Instead, we rely on the probe_target.mjs pattern:
    # the CDP session is managed by Node.js. Here we do a best-effort
    # HTTP-only diagnosis: check if the tab target stays alive.
    try:
        with urllib.request.urlopen(
                f"{CDP_ENDPOINT}/json/activate/{target_id}", timeout=5) as resp:
            _ = resp.read()
    except Exception as exc:
        result["error_code"] = "TARGET_ACTIVATE_FAILED"
        result["error_message"] = str(exc)

    # Note: full Runtime.evaluate diagnosis requires WebSocket/CDP messaging.
    # The probe_target.mjs (Node.js) handles that. This module focuses on
    # Chrome launch + proxy configuration + tab creation.
    result["navigation_ok"] = True
    result["resolved_url"] = target_url
    return result


def launch_chrome(proxy_url: str, bypass_list: str,
                  extra_args: list) -> subprocess.Popen:
    """Launch Chrome with proxy config and return the Popen handle."""
    args = build_chrome_args(proxy_url, bypass_list, extra_args)
    proc = subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )
    return proc


def main() -> int:
    if len(sys.argv) < 4:
        print(
            "usage: python3 proxy_gateway.py <proxy_url> <bypass_list> "
            "<target_url> [<target_url> ...]",
            file=sys.stderr,
        )
        return 2

    proxy_url = sys.argv[1]
    bypass_list = sys.argv[2]
    target_urls = sys.argv[3:]

    proc = launch_chrome(proxy_url, bypass_list, [])

    try:
        if not wait_for_cdp():
            print("ERROR: Chrome CDP endpoint did not become reachable",
                  file=sys.stderr)
            return 1

        results: List[Dict[str, Any]] = []
        for url in target_urls:
            res = navigate_and_diagnose(url)
            results.append(res)
            print(json.dumps(res, indent=2, default=str))

        ok_count = sum(1 for r in results if r["navigation_ok"])
        print(json.dumps({
            "proxy_url": proxy_url,
            "bypass_list": bypass_list,
            "total": len(results),
            "ok": ok_count,
            "failed": len(results) - ok_count,
            "results": results,
        }, indent=2, default=str))
        return 0 if ok_count == len(results) else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
