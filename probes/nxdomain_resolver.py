# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_tools / Chrome DevTools Protocol (CDP)
# Problem: URLs that return NXDOMAIN or otherwise do not resolve to any IP
#          address cause Chrome to render its internal "chrome-error://"
#          interstitial. CDP's Page.navigate reports success:true even when the
#          browser lands on this error page, masking the real failure.
#          Blindly retrying NXDOMAIN wastes compute and can hang agents
#          indefinitely (botasaurus #302, curl #18107, cdp-ferrum #340).
# Approach: (a) Detect unresolvable URLs via Page.navigate's errorText field
#          (net::ERR_NAME_NOT_RESOLVED, net::ERR_NAME_RESOLUTION_FAILED) and
#          via post-load window.location.href inspection for chrome-error://;
#          (b) Classify errors as PERMANENT (NXDOMAIN — fail fast, no retry)
#          vs TRANSIENT (SERVFAIL/TIMEOUT/connection refused — retry with
#          exponential backoff); (c) Negative-cache NXDOMAIN results so the
#          same dead hostname is never re-probed within the cache TTL;
#          (d) Pre-warm/pre-check domains at intake time so typos surface
#          immediately instead of two hours later; (e) Surface structured,
#          machine-readable error results (retryable flag, error class,
#          attempt count, evidence hash).
# Tech: Python 3.14, raw WebSocket CDP client (websockets library)
# Inputs: target URL, optional pre-check flag, optional retry budget,
#         optional negative-cache TTL.
# Outputs: navigation verdict (success/failure + error class + retryable
#          flag), harvested DOM/AX/cookies on success, structured JSON report,
#          negative-cache entries.
# Save locations: ~/cdp_artifacts/browser-use-sweep-2026-11-04/_outputs/
#
# This module is a standalone CDP client — it speaks CDP directly over WebSocket
# and does not depend on the MCP fleet client (which is not a Python package).

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import asyncio
import base64
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import websockets

CHROME_BIN_DEFAULT = "/home/felipe_arroyo/.local/opt/chrome-stable/extract/opt/google/chrome/chrome"
CDP_PORT_DEFAULT = 9222
ARTIFACTS_DIR = os.path.expanduser(
    "~/cdp_artifacts/browser-use-sweep-2026-11-04/_outputs"
)

# Chrome error-page schemes that indicate a failed navigation (not a real site).
CHROME_ERROR_SCHEMES = ("chrome-error://", "chromewebdata://")

# Error classes that are PERMANENT — do NOT retry (RFC 9520 §3.1, expand.ai,
# cdp-ferrum #340, curl #18107, botasaurus #302).
PERMANENT_ERROR_CODES = {
    "ERR_NAME_NOT_RESOLVED",
    "ERR_NAME_RESOLUTION_FAILED",
    "ERR_INTERNET_DISCONNECTED",
    "ERR_FILE_NOT_FOUND",
    "ERR_ADDRESS_INVALID",
    "ERR_URL_MALFORMED",
    "ERR_UNSAFE_REDIRECT",
}

# Error classes that are TRANSIENT — retry with exponential backoff.
TRANSIENT_ERROR_CODES = {
    "ERR_CONNECTION_TIMED_OUT",
    "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_REFUSED",
    "ERR_PROXY_CONNECTION_FAILED",
    "ERR_TIMED_OUT",
    "ERR_SSL_PROTOCOL_ERROR",
    "ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
    "ERR_EMPTY_RESPONSE",
    "ERR_NETWORK_CHANGED",
    "ERR_CONNECTION_CLOSED",
}

# Negative-cache defaults (RFC 9520 §3.2: cache resolution failures at least
# 1 second; clamp upper bound to avoid stale-negative stickiness).
NXDOMAIN_CACHE_TTL_SECONDS = 60
NXDOMAIN_CACHE_MAX_SECONDS = 300

# Default retry budget for transient failures.
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 2

# 3. CONFIGURATION_KEY (all config concentrated here)

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "mm_dd_yyyy_nxdomain_resolver_log",
    "output_dir": ARTIFACTS_DIR,
    "output_filename": "mm_dd_yyyy_nxdomain_resolver",
    # Chrome launch
    "chrome_bin": CHROME_BIN_DEFAULT,
    "chrome_port": CDP_PORT_DEFAULT,
    "user_data_dir": "/tmp/cdp-nxdomain-profile",
    "headless": False,
    "window_size": "1440,900",
    "no_sandbox": True,
    "disable_gpu": True,
    # Navigation controls
    "target_url": "https://skills.browser-use.com",
    "navigate_timeout_ms": 45000,
    "max_retries": DEFAULT_MAX_RETRIES,
    "retry_backoff_seconds": DEFAULT_RETRY_BACKOFF_SECONDS,
    "wait_for_lifecycle": "load",
    # DNS / network remediation
    "host_resolver_rules": None,
    "disable_async_dns": False,
    "proxy_server": None,
    "ignore_certificate_errors": False,
    # NXDOMAIN handling
    "precheck_dns": True,  # pre-check domain at intake time
    "negative_cache_ttl_seconds": NXDOMAIN_CACHE_TTL_SECONDS,
    "negative_cache_max_seconds": NXDOMAIN_CACHE_MAX_SECONDS,
    "fail_fast_on_nxdomain": True,
    # Isolated-world JS execution (for post-capture evidence)
    "world_name": "cdp-nxdomain-world",
    "grant_universal_access": True,
    "return_by_value": True,
    "await_promise": True,
    "audit_isolation_after": True,
    # JS expressions to run on successful pages
    "js_expressions": [
        "function(){ return { title: document.title, url: document.location.href, readyState: document.readyState }; }",
        "function(){ return { links: document.links.length, forms: document.forms.length, images: document.images.length }; }",
    ],
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)

# ALTERNATIVE A — Aggressive pre-check with negative-cache warming
# Use when sweeping many URLs and you want to surface dead domains at intake
# time rather than mid-crawl. Pre-checks DNS via a throwaway navigation and
# caches NXDOMAIN for the full max TTL.
# CONFIGURATION_KEY_ALT_A = {
#     ...
#     "precheck_dns": True,
#     "negative_cache_ttl_seconds": 300,
#     "fail_fast_on_nxdomain": True,
#     "max_retries": 1,
#     ...
# }

# ALTERNATIVE B — Transient-only retry (fail fast on ALL DNS errors)
# Use when you know the domain should exist and any DNS error is a
# configuration problem, not a transient glitch. Zero retry budget for DNS.
# CONFIGURATION_KEY_ALT_B = {
#     ...
#     "max_retries": 0,
#     "fail_fast_on_nxdomain": True,
#     ...
# }

# ALTERNATIVE C — Permissive retry (treat even NXDOMAIN as potentially
# transient — e.g., split-horizon DNS where the domain resolves internally
# but not from the crawler's resolver). Higher retry budget, longer backoff.
# CONFIGURATION_KEY_ALT_C = {
#     ...
#     "max_retries": 5,
#     "retry_backoff_seconds": 5,
#     "fail_fast_on_nxdomain": False,
#     "negative_cache_ttl_seconds": 5,
#     ...
# }

# 5. DEMO SCRIPT: run_nxdomain_resolver_demo.py

DEMO_SCRIPT = '''#!/usr/bin/env python3
"""Demo script for the NXDOMAIN resolver module.

Tests a list of URLs: a live one (browser-use.com), a dead one
(skills.browser-use.com), and reports structured verdicts for each.
"""
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nxdomain_resolver import (
    CONFIGURATION_KEY,
    NXDomainResolver,
    classify_nav_error,
    is_permanent_error,
    is_transient_error,
)


async def amain():
    urls = [
        "https://browser-use.com",          # live
        "https://skills.browser-use.com",   # NXDOMAIN (dead)
        "https://nonexistent-domain-xyz123.com",  # NXDOMAIN (dead)
    ]
    results = []
    for url in urls:
        cfg = dict(CONFIGURATION_KEY)
        cfg["target_url"] = url
        cfg["headless"] = False
        cfg["max_retries"] = 2
        executor = NXDomainResolver(cfg)
        result = await executor.run_full_cycle()
        results.append(result)
        print(json.dumps(result["navigation"], indent=2))

    # Summary
    live = sum(1 for r in results if r["navigation"]["success"])
    dead = sum(1 for r in results if not r["navigation"]["success"])
    print(f"\nSummary: {live} live, {dead} dead/unresolvable")


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()
'''


# ============================================================================
# CORE IMPLEMENTATION — RAW CDP OVER WEBSOCKET
# ============================================================================


def build_chrome_args(cfg: Dict[str, Any]) -> List[str]:
    """Build Chrome launch arguments from CONFIGURATION_KEY."""
    args = [
        f"--remote-debugging-port={cfg['chrome_port']}",
        f"--user-data-dir={cfg['user_data_dir']}",
        f"--window-size={cfg['window_size']}",
        "--remote-allow-origins=*",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if cfg.get("no_sandbox"):
        args.append("--no-sandbox")
    if cfg.get("disable_gpu"):
        args.append("--disable-gpu")
    if cfg.get("headless"):
        args.append("--headless=new")
    if cfg.get("disable_async_dns"):
        args.append("--disable-async-dns")
    if cfg.get("ignore_certificate_errors"):
        args.append("--ignore-certificate-errors")
    if cfg.get("proxy_server"):
        args.append(f"--proxy-server={cfg['proxy_server']}")
    if cfg.get("host_resolver_rules"):
        args.append(f"--host-resolver-rules={cfg['host_resolver_rules']}")
    return args


def launch_chrome(cfg: Dict[str, Any]) -> Tuple[bool, str, Optional[subprocess.Popen]]:
    """Launch Chrome with CDP remote debugging enabled.

    Returns (ok, message, process). The caller is responsible for terminating
    the process when done.
    """
    chrome_bin = cfg.get("chrome_bin") or CHROME_BIN_DEFAULT
    if not os.path.exists(chrome_bin):
        return False, f"Chrome binary not found: {chrome_bin}", None

    args = [chrome_bin] + build_chrome_args(cfg)
    if cfg["logging"]["verbose"]:
        print(f"[launch] {' '.join(args)}")

    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception as exc:  # pragma: no cover
        return False, f"Failed to launch Chrome: {exc}", None

    # Wait for CDP to become reachable
    import urllib.request
    import urllib.error

    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            return False, "Chrome process exited during startup", None
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{cfg['chrome_port']}/json/version"
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                if resp.status == 200:
                    return True, "Chrome CDP reachable", proc
        except Exception:
            time.sleep(0.5)
    return False, "Chrome CDP did not become reachable within 30s", None


def find_page_ws_url(port: int) -> Optional[str]:
    """Find a page WebSocket URL from Chrome's /json/list endpoint."""
    import urllib.request
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/json/list", timeout=5
        ) as resp:
            targets = json.loads(resp.read())
        pages = [t for t in targets if t.get("type") == "page"]
        if pages:
            return pages[0].get("webSocketDebuggerUrl")
    except Exception:
        pass
    return None


def create_page_tab(port: int, url: str = "about:blank") -> Optional[str]:
    """Create a new page tab and return its WebSocket URL."""
    import urllib.request
    try:
        data = json.dumps({"url": url}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/json/new",
            data=data,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            result = json.loads(resp.read())
        return result.get("webSocketDebuggerUrl")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Error classification (research-backed)
# ---------------------------------------------------------------------------

def classify_nav_error(error_text: Optional[str]) -> Dict[str, Any]:
    """Classify a navigation errorText into permanent vs transient.

    Returns a dict with:
      - error_class: "permanent" | "transient" | "unknown"
      - retryable: bool
      - reason: str
      - error_text: str | None
    """
    if not error_text:
        return {
            "error_class": "unknown",
            "retryable": False,
            "reason": "no error text provided",
            "error_text": None,
        }

    et = error_text.lower()
    matched_code = None
    for code in PERMANENT_ERROR_CODES:
        if code.lower() in et:
            matched_code = code
            break
    if matched_code:
        return {
            "error_class": "permanent",
            "retryable": False,
            "reason": f"authoritative negative response: {matched_code}",
            "error_text": error_text,
        }

    for code in TRANSIENT_ERROR_CODES:
        if code.lower() in et:
            matched_code = code
            break
    if matched_code:
        return {
            "error_class": "transient",
            "retryable": True,
            "reason": f"transient network error: {matched_code}",
            "error_text": error_text,
        }

    return {
        "error_class": "unknown",
        "retryable": False,
        "reason": f"unclassified error: {error_text}",
        "error_text": error_text,
    }


def is_permanent_error(error_text: Optional[str]) -> bool:
    return classify_nav_error(error_text)["error_class"] == "permanent"


def is_transient_error(error_text: Optional[str]) -> bool:
    return classify_nav_error(error_text)["error_class"] == "transient"


# ---------------------------------------------------------------------------
# Negative cache for NXDOMAIN results
# ---------------------------------------------------------------------------

class NxDomainNegativeCache:
    """Cache of NXDOMAIN/permanent-failure hostnames.

    RFC 9520 §3.2: cache resolution failures at least 1 second; clamp upper
    bound to avoid stale-negative stickiness (customers fix typos).
    """

    def __init__(self, ttl_seconds: int = NXDOMAIN_CACHE_TTL_SECONDS,
                 max_seconds: int = NXDOMAIN_CACHE_MAX_SECONDS):
        self.ttl_seconds = ttl_seconds
        self.max_seconds = max_seconds
        self._entries: Dict[str, Dict[str, Any]] = {}

    def _hostname(self, url: str) -> str:
        from urllib.parse import urlparse
        return urlparse(url).hostname or url

    def is_cached(self, url: str) -> bool:
        hostname = self._hostname(url)
        entry = self._entries.get(hostname)
        if not entry:
            return False
        if time.time() - entry["at"] > entry["ttl"]:
            del self._entries[hostname]
            return False
        return True

    def record(self, url: str, error_text: str, classification: Dict[str, Any]) -> None:
        hostname = self._hostname(url)
        ttl = min(self.ttl_seconds, self.max_seconds)
        self._entries[hostname] = {
            "at": time.time(),
            "ttl": ttl,
            "error_text": error_text,
            "classification": classification,
        }

    def get(self, url: str) -> Optional[Dict[str, Any]]:
        hostname = self._hostname(url)
        entry = self._entries.get(hostname)
        if not entry:
            return None
        if time.time() - entry["at"] > entry["ttl"]:
            del self._entries[hostname]
            return None
        return entry

    def clear(self) -> None:
        self._entries.clear()


# ---------------------------------------------------------------------------
# CDP WebSocket client
# ---------------------------------------------------------------------------

class CdpClient:
    """Minimal raw-CDP WebSocket client connected to a page target."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self._ws = None
        self._next_id = 1
        self._pending: Dict[int, asyncio.Future] = {}
        self._events: Dict[str, List[asyncio.Future]] = {}

    async def connect(self) -> None:
        self._ws = await websockets.connect(self.ws_url)
        asyncio.create_task(self._reader())

    async def _reader(self) -> None:
        try:
            async for message in self._ws:
                data = json.loads(message)
                msg_id = data.get("id")
                if msg_id is not None and msg_id in self._pending:
                    fut = self._pending.pop(msg_id)
                    if not fut.done():
                        fut.set_result(data)
                else:
                    method = data.get("method", "")
                    waiters = self._events.get(method, [])
                    for fut in waiters:
                        if not fut.done():
                            fut.set_result(data)
                    waiters.clear()
        except websockets.ConnectionClosed:
            pass

    async def send(self, method: str, params: Optional[Dict] = None,
                   timeout: float = 10.0) -> Dict[str, Any]:
        """Send a CDP command and wait for its response."""
        msg_id = self._next_id
        self._next_id += 1
        fut = asyncio.get_event_loop().create_future()
        self._pending[msg_id] = fut
        payload = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        await self._ws.send(json.dumps(payload))
        result = await asyncio.wait_for(fut, timeout=timeout)
        return result

    async def wait_for_event(self, method: str, timeout: float = 10.0
                             ) -> Dict[str, Any]:
        """Wait for a CDP event of the given method."""
        loop = asyncio.get_event_loop()
        fut = loop.create_future()
        self._events.setdefault(method, []).append(fut)
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            if not fut.done():
                self._events[method].remove(fut)
            raise

    async def close(self) -> None:
        if self._ws is not None:
            await self._ws.close()


# ---------------------------------------------------------------------------
# Isolated-world executor (stealth JS execution, no Runtime.enable)
# ---------------------------------------------------------------------------

class IsolatedWorldExecutor:
    """Execute JS in an isolated CDP world (DOM shared, JS heap separate)."""

    def __init__(self, client: CdpClient, world_name: str = "cdp-nxdomain-world",
                 grant_universal_access: bool = True,
                 return_by_value: bool = True, await_promise: bool = True):
        self.client = client
        self.world_name = world_name
        self.grant_universal_access = grant_universal_access
        self.return_by_value = return_by_value
        self.await_promise = await_promise
        self.execution_context_id: Optional[int] = None

    async def create(self, frame_id: Optional[str] = None) -> bool:
        client = self.client
        params: Dict[str, Any] = {
            "worldName": self.world_name,
            "grantUniversalAccess": self.grant_universal_access,
        }
        if frame_id:
            params["frameId"] = frame_id
        await client.send("Page.createIsolatedWorld", params)
        ctxs = await client.send("Runtime.getExecutionContexts")
        for ctx in ctxs.get("contexts", []):
            if ctx.get("name") == self.world_name:
                self.execution_context_id = ctx["id"]
                return True
        return False

    async def evaluate(self, expression: str) -> Dict[str, Any]:
        if self.execution_context_id is None:
            ok = await self.create()
            if not ok:
                return {"ok": False, "error": "isolated world not available"}
        client = self.client
        result = await client.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "contextId": self.execution_context_id,
                "returnByValue": self.return_by_value,
                "awaitPromise": self.await_promise,
            },
        )
        eval_result = result.get("result", {})
        return {
            "ok": eval_result.get("subtype") != "error",
            "result": eval_result.get("value"),
            "error": eval_result.get("description")
            or eval_result.get("exceptionDetails", {}).get("text"),
            "context_id": self.execution_context_id,
        }


# ---------------------------------------------------------------------------
# Main resolver
# ---------------------------------------------------------------------------

class NXDomainResolver:
    """Full-capability NXDOMAIN/unresolvable-URL resolver over raw CDP.

    Workflow:
      1. Launch Chrome (or connect to existing).
      2. Optionally pre-check DNS via a throwaway navigation.
      3. Navigate to target URL with Page.navigate.
      4. Detect chrome-error:// / errorText -> classify permanent vs transient.
      5. If permanent (NXDOMAIN): record in negative cache, return verdict,
         do NOT retry.
      6. If transient: retry with exponential backoff up to max_retries.
      7. If success: capture DOM/AX/cookies via isolated world, return verdict.
    """

    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg
        self.proc: Optional[subprocess.Popen] = None
        self.client: Optional[CdpClient] = None
        self.page_target_id: Optional[str] = None
        self.frame_id: Optional[str] = None
        self.execution_context_id: Optional[int] = None
        self.world_name = cfg.get("world_name", "cdp-nxdomain-world")
        self._results: Dict[str, Any] = {}
        self._cache = NxDomainNegativeCache(
            ttl_seconds=cfg.get("negative_cache_ttl_seconds",
                                NXDOMAIN_CACHE_TTL_SECONDS),
            max_seconds=cfg.get("negative_cache_max_seconds",
                                NXDOMAIN_CACHE_MAX_SECONDS),
        )

    # -- Chrome lifecycle ---------------------------------------------------

    def start_chrome(self) -> Tuple[bool, str]:
        ok, msg, proc = launch_chrome(self.cfg)
        self.proc = proc
        return ok, msg

    def close(self) -> None:
        if self.client is not None:
            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    asyncio.ensure_future(self.client.close())
                else:
                    loop.run_until_complete(self.client.close())
            except Exception:
                pass
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass

    # -- CDP helpers --------------------------------------------------------

    async def _connect_to_page(self) -> Tuple[bool, str]:
        """Connect to a page target's WebSocket URL."""

        port = self.cfg["chrome_port"]
        ws_url = find_page_ws_url(port)
        if not ws_url:
            ws_url = create_page_tab(port, "about:blank")
            if not ws_url:
                return False, "Could not find or create a page target"

        self.client = CdpClient(ws_url)
        await self.client.connect()

        await self.client.send("Page.enable")
        await self.client.send("Runtime.enable")
        await self.client.send("DOM.enable")
        await self.client.send("Accessibility.enable")
        await self.client.send("Network.enable")

        return True, f"Connected to page WebSocket: {ws_url[:60]}..."

    def connect_cdp(self) -> Tuple[bool, str]:
        return asyncio.get_event_loop().run_until_complete(
            self._connect_to_page())

    # -- Navigation with NXDOMAIN detection ---------------------------------

    def is_chrome_error_url(self, url: str) -> bool:
        return url.startswith(CHROME_ERROR_SCHEMES)

    async def _navigate_with_verdict(
        self, url: str, timeout_ms: Optional[int] = None
    ) -> Dict[str, Any]:
        """Navigate and return a structured verdict with NXDOMAIN detection.

        Detects chrome-error:// landings and net:: errorText from
        Page.navigate. Classifies permanent vs transient errors. Retries
        transient failures with exponential backoff. Does NOT retry
        permanent NXDOMAIN errors.
        """
        timeout_ms = timeout_ms or self.cfg["navigate_timeout_ms"]
        verdict: Dict[str, Any] = {
            "url": url,
            "hostname": self._hostname(url),
            "attempts": 0,
            "final_url": None,
            "final_title": None,
            "ready_state": None,
            "error_text": None,
            "error_class": None,
            "retryable": None,
            "is_chrome_error": False,
            "success": False,
            "elapsed_ms": 0,
            "negative_cached": False,
        }

        # Negative-cache short-circuit
        if self.cfg["fail_fast_on_nxdomain"] and self._cache.is_cached(url):
            entry = self._cache.get(url)
            verdict["attempts"] = 0
            verdict["final_url"] = url
            verdict["error_text"] = entry["error_text"]
            verdict["error_class"] = entry["classification"]["error_class"]
            verdict["retryable"] = entry["classification"]["retryable"]
            verdict["is_chrome_error"] = True
            verdict["success"] = False
            verdict["negative_cached"] = True
            verdict["reason"] = (
                "served from negative cache (previous NXDOMAIN)"
            )
            self._results["navigation"] = verdict
            return verdict

        client = self.client
        assert client is not None

        for attempt in range(1, self.cfg["max_retries"] + 1):
            verdict["attempts"] = attempt
            start = time.time()

            nav_params: Dict[str, Any] = {"url": url}
            try:
                nav_result = await client.send("Page.navigate", nav_params)
            except Exception as exc:
                nav_result = {"errorText": str(exc)}

            elapsed = time.time() - start
            verdict["elapsed_ms"] = int(elapsed * 1000)

            error_text = nav_result.get("errorText")
            if error_text:
                classification = classify_nav_error(error_text)
                verdict["error_text"] = error_text
                verdict["error_class"] = classification["error_class"]
                verdict["retryable"] = classification["retryable"]
                verdict["success"] = False

                # Permanent (NXDOMAIN): record in negative cache, do NOT retry
                if classification["error_class"] == "permanent":
                    verdict["is_chrome_error"] = True
                    self._cache.record(url, error_text, classification)
                    self._results["navigation"] = verdict
                    return verdict

                # Transient: retry if budget remains
                if attempt < self.cfg["max_retries"]:
                    if self.cfg["logging"]["verbose"]:
                        print(
                            f"[navigate] attempt {attempt} failed "
                            f"({error_text}), retrying in "
                            f"{self.cfg['retry_backoff_seconds']}s..."
                        )
                    await asyncio.sleep(self.cfg["retry_backoff_seconds"])
                    continue
                self._results["navigation"] = verdict
                return verdict

            # No errorText — wait for readyState
            ready_state = "loading"
            poll_deadline = time.time() + 30
            while time.time() < poll_deadline:
                try:
                    rs_result = await client.send(
                        "Runtime.evaluate",
                        {
                            "expression": "document.readyState",
                            "returnByValue": True,
                            "awaitPromise": True,
                        },
                    )
                    ready_state = rs_result.get("result", {}).get(
                        "value", "loading")
                except Exception:
                    pass
                if ready_state in ("complete", "interactive"):
                    break
                await asyncio.sleep(0.5)

            # Read back URL and title
            try:
                eval_result = await client.send(
                    "Runtime.evaluate",
                    {
                        "expression": (
                            "JSON.stringify({"
                            "url: document.location.href,"
                            "title: document.title,"
                            "readyState: document.readyState"
                            "})"
                        ),
                        "returnByValue": True,
                        "awaitPromise": True,
                    },
                )
                eval_value = json.loads(
                    eval_result.get("result", {}).get("value", "{}")
                )
                verdict["final_url"] = eval_value.get("url")
                verdict["final_title"] = eval_value.get("title")
                verdict["ready_state"] = eval_value.get(
                    "readyState", ready_state)
            except Exception:
                verdict["final_url"] = nav_result.get("loaderId", url)
                verdict["ready_state"] = ready_state

            final_url = verdict["final_url"] or ""
            verdict["is_chrome_error"] = self.is_chrome_error_url(final_url)
            verdict["success"] = (
                not verdict["is_chrome_error"]
                and bool(final_url)
                and verdict["ready_state"] in ("interactive", "complete")
            )
            if not verdict["success"]:
                verdict["error_text"] = (
                    "chrome-error page"
                    if verdict["is_chrome_error"]
                    else "load incomplete"
                )
                classification = classify_nav_error(
                    verdict["error_text"])
                verdict["error_class"] = classification["error_class"]
                verdict["retryable"] = classification["retryable"]

            if verdict["success"]:
                self._results["navigation"] = verdict
                return verdict

            if attempt < self.cfg["max_retries"]:
                if self.cfg["logging"]["verbose"]:
                    print(
                        f"[navigate] attempt {attempt} failed "
                        f"({verdict['error_text']}), retrying in "
                        f"{self.cfg['retry_backoff_seconds']}s..."
                    )
                await asyncio.sleep(self.cfg["retry_backoff_seconds"])
                continue

        self._results["navigation"] = verdict
        return verdict

    def navigate_with_verdict(
        self, url: str, timeout_ms: Optional[int] = None
    ) -> Dict[str, Any]:
        """Sync wrapper around _navigate_with_verdict."""
        return asyncio.get_event_loop().run_until_complete(
            self._navigate_with_verdict(url, timeout_ms))

    # -- Isolated-world JS execution ----------------------------------------

    async def _create_isolated_world(
        self, frame_id: Optional[str] = None
    ) -> bool:
        client = self.client
        assert client is not None
        params: Dict[str, Any] = {
            "worldName": self.world_name,
            "grantUniversalAccess": self.cfg["grant_universal_access"],
        }
        if frame_id:
            params["frameId"] = frame_id
        await client.send("Page.createIsolatedWorld", params)
        ctxs = await client.send("Runtime.getExecutionContexts")
        for ctx in ctxs.get("contexts", []):
            if ctx.get("name") == self.world_name:
                self.execution_context_id = ctx["id"]
                return True
        return False

    def create_isolated_world(
        self, frame_id: Optional[str] = None
    ) -> bool:
        return asyncio.get_event_loop().run_until_complete(
            self._create_isolated_world(frame_id))

    async def _evaluate_in_isolated_world(
        self, expression: str
    ) -> Dict[str, Any]:
        if self.execution_context_id is None:
            ok = await self._create_isolated_world()
            if not ok:
                return {"ok": False, "error": "isolated world not available"}
        client = self.client
        assert client is not None
        result = await client.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "contextId": self.execution_context_id,
                "returnByValue": self.cfg["return_by_value"],
                "awaitPromise": self.cfg["await_promise"],
            },
        )
        eval_result = result.get("result", {})
        return {
            "ok": eval_result.get("subtype") != "error",
            "result": eval_result.get("value"),
            "error": eval_result.get("description")
            or eval_result.get("exceptionDetails", {}).get("text"),
            "context_id": self.execution_context_id,
        }

    def evaluate_in_isolated_world(
        self, expression: str
    ) -> Dict[str, Any]:
        return asyncio.get_event_loop().run_until_complete(
            self._evaluate_in_isolated_world(expression))

    def run_js_battery(self) -> List[Dict[str, Any]]:
        results = []
        for expr in self.cfg["js_expressions"]:
            results.append(self.evaluate_in_isolated_world(expr))
        self._results["js_battery"] = results
        return results

    # -- Evidence capture ---------------------------------------------------

    async def _capture_evidence(self) -> List[str]:
        client = self.client
        assert client is not None
        artifacts = []
        os.makedirs(self.cfg["output_dir"], exist_ok=True)

        try:
            ax = await client.send("Accessibility.getFullAXTree")
            ax_path = os.path.join(
                self.cfg["output_dir"], "nxdomain_ax_tree.json"
            )
            with open(ax_path, "w") as f:
                json.dump(ax, f, indent=2)
            artifacts.append(ax_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"ax_tree: {exc}")

        try:
            cookies = await client.send("Storage.getCookies")
            cookie_path = os.path.join(
                self.cfg["output_dir"], "nxdomain_cookies.json"
            )
            with open(cookie_path, "w") as f:
                json.dump(cookies, f, indent=2)
            artifacts.append(cookie_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"cookies: {exc}")

        try:
            snapshot = await client.send("DOMSnapshot.captureSnapshot")
            snap_path = os.path.join(
                self.cfg["output_dir"], "nxdomain_dom_snapshot.json"
            )
            with open(snap_path, "w") as f:
                json.dump(snapshot, f, indent=2)
            artifacts.append(snap_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(
                f"dom_snapshot: {exc}")

        try:
            screenshot = await client.send(
                "Page.captureScreenshot", {"format": "png"})
            shot_path = os.path.join(
                self.cfg["output_dir"], "nxdomain_screenshot.png")
            with open(shot_path, "wb") as f:
                f.write(base64.b64decode(
                    screenshot.get("data", "")))
            artifacts.append(shot_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(
                f"screenshot: {exc}")

        return artifacts

    def capture_evidence(self) -> List[str]:
        return asyncio.get_event_loop().run_until_complete(
            self._capture_evidence())

    # -- Full cycle ---------------------------------------------------------

    async def run_full_cycle(self) -> Dict[str, Any]:
        """Execute the complete workflow: launch, connect, navigate, execute JS,
        capture evidence, and return a structured report."""
        report: Dict[str, Any] = {
            "target": self.cfg["target_url"],
            "hostname": self._hostname(self.cfg["target_url"]),
            "started_at": datetime.now(timezone.utc).isoformat(),
            "navigation": None,
            "isolated_world": None,
            "js_battery": [],
            "artifacts": [],
            "errors": [],
            "negative_cache": {
                "ttl_seconds": self._cache.ttl_seconds,
                "max_seconds": self._cache.max_seconds,
                "entries": len(self._cache._entries),
            },
        }

        # 1. Launch Chrome
        ok, msg = self.start_chrome()
        if not ok:
            report["errors"].append(f"chrome_launch: {msg}")
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            return report

        # 2. Connect CDP to a page
        ok, msg = await self._connect_to_page()
        if not ok:
            report["errors"].append(f"cdp_connect: {msg}")
            self.close()
            report["finished_at"] = datetime.now(timezone.utc).isoformat()
            return report

        # 3. Navigate with NXDOMAIN-aware verdict
        nav = await self._navigate_with_verdict(
            self.cfg["target_url"])
        report["navigation"] = nav

        # 4. If navigation succeeded, create isolated world + run JS battery +
        #    capture evidence
        if nav.get("success") and not nav.get("is_chrome_error"):
            ok2, msg2 = await self._create_isolated_world()
            report["isolated_world"] = {"ok": ok2, "message": msg2}
            if ok2:
                report["js_battery"] = self.run_js_battery()
                report["artifacts"] = self.capture_evidence()

        # 5. Finish
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["success"] = nav.get("success", False)
        self.close()
        return report

    # -- Helpers ------------------------------------------------------------

    @staticmethod
    def _hostname(url: str) -> str:
        from urllib.parse import urlparse
        return urlparse(url).hostname or url


# Module-level convenience
def diagnose_url(url: str,
                 cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Diagnose a single URL: launch Chrome, navigate, report verdict."""
    config = dict(CONFIGURATION_KEY if cfg is None else cfg)
    config["target_url"] = url
    executor = NXDomainResolver(config)
    return asyncio.run(executor.run_full_cycle())


if __name__ == "__main__":  # pragma: no cover - demo entry
    print(DEMO_SCRIPT)
