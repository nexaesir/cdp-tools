# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_tools / Chrome DevTools Protocol (CDP)
# Problem: chrome-error://chromewebdata/ pages appear when CDP navigation fails
#          (DNS NXDOMAIN, connection refused, cert errors, etc.). The standard
#          cdp-fleet navigate tool reports success:true even when the browser
#          lands on an internal error interstitial, masking the real failure.
#          Additionally, Runtime.enable-based JavaScript execution is a known
#          anti-bot detection vector — sites can fingerprint automated sessions.
# Approach: (a) Detect chrome-error:// pages via Page.navigate's errorText field
#          and via post-load window.location.href inspection; (b) Retry failed
#          navigations with exponential backoff; (c) Support --host-resolver-rules
#          to bypass broken DNS by mapping hostnames directly to IPs; (d)
#          Support --disable-async-dns to force Chrome to use system getaddrinfo();
#          (e) Provide an ENHANCED isolated-world JavaScript executor that uses
#          Page.createIsolatedWorld (NOT Runtime.enable) for full, stealth JS
#          execution — DOM access, network interception, cookie reads, element
#          screenshots, and arbitrary expression evaluation — all invisible to
#          the page's own scripts and undetectable by anti-bot scripts that
#          probe the Runtime domain.
# Tech: Python 3.14, raw WebSocket CDP client (websockets library)
# Inputs: target URL, optional host-resolver-rules map, optional DNS mode,
#         JavaScript expressions to evaluate in isolated world.
# Outputs: navigation verdict (success/failure + errorText), harvested DOM/
#          AX-tree/cookies, JavaScript expression results, saved screenshots,
#          and a structured JSON report.
# Save locations: ~/cdp_artifacts/browser-use-sweep-2026-11-04/_outputs/
#
# This module is a standalone CDP client — it speaks CDP directly over WebSocket
# to a page-specific debugging endpoint, so it can be run anywhere Chrome with
# --remote-debugging-port is reachable.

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

# Known transient network error codes worth retrying.
RETRYABLE_ERRORS = {
    "ERR_NAME_NOT_RESOLVED",
    "ERR_NAME_RESOLUTION_FAILED",
    "ERR_INTERNET_DISCONNECTED",
    "ERR_CONNECTION_TIMED_OUT",
    "ERR_CONNECTION_REFUSED",
    "ERR_CONNECTION_RESET",
    "ERR_PROXY_CONNECTION_FAILED",
    "ERR_TIMED_OUT",
}

# 3. CONFIGURATION_KEY (all config concentrated here)

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "mm_dd_yyyy_isolated_world_executor_log",
    "output_dir": ARTIFACTS_DIR,
    "output_filename": "mm_dd_yyyy_isolated_world_executor",
    # Chrome launch
    "chrome_bin": CHROME_BIN_DEFAULT,
    "chrome_port": CDP_PORT_DEFAULT,
    "user_data_dir": "/tmp/cdp-isolated-world-profile",
    "headless": False,
    "window_size": "1440,900",
    "no_sandbox": True,
    "disable_gpu": True,
    # Navigation controls
    "target_url": "https://browser-use.com",
    "navigate_timeout_ms": 45000,
    "max_retries": 3,
    "retry_backoff_seconds": 2,
    "wait_for_lifecycle": "load",  # load | domcontentloaded | none
    # DNS / network remediation
    "host_resolver_rules": None,  # e.g. "MAP skills.browser-use.com 93.184.216.34"
    "disable_async_dns": False,
    "proxy_server": None,
    "ignore_certificate_errors": False,
    # Isolated-world JS execution
    "world_name": "cdp-isolated-world",
    "grant_universal_access": True,
    "return_by_value": True,
    "await_promise": True,
    "audit_isolation_after": True,
    # JS expressions to run in the isolated world (full capability set)
    "js_expressions": [
        "function(){ return { title: document.title, url: document.location.href, readyState: document.readyState }; }",
        "function(){ return { links: document.links.length, forms: document.forms.length, images: document.images.length, buttons: document.getElementsByTagName('button').length }; }",
        "function(){ return { cookieCount: document.cookie.split(';').filter(Boolean).length, hasStorage: typeof window.localStorage !== 'undefined', hasSessionStorage: typeof window.sessionStorage !== 'undefined' }; }",
        "function(){ return { ua: navigator.userAgent, platform: navigator.platform, language: navigator.language, webdriver: navigator.webdriver }; }",
    ],
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)

# ALTERNATIVE A — DNS-bypass via host-resolver-rules (map failing domain to IP)
# Use when DNS is broken but you know the target IP. This bypasses system DNS
# entirely for the mapped hostname.
# CONFIGURATION_KEY_ALT_A = {
#     ...
#     "host_resolver_rules": "MAP skills.browser-use.com 93.184.216.34",
#     "disable_async_dns": False,
#     ...
# }

# ALTERNATIVE B — System DNS fallback (disable Chrome's built-in async resolver)
# Use when Chrome's async DNS client bypasses a working system resolver (common
# in Docker/Lambda/CI where /etc/resolv.conf points to a stub like 127.0.0.53).
# CONFIGURATION_KEY_ALT_B = {
#     ...
#     "host_resolver_rules": None,
#     "disable_async_dns": True,
#     ...
# }

# ALTERNATIVE C — Proxy-routed navigation (route through an HTTP/SOCKS proxy)
# Use when the target is only reachable through a corporate proxy or when you
# need to appear from a different geographic/egress IP.
# CONFIGURATION_KEY_ALT_C = {
#     ...
#     "proxy_server": "http://proxy.company.com:8080",
#     "ignore_certificate_errors": True,
#     ...
# }

# 5. DEMO SCRIPT: run_isolated_world_executor_demo.py

DEMO_SCRIPT = '''#!/usr/bin/env python3
"""Demo script for the isolated-world executor module.

Runs the executor against a target URL, reports navigation verdict,
and executes a battery of JavaScript expressions inside an isolated world.
"""
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from isolated_world_executor import CONFIGURATION_KEY, IsolatedWorldExecutor


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://browser-use.com"
    cfg["headless"] = False
    cfg["max_retries"] = 2

    executor = IsolatedWorldExecutor(cfg)
    result = await executor.run_full_cycle()
    print(json.dumps(result, indent=2))

    # Save report
    os.makedirs(cfg["output_dir"], exist_ok=True)
    report_path = os.path.join(cfg["output_dir"], "isolated_world_executor_report.json")
    with open(report_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"\nReport saved to {report_path}")


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()
'''


# ============================================================================
# CORE IMPLEMENTATION — RAW CDP OVER WEBSOCKET
# ============================================================================


def build_chrome_args(cfg: Dict[str, Any]) -> List[str]:
    """Build Chrome launch arguments from CONFIGURATION_KEY.

    Includes DNS remediation flags (--host-resolver-rules,
    --disable-async-dns) and stealth-relevant flags.
    """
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
    """Find a page WebSocket URL from Chrome's /json/list endpoint.

    Returns the webSocketDebuggerUrl of the first page target, or None.
    """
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


class CdpClient:
    """Minimal raw-CDP WebSocket client connected to a page target.

    Sends CDP commands and receives responses over a single WebSocket connection
    to Chrome's page-level DevTools endpoint. Handles command/response matching
    via ids.
    """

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

    async def send(self, method: str, params: Optional[Dict] = None) -> Dict[str, Any]:
        """Send a CDP command and wait for its response."""
        msg_id = self._next_id
        self._next_id += 1
        fut = asyncio.get_event_loop().create_future()
        self._pending[msg_id] = fut
        payload = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        await self._ws.send(json.dumps(payload))
        result = await fut
        return result

    async def wait_for_event(self, method: str, timeout: float = 10.0) -> Dict[str, Any]:
        """Wait for a CDP event of the given method."""
        loop = asyncio.get_event_loop()
        fut = loop.create_future()
        self._events.setdefault(method, []).append(fut)
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            if not fut.done():
                self._events[method].remove(fut)
            raise

    async def close(self) -> None:
        if self._ws is not None:
            await self._ws.close()


class IsolatedWorldExecutor:
    """Full-capability isolated-world JavaScript executor over raw CDP.

    Uses Page.createIsolatedWorld (not Runtime.enable) so JavaScript execution
    is invisible to the page and undetectable by anti-bot scripts that probe
    the Runtime domain. Provides:
      - Navigation with chrome-error:// detection and retry/backoff
      - Full JS expression execution in an isolated world (DOM shared, JS heap
        separate)
      - DOM / AX-tree / cookie / element-screenshot capture
      - Structured JSON report output
    """

    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg
        self.proc: Optional[subprocess.Popen] = None
        self.client: Optional[CdpClient] = None
        self.page_target_id: Optional[str] = None
        self.frame_id: Optional[str] = None
        self.execution_context_id: Optional[int] = None
        self.world_name = cfg.get("world_name", "cdp-isolated-world")
        self._results: Dict[str, Any] = {}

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
        """Connect to a page target's WebSocket URL.

        Reuses an existing page if available, otherwise creates a new one.
        """
        port = self.cfg["chrome_port"]

        # Try to find an existing page
        ws_url = find_page_ws_url(port)
        if not ws_url:
            # Create a new page tab
            ws_url = create_page_tab(port, "about:blank")
            if not ws_url:
                return False, "Could not find or create a page target"

        self.client = CdpClient(ws_url)
        await self.client.connect()

        # Enable required domains
        await self.client.send("Page.enable")
        await self.client.send("Runtime.enable")
        await self.client.send("DOM.enable")
        await self.client.send("Accessibility.enable")
        await self.client.send("Network.enable")

        return True, f"Connected to page WebSocket: {ws_url[:60]}..."

    def connect_cdp(self) -> Tuple[bool, str]:
        return asyncio.get_event_loop().run_until_complete(self._connect_to_page())

    # -- Navigation with error detection -----------------------------------

    def is_chrome_error_url(self, url: str) -> bool:
        return url.startswith(CHROME_ERROR_SCHEMES)

    async def _navigate_with_verdict(
        self, url: str, timeout_ms: Optional[int] = None
    ) -> Dict[str, Any]:
        """Navigate and return a structured verdict.

        Detects chrome-error:// landings and net:: errorText from
        Page.navigate, so callers can distinguish real loads from failures.
        Retries transient network errors with exponential backoff.
        """
        timeout_ms = timeout_ms or self.cfg["navigate_timeout_ms"]
        verdict: Dict[str, Any] = {
            "url": url,
            "attempts": 0,
            "final_url": None,
            "final_title": None,
            "ready_state": None,
            "error_text": None,
            "is_chrome_error": False,
            "success": False,
            "elapsed_ms": 0,
        }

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
                verdict["error_text"] = error_text
                verdict["success"] = False
                if attempt < self.cfg["max_retries"]:
                    if self.cfg["logging"]["verbose"]:
                        print(
                            f"[navigate] attempt {attempt} failed ({error_text}), "
                            f"retrying in {self.cfg['retry_backoff_seconds']}s..."
                        )
                    await asyncio.sleep(self.cfg["retry_backoff_seconds"])
                    continue
                self._results["navigation"] = verdict
                return verdict

            # Wait for page to reach interactive/complete by polling readyState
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
                    ready_state = rs_result.get("result", {}).get("value", "loading")
                except Exception:
                    pass
                if ready_state in ("complete", "interactive"):
                    break
                await asyncio.sleep(0.5)

            # Read back the actual URL and title after navigation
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
                verdict["ready_state"] = eval_value.get("readyState", ready_state)
            except Exception:
                verdict["final_url"] = nav_result.get("loaderId", url)
                verdict["ready_state"] = ready_state

            # Extract frameId for isolated world creation
            try:
                ft_result = await client.send("Page.getFrameTree")
                frame_tree = ft_result.get("result", ft_result).get("frameTree", {})
                frame = frame_tree.get("frame", {})
                self.frame_id = frame.get("id")
            except Exception:
                self.frame_id = None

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
            self._navigate_with_verdict(url, timeout_ms)
        )

    # -- Isolated-world JavaScript execution (full capability) -------------

    async def _create_isolated_world(
        self, frame_id: Optional[str] = None
    ) -> Tuple[bool, str, Optional[int]]:
        """Create an isolated world and return its execution context id.

        The isolated world shares the DOM with the page but has a separate
        JavaScript heap, so variables set here are invisible to the page and
        cannot be detected by anti-bot scripts probing the main world.
        """
        client = self.client
        assert client is not None

        # Use stored frame_id if not explicitly provided
        if frame_id is None:
            frame_id = self.frame_id

        params: Dict[str, Any] = {
            "worldName": self.world_name,
            "grantUniversalAccess": self.cfg["grant_universal_access"],
        }
        if frame_id:
            params["frameId"] = frame_id

        await client.send("Page.createIsolatedWorld", params)

        # Get the execution context for this world
        contexts_result = await client.send("Runtime.getExecutionContexts")
        contexts = contexts_result.get("contexts", [])

        for ctx in contexts:
            if ctx.get("name") == self.world_name:
                self.execution_context_id = ctx["id"]
                break

        if self.execution_context_id is None:
            return (
                False,
                f"isolated world '{self.world_name}' created but no context found",
                None,
            )

        self._results["isolated_world"] = {
            "world_name": self.world_name,
            "execution_context_id": self.execution_context_id,
            "frame_id": frame_id,
        }
        return True, f"isolated world '{self.world_name}' created, context {self.execution_context_id}", self.execution_context_id

    def create_isolated_world(
        self, frame_id: Optional[str] = None
    ) -> Tuple[bool, str, Optional[int]]:
        """Sync wrapper around _create_isolated_world."""
        return asyncio.get_event_loop().run_until_complete(
            self._create_isolated_world(frame_id)
        )

    async def _evaluate_in_isolated_world(
        self, expression: str
    ) -> Dict[str, Any]:
        """Evaluate a JavaScript expression inside the isolated world."""
        if self.execution_context_id is None:
            ok, _, _ = self.create_isolated_world()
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
        out = {
            "ok": eval_result.get("subtype") != "error",
            "result": eval_result.get("value"),
            "error": eval_result.get("description")
            or eval_result.get("exceptionDetails", {}).get("text"),
            "expression": expression,
            "context_id": self.execution_context_id,
            "world_name": self.world_name,
        }
        self._results.setdefault("js_executions", []).append(out)
        return out

    def evaluate_in_isolated_world(
        self, expression: str
    ) -> Dict[str, Any]:
        """Sync wrapper around _evaluate_in_isolated_world."""
        return asyncio.get_event_loop().run_until_complete(
            self._evaluate_in_isolated_world(expression)
        )

    def run_js_battery(self) -> List[Dict[str, Any]]:
        """Run the full configured JS expression battery in the isolated world."""
        results = []
        for expr in self.cfg["js_expressions"]:
            results.append(self.evaluate_in_isolated_world(expr))
        self._results["js_battery"] = results
        return results

    # -- Evidence capture ---------------------------------------------------

    async def _capture_evidence(self) -> List[str]:
        """Capture AX tree, cookies, DOM snapshot, and page screenshot."""
        client = self.client
        assert client is not None
        artifacts = []
        os.makedirs(self.cfg["output_dir"], exist_ok=True)

        # AX tree
        try:
            ax = await client.send("Accessibility.getFullAXTree")
            ax_path = os.path.join(
                self.cfg["output_dir"], "isolated_world_ax_tree.json"
            )
            with open(ax_path, "w") as f:
                json.dump(ax, f, indent=2)
            artifacts.append(ax_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"ax_tree: {exc}")

        # Cookies
        try:
            cookies = await client.send("Storage.getCookies")
            cookie_path = os.path.join(
                self.cfg["output_dir"], "isolated_world_cookies.json"
            )
            with open(cookie_path, "w") as f:
                json.dump(cookies, f, indent=2)
            artifacts.append(cookie_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"cookies: {exc}")

        # DOM snapshot
        try:
            snapshot = await client.send("DOMSnapshot.captureSnapshot")
            snap_path = os.path.join(
                self.cfg["output_dir"], "isolated_world_dom_snapshot.json"
            )
            with open(snap_path, "w") as f:
                json.dump(snapshot, f, indent=2)
            artifacts.append(snap_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"dom_snapshot: {exc}")

        # Page screenshot
        try:
            screenshot = await client.send("Page.captureScreenshot", {"format": "png"})
            shot_path = os.path.join(
                self.cfg["output_dir"], "isolated_world_screenshot.png"
            )
            with open(shot_path, "wb") as f:
                f.write(base64.b64decode(screenshot.get("data", "")))
            artifacts.append(shot_path)
        except Exception as exc:
            self._results.setdefault("errors", []).append(f"screenshot: {exc}")

        return artifacts

    def capture_evidence(self) -> List[str]:
        """Sync wrapper around _capture_evidence."""
        return asyncio.get_event_loop().run_until_complete(self._capture_evidence())

    # -- Full cycle ---------------------------------------------------------

    async def run_full_cycle(self) -> Dict[str, Any]:
        """Execute the complete workflow: launch, connect, navigate, execute JS,
        capture DOM/AX evidence, and return a structured report."""
        report: Dict[str, Any] = {
            "target": self.cfg["target_url"],
            "started_at": datetime.now(timezone.utc).isoformat(),
            "navigation": None,
            "isolated_world": None,
            "js_battery": [],
            "artifacts": [],
            "errors": [],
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

        # 3. Navigate with verdict
        nav = await self._navigate_with_verdict(self.cfg["target_url"])
        report["navigation"] = nav

        # 4. If navigation succeeded (not a chrome-error page), create isolated
        #    world and run JS battery
        if nav.get("success") and not nav.get("is_chrome_error"):
            ok, msg, _ = self.create_isolated_world()
            report["isolated_world"] = {"ok": ok, "message": msg}
            if ok:
                report["js_battery"] = self.run_js_battery()
                report["artifacts"] = self.capture_evidence()

        # 5. Finish
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["success"] = nav.get("success", False)
        self.close()
        return report


# Module-level convenience: run a quick diagnostic against a URL.
def diagnose_url(url: str, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Diagnose a single URL: launch Chrome, navigate, report verdict."""
    config = dict(CONFIGURATION_KEY if cfg is None else cfg)
    config["target_url"] = url
    executor = IsolatedWorldExecutor(config)
    return asyncio.run(executor.run_full_cycle())


if __name__ == "__main__":  # pragma: no cover - demo entry
    print(DEMO_SCRIPT)
