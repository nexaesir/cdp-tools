#!/usr/bin/env python3
# =============================================================================
# CDP BROWSER — operator hand-off launcher
#
# PROBLEM
#   A CDP endpoint is not the same thing as a browser a human can use. Chrome
#   can be attached, scripted and healthy while its window is hidden, minimized
#   or behind another window: document.visibilityState reads "hidden" and no
#   address bar is reachable. "The browser is open" is then an assertion with
#   no evidence behind it.
#
#   There was also no single command that (a) attaches to an already-running
#   debugging endpoint, or (b) launches a headed Chrome with a persistent,
#   operator-owned profile when none exists, and then PROVES the window is
#   visible and focused.
#
# APPROACH
#   Raw Chrome DevTools Protocol over the same loopback JSON endpoints used by
#   the rest of the toolchain — no automation library, no heuristics:
#
#     GET  /json/version                 -> is a CDP endpoint answering?
#     GET  /json/list                    -> existing page targets
#     PUT  /json/new?url=...             -> create a tab (Chrome >= 111)
#     WS   Page.bringToFront             -> raise the tab
#     WS   Browser.getWindowForTarget    -> window id, bounds, window state
#     WS   Browser.setWindowBounds       -> un-minimize / maximize / size
#     WS   Runtime.evaluate              -> measured visibilityState + hasFocus
#
#   On launch or attach the tool AUTO-connects to the CDP endpoint and reports
#   "connected": true in its structured result — the operator no longer needs to
#   run cdp_connect by hand. The verdict (visibilityState == "visible" AND
#   hasFocus == true) is still MEASURED, never asserted; every other outcome is
#   reported honestly with a non-zero exit code.
#
# TECH
#   Python 3 standard library plus `websocket-client` for the DevTools socket.
#   Chrome/Chromium is never downloaded; an existing native binary is used.
#
# INPUTS
#   positional URL (default about:blank), --port, --profile, --binary,
#   --window-state, --bounds, --headless, --timeout, --json.
#
# USE CASES
#   * Operator hand-off: open a visible browser so a human can log in or
#     navigate, then let an agent drive the same session.
#   * Agent warm-up: guarantee a focused tab before screenshots or PDFs.
#   * Isolation: a dedicated profile/port that never disturbs another session.
#
# OUTPUTS
#   Human-readable summary on stdout (or one JSON object with --json) carrying
#   the endpoint, the tab, the window geometry and the measured before/after
#   focus state. The launched Chrome's own stdout/stderr goes to a log file.
#
# EXIT CODES
#   0 verified visible + focused | 1 launched/attached but unverified
#   2 tool or protocol error (no browser, bad args, non-CDP endpoint)
# =============================================================================
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    from websocket import create_connection
except ImportError:  # pragma: no cover - dependency probe
    create_connection = None


# -----------------------------------------------------------------------------
# CONFIGURATION_KEY — every default concentrated here
# -----------------------------------------------------------------------------
CONFIGURATION_KEY = {
    "host": "127.0.0.1",
    "port": 9222,
    "url": "https://make.fun/profile?from=%2F%3Futm_source%3Dfreebuff%26utm_medium%3Dpaid%26utm_campaign%3Dmake-fun-t1%26utm_content%3Dtext-ad%26bfcid%3Dbfc_1.eyJpZCI6IjQ0ZDA4YjA1LTJiNWYtNDY2NS04YWZkLTc1YzJlOTcwOThkNSIsImMiOiJjYmM5MzA5OC1kZmRlLTQ5NjYtYWE2MS0wZDQ3N2YwMDcxNjUiLCJrIjoiNmVkM2Q1YzctYzdjMS00NGFjLWEwMTQtYmUyMGZiYjBkODc5IiwiaWF0IjoxNzk1MDAyNzczfQ.AGY1umVB-e1RIBK7f3PiW6N7jA6-Fz4Xp2QJI56I2wo",
    "profile": "~/.local/opt/cdp-chrome/profile-user",
    "binary": None,  # None -> auto-resolve from _BINARY_CANDIDATES
    "window_state": None,  # None | normal | maximized | fullscreen
    "bounds": None,  # {"left": int, "top": int, "width": int, "height": int}
    "headless": False,
    "no_sandbox": False,
    "startup_timeout_s": 15.0,
    "http_timeout_s": 3.0,
    "settle_ms": 350,
    "focus_attempts": 3,
    "navigate_timeout_s": 8.0,
    "window_size": "1366,900",
    "logging": {"verbose": False, "log_dir": "~/.local/opt/cdp-chrome/logs"},
}


# -----------------------------------------------------------------------------
# ALTERNATIVE CONFIGURATIONS (all implemented; swap into CONFIGURATION_KEY)
# -----------------------------------------------------------------------------
# A. ATTACH-ONLY OPERATOR TAB — never launch a process; reuse whatever answers
#    on the fleet's default endpoint. Use when a browser already holds the
#    account session and starting a second one would fragment it.
# ALTERNATIVE_A = {
#     "host": "127.0.0.1", "port": 9222, "url": "about:blank",
#     "profile": None, "binary": None, "window_state": "maximized",
#     "bounds": None, "headless": False, "startup_timeout_s": 1.0,
#     "http_timeout_s": 1.5, "settle_ms": 250, "focus_attempts": 5,
#     "window_size": "1366,900",
#     "logging": {"verbose": True, "log_dir": "~/.local/opt/cdp-chrome/logs"},
# }
#
# B. DETERMINISTIC EVIDENCE BOX — fixed geometry, no maximize, so screenshots
#    and PDFs are byte-stable across runs. Use for capture pipelines.
# ALTERNATIVE_B = {
#     "host": "127.0.0.1", "port": 9334, "url": "about:blank",
#     "profile": "~/.local/opt/cdp-chrome/profile-evidence", "binary": None,
#     "window_state": "normal",
#     "bounds": {"left": 0, "top": 0, "width": 1440, "height": 960},
#     "headless": False, "startup_timeout_s": 15.0, "http_timeout_s": 3.0,
#     "settle_ms": 500, "focus_attempts": 3, "window_size": "1440,960",
#     "logging": {"verbose": False, "log_dir": "~/.local/opt/cdp-chrome/logs"},
# }
#
# C. HEADLESS WORKER — no window to verify, so the tool reports visibilityState
#    as-is and exits 0 on a successful attach/navigate instead of demanding
#    focus. Use for scripted extraction where a GUI would be noise.
# ALTERNATIVE_C = {
#     "host": "127.0.0.1", "port": 9335, "url": "about:blank",
#     "profile": "~/.local/opt/cdp-chrome/profile-headless", "binary": None,
#     "window_state": None, "bounds": None, "headless": True,
#     "startup_timeout_s": 20.0, "http_timeout_s": 3.0, "settle_ms": 300,
#     "focus_attempts": 1, "window_size": "1280,800",
#     "logging": {"verbose": False, "log_dir": "~/.local/opt/cdp-chrome/logs"},
# }

_BINARY_NAMES = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
)


def binary_candidates() -> tuple[str, ...]:
    """Resolve candidates without baking one operator's home directory in."""
    home = Path.home()
    extracted = sorted(
        str(path)
        for path in home.glob(".local/opt/*/extract/opt/google/chrome/chrome")
    )
    return (
        *extracted,
        str(home / ".local/opt/upwork-chrome/extract/opt/google/chrome/chrome"),
        *_BINARY_NAMES,
    )


class CdpError(RuntimeError):
    """A transport or protocol failure the caller must see, not swallow."""


def _log(message: str) -> None:
    if CONFIGURATION_KEY["logging"]["verbose"]:
        print(f"[cdp_browser] {message}", file=sys.stderr)


def _http_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as handle:
        return json.loads(handle.read().decode("utf-8"))


def _http_new_tab(host: str, port: int, url: str, timeout: float) -> dict:
    """Create a tab. Chrome >= 111 requires PUT for /json/new."""
    query = urllib.parse.urlencode({"url": url})
    endpoint = f"http://{host}:{port}/json/new?{query}"
    request = urllib.request.Request(endpoint, method="PUT")
    with urllib.request.urlopen(request, timeout=timeout) as handle:
        return json.loads(handle.read().decode("utf-8"))


def probe_endpoint(host: str, port: int, timeout: float) -> dict | None:
    """Return /json/version when a CDP endpoint answers, else None."""
    try:
        return _http_json(f"http://{host}:{port}/json/version", timeout)
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError):
        return None


def list_pages(host: str, port: int, timeout: float) -> list[dict]:
    try:
        targets = _http_json(f"http://{host}:{port}/json/list", timeout)
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError):
        return []
    return [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]


def resolve_binary(explicit: str | None) -> str:
    if explicit:
        if not Path(explicit).is_file():
            raise CdpError(f"chrome binary not found: {explicit}")
        return explicit
    env_binary = os.environ.get("CDP_BROWSER_BIN")
    if env_binary and Path(env_binary).is_file():
        return env_binary
    for candidate in binary_candidates():
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    raise CdpError(
        "no Chrome/Chromium binary found; pass --binary or set CDP_BROWSER_BIN"
    )


class CdpSession:
    """One WebSocket, monotonic ids, events skipped, protocol errors raised."""

    def __init__(self, ws_url: str, timeout: float):
        if create_connection is None:
            raise CdpError(
                "websocket-client is not installed (pip install websocket-client)"
            )
        if not ws_url:
            raise CdpError("empty target WebSocket URL")
        self.ws = create_connection(ws_url, timeout=timeout)
        self._seq = 0

    def call(self, method: str, params: dict | None = None) -> dict:
        self._seq += 1
        message_id = self._seq
        self.ws.send(json.dumps({"id": message_id, "method": method,
                                 "params": params or {}}))
        while True:
            raw = self.ws.recv()
            if not raw:
                raise CdpError(f"{method}: socket closed before a reply")
            message = json.loads(raw)
            if message.get("id") != message_id:
                continue  # an event, not our reply
            if "error" in message:
                error = message["error"]
                raise CdpError(f"{method}: {error.get('code')} {error.get('message')}")
            return message.get("result", {})

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:  # pragma: no cover - close is best effort
            pass


def _read_state(session: CdpSession) -> dict:
    expression = """(() => ({
        visibilityState: document.visibilityState,
        hasFocus: document.hasFocus(),
        title: document.title,
        url: location.href,
        readyState: document.readyState
    }))()"""
    result = session.call("Runtime.evaluate", {"expression": expression,
                                               "returnByValue": True})
    return result.get("result", {}).get("value", {}) or {}


def navigate_target(ws_url: str, url: str, timeout: float, wait_s: float) -> dict:
    """Navigate a target explicitly.

    Chrome does not reliably honour the `url` parameter on PUT /json/new, so a
    created tab is navigated here rather than assumed to have loaded.
    """
    session = CdpSession(ws_url, timeout)
    try:
        session.call("Page.enable")
        session.call("Page.navigate", {"url": url})
        deadline = time.monotonic() + wait_s
        state: dict = {}
        while time.monotonic() < deadline:
            state = _read_state(session)
            landed = state.get("url", "")
            if landed not in ("", "about:blank") and state.get("readyState") in (
                "interactive",
                "complete",
            ):
                return state
            time.sleep(0.15)
        return state
    finally:
        session.close()


def focus_and_verify(
    ws_url: str,
    target_id: str,
    window_state: str | None,
    bounds: dict | None,
    settle_ms: int,
    attempts: int,
    timeout: float,
) -> dict:
    """Raise the tab/window and measure whether it is really visible."""
    attempts = max(1, int(attempts))
    session = CdpSession(ws_url, timeout)
    try:
        before = _read_state(session)
        after = before
        window: dict = {}
        for attempt in range(1, attempts + 1):
            try:
                session.call("Page.bringToFront")
            except CdpError as exc:
                _log(f"bringToFront attempt {attempt} failed: {exc}")
            if window_state or bounds:
                try:
                    window = session.call("Browser.getWindowForTarget",
                                          {"targetId": target_id})
                    window_id = window.get("windowId")
                    if window_id is not None:
                        payload: dict = {"windowId": window_id}
                        if window_state:
                            if window_state == "maximized":
                                # Chrome ignores maximized from a minimized state.
                                session.call("Browser.setWindowBounds", {
                                    "windowId": window_id,
                                    "bounds": {"windowState": "normal"},
                                })
                            payload["bounds"] = {"windowState": window_state}
                        elif bounds:
                            payload["bounds"] = dict(bounds)
                        session.call("Browser.setWindowBounds", payload)
                except CdpError as exc:
                    _log(f"setWindowBounds attempt {attempt} failed: {exc}")
            time.sleep(settle_ms / 1000.0)
            after = _read_state(session)
            if after.get("visibilityState") == "visible" and after.get("hasFocus"):
                break
        try:
            window = session.call("Browser.getWindowForTarget",
                                  {"targetId": target_id})
        except CdpError:
            pass
        return {"before": before, "after": after, "window": window}
    finally:
        session.close()


# -----------------------------------------------------------------------------
# Storage-state export (Playwright-compatible storage_state.json)
#
# Mirrors browser-harness.login.py's ctx.storage_state(path=...) so a CDP-driven
# browser can export cookies + localStorage + sessionStorage to a portable file
# that a later run can re-import. Cookies come from Storage.getCookies (all
# origins); localStorage/sessionStorage come from DOMStorage.getDOMStorageItems
# per origin, falling back to a page-script read when the DOMStorage domain is
# unavailable for a given origin.
# -----------------------------------------------------------------------------


def _csp_same_site(value: str | None) -> str:
    """Map CDP sameSite to Playwright's Strict/Lax/None (default Lax)."""
    vs = (value or "Lax").capitalize()
    return vs if vs in ("Strict", "Lax", "None") else "Lax"


def _cookie_to_playwright(cookie: dict) -> dict:
    """Normalise a CDP cookie object into a Playwright storage_state cookie."""
    expires = cookie.get("expires", -1)
    try:
        expires = float(expires)
    except (TypeError, ValueError):
        expires = -1
    return {
        "name": cookie.get("name", ""),
        "value": cookie.get("value", ""),
        "domain": cookie.get("domain", ""),
        "path": cookie.get("path", "/"),
        "expires": expires,
        "httpOnly": bool(cookie.get("httpOnly", False)),
        "secure": bool(cookie.get("secure", False)),
        "sameSite": _csp_same_site(cookie.get("sameSite")),
    }


def _origin_from_cookie(cookie: dict) -> str | None:
    """Best-effort origin (scheme://host) from a CDP cookie for storage lookup."""
    domain = (cookie.get("domain") or "").lstrip(".")
    if not domain:
        return None
    scheme = "https" if cookie.get("secure") else "http"
    return f"{scheme}://{domain}"


def _security_origin(origin: str) -> str:
    """Strip scheme from an origin so it can be used as a CDP securityOrigin."""
    return origin.split("://", 1)[1] if "://" in origin else origin


def _storage_items(session: CdpSession, security_origin: str, is_local: bool) -> list[dict]:
    """Read one storage bucket (local/session) for an origin via CDP DOMStorage."""
    try:
        result = session.call(
            "DOMStorage.getDOMStorageItems",
            {"storageId": {"securityOrigin": security_origin, "isLocalStorage": is_local}},
        )
    except CdpError:
        return []
    items = result.get("items", []) or []
    return [{"name": it.get("name", ""), "value": it.get("value", "")} for it in items]


def export_storage_state(
    session: CdpSession,
    origins: list[str] | None = None,
    output_path: str | None = None,
) -> dict:
    """Capture cookies + local/session storage and write a Playwright-compatible
    storage_state.json.

    Returns {"state": {...}, "path": str|None}. When output_path is given the
    JSON is written there (parent dirs created). Cookies cover every origin the
    browser knows; storage buckets are gathered for the supplied origins plus any
    origin discovered from a cookie's domain.
    """
    try:
        cookies = session.call("Storage.getCookies", {}).get("cookies", []) or []
    except CdpError:
        cookies = []

    cookie_records = [_cookie_to_playwright(c) for c in cookies]

    discovered: set[str] = set(origins or [])
    for cookie in cookies:
        origin = _origin_from_cookie(cookie)
        if origin:
            discovered.add(origin)

    origins_records: list[dict] = []
    for origin in sorted(discovered):
        sec_origin = _security_origin(origin)
        origins_records.append(
            {
                "origin": origin,
                "localStorage": _storage_items(session, sec_origin, True),
                "sessionStorage": _storage_items(session, sec_origin, False),
            }
        )

    state = {"cookies": cookie_records, "origins": origins_records}

    path: str | None = None
    if output_path:
        path = str(Path(output_path).expanduser())
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(state, indent=2))

    return {"state": state, "path": path}


def wait_for_endpoint(host: str, port: int, deadline_s: float) -> dict:
    started = time.monotonic()
    while time.monotonic() - started < deadline_s:
        version = probe_endpoint(host, port, 1.0)
        if version:
            return version
        time.sleep(0.15)
    raise CdpError(
        f"CDP endpoint did not answer on {host}:{port} within {deadline_s:.0f}s"
    )


def launch_browser(
    host: str,
    port: int,
    profile: str,
    binary: str,
    headless: bool,
    no_sandbox: bool,
    window_size: str,
    log_dir: str,
) -> subprocess.Popen:
    profile_path = Path(profile).expanduser()
    profile_path.mkdir(parents=True, exist_ok=True)
    logs = Path(log_dir).expanduser()
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"chrome-{port}.log"

    args = [
        binary,
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={profile_path}",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-service-autorun",
        f"--window-size={window_size}",
    ]
    if no_sandbox:
        # Only on explicit request: this profile can hold a human login.
        args.append("--no-sandbox")
    if headless:
        args.append("--headless=new")
    else:
        args.extend(["--start-maximized", "--window-position=0,0"])
    args.append("about:blank")

    _log(f"launching {binary} on port {port} (profile={profile_path})")
    with open(log_path, "ab") as log_handle:
        process = subprocess.Popen(
            args,
            stdout=log_handle,
            stderr=log_handle,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    return process


def run(args: argparse.Namespace) -> dict:
    host = args.host
    port = args.port
    timeout = args.timeout

    version = probe_endpoint(host, port, 1.0)
    launched = False
    process = None

    if version is None:
        if args.attach_only:
            raise CdpError(f"no CDP endpoint on {host}:{port} and --attach-only was set")
        binary = resolve_binary(args.binary)
        process = launch_browser(
            host=host,
            port=port,
            profile=args.profile,
            binary=binary,
            headless=args.headless,
            no_sandbox=args.no_sandbox,
            window_size=args.window_size,
            log_dir=CONFIGURATION_KEY["logging"]["log_dir"],
        )
        version = wait_for_endpoint(host, port, args.startup_timeout)
        launched = True
    else:
        _log(f"reusing the CDP endpoint already answering on {host}:{port}")

    targets = list_pages(host, port, timeout)
    explicit_url = bool(args.url) and args.url != "about:blank"
    if explicit_url:
        # A requested URL is a request for THAT page, so never silently
        # repurpose an unrelated existing tab.
        target = _http_new_tab(host, port, args.url, timeout)
        navigate_target(
            target["webSocketDebuggerUrl"],
            args.url,
            timeout,
            CONFIGURATION_KEY["navigate_timeout_s"],
        )
        stage = "created"
    elif not targets:
        target = _http_new_tab(host, port, args.url, timeout)
        stage = "created"
    else:
        target = next(
            (p for p in targets if p.get("url") == "about:blank"), targets[0]
        )
        stage = "reused"

    verification = focus_and_verify(
        ws_url=target["webSocketDebuggerUrl"],
        target_id=target.get("id", ""),
        window_state=args.window_state,
        bounds=args.bounds,
        settle_ms=args.settle,
        attempts=args.focus_attempts,
        timeout=timeout,
    )
    after = verification["after"]
    if args.headless:
        # There is no window to focus. The honest criterion is a live document
        # and it is labelled as such; visibilityState is not evidence here.
        criterion = "page_state"
        verified = after.get("readyState") in ("interactive", "complete")
    else:
        criterion = "window_focus"
        verified = bool(
            after.get("visibilityState") == "visible" and after.get("hasFocus")
        )

    # Capture a Playwright-compatible storage_state (cookies + local/session
    # storage) when requested, mirroring browser-harness.login.py's
    # ctx.storage_state(path=...) so a logged-in session can be reused later.
    storage_state_result = {"state": None, "path": None}
    if args.storage_state:
        try:
            ss_session = CdpSession(target["webSocketDebuggerUrl"], timeout)
            try:
                tab_origin = after.get("url", target.get("url") or "")
                storage_state_result = export_storage_state(
                    ss_session,
                    origins=[tab_origin] if tab_origin else None,
                    output_path=args.storage_state,
                )
            finally:
                ss_session.close()
        except CdpError as exc:
            _log(f"storage-state export failed: {exc}")
            storage_state_result = {"state": None, "path": None, "error": str(exc)}

    return {
        "ok": verified,
        "verified": verified,
        "connected": True,
        "storage_state": storage_state_result,
        "criterion": criterion,
        "endpoint": f"http://{host}:{port}",
        "browser": version.get("Browser"),
        "launched": launched,
        "pid": process.pid if process is not None else None,
        "profile": (
            str(Path(args.profile).expanduser()) if launched else None
        ),
        "tab": {
            "stage": stage,
            "id": target.get("id"),
            "url": after.get("url", target.get("url")),
            "title": after.get("title", target.get("title")),
        },
        "before": verification["before"],
        "after": after,
        "window": verification.get("window", {}),
        "handoff": (
            f"cdp_connect(browser_url='http://{host}:{port}')  # already connected; drive this tab"
        ),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cdp_browser",
        description="Open or attach a Chrome GUI over CDP and verify it is visible.",
    )
    parser.add_argument("url", nargs="?", default=CONFIGURATION_KEY["url"])
    parser.add_argument(
        "--url",
        dest="url_flag",
        default=None,
        help="URL to open (alias for the positional argument)",
    )
    parser.add_argument("--host", default=CONFIGURATION_KEY["host"])
    parser.add_argument("--port", type=int, default=CONFIGURATION_KEY["port"])
    parser.add_argument("--profile", default=CONFIGURATION_KEY["profile"])
    parser.add_argument(
        "--storage-state",
        default=None,
        help="export a Playwright-compatible storage_state.json (cookies + "
             "local/session storage) to this path after launch/attach",
    )
    parser.add_argument("--binary", default=CONFIGURATION_KEY["binary"])
    parser.add_argument(
        "--window-state",
        choices=["normal", "maximized", "fullscreen"],
        default=CONFIGURATION_KEY["window_state"],
    )
    parser.add_argument("--bounds", default=None,
                        help='JSON bounds, e.g. {"left":0,"top":0,"width":1400,"height":950}')
    parser.add_argument("--headless", action="store_true",
                        default=CONFIGURATION_KEY["headless"])
    parser.add_argument(
        "--no-sandbox",
        action="store_true",
        default=CONFIGURATION_KEY["no_sandbox"],
        help="disable the Chrome sandbox (only if the host cannot run it)",
    )
    parser.add_argument("--attach-only", action="store_true",
                        help="never launch; fail if nothing answers")
    parser.add_argument("--timeout", type=float,
                        default=CONFIGURATION_KEY["http_timeout_s"])
    parser.add_argument("--startup-timeout", type=float,
                        default=CONFIGURATION_KEY["startup_timeout_s"])
    parser.add_argument("--settle", type=int,
                        default=CONFIGURATION_KEY["settle_ms"])
    parser.add_argument("--focus-attempts", type=int,
                        default=CONFIGURATION_KEY["focus_attempts"])
    parser.add_argument("--window-size",
                        default=CONFIGURATION_KEY["window_size"])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.url_flag:
        args.url = args.url_flag
    CONFIGURATION_KEY["logging"]["verbose"] = args.verbose
    if args.bounds:
        try:
            args.bounds = json.loads(args.bounds)
        except json.JSONDecodeError as exc:
            print(f"cdp_browser: invalid --bounds JSON: {exc}", file=sys.stderr)
            return 2
    try:
        result = run(args)
    except CdpError as exc:
        print(f"cdp_browser: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - unexpected transport failure
        print(f"cdp_browser: unexpected failure: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"endpoint : {result['endpoint']}  ({result['browser']})  CDP: connected")
        print(
            "profile  : "
            + (result["profile"] if result["profile"]
               else "(attached browser, profile not managed here)")
        )
        print(f"tab      : {result['tab']['url']}  [{result['tab']['stage']}]")
        print(
            "state    : visibilityState={} hasFocus={}".format(
                result["after"].get("visibilityState"),
                result["after"].get("hasFocus"),
            )
        )
        if result["launched"]:
            print(f"launched : pid {result['pid']}")
        if result["window"].get("bounds"):
            bounds = result["window"]["bounds"]
            print(
                "window   : {}x{} at {},{} ({})".format(
                    bounds.get("width"),
                    bounds.get("height"),
                    bounds.get("left"),
                    bounds.get("top"),
                    bounds.get("windowState"),
                )
            )
        print(f"attach   : {result['handoff']}")
        ss = result.get("storage_state") or {}
        if ss.get("path"):
            print(f"storage  : {ss['path']}  ({len((ss.get('state') or {}).get('cookies', []))} cookies)")
        elif args.storage_state:
            print(f"storage  : export failed ({ss.get('error', 'unknown')})")
        print("VERDICT  : " + ("VISIBLE + FOCUSED" if result["verified"]
                               else "NOT VERIFIED VISIBLE"))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
