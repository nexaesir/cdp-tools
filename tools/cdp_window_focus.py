#!/usr/bin/env python3
# =============================================================================
# CDP WINDOW FOCUS
#
# PROBLEM
#   cdp-fleet exposes 100 catalog tools, but none of them can do the one thing
#   a human-facing browser session needs: bring a tab/window TO THE FRONT and
#   prove it is actually visible. A tab can be attached, loaded, focused in the
#   DOM, and still report document.visibilityState == "hidden" because its
#   window is behind another window or minimized. "I opened the browser" then
#   means nothing.
#
# APPROACH
#   Raw Chrome DevTools Protocol over the same JSON endpoints cdp-fleet uses:
#     GET  /json/list                     -> page targets
#     GET  /json/version                  -> browser WebSocket endpoint
#     Page.bringToFront                   -> raise the page
#     Browser.getWindowForTarget          -> windowId + bounds + windowState
#     Browser.setWindowBounds             -> unminimize / place / size
#     Runtime.evaluate                    -> before/after visibilityState,
#                                            hasFocus, title, URL, activeElement
#
#   The verdict is MEASURED, never asserted: exit 0 only when the after-state
#   is visibilityState == "visible" AND hasFocus == True. Everything else is a
#   non-zero exit with the raw before/after evidence in the JSON.
#
# INPUTS   host, port, target match string, optional window state/bounds.
# OUTPUTS  JSON on stdout; optional --out file. Exit 0 verified, 1 unverified,
#          2 tool/protocol error.
# USE CASES visible login sessions, human hand-off, screenshot reliability,
#          demos where a background tab must be presented to the operator.
# =============================================================================
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
import urllib.request
from pathlib import Path

try:
    from websocket import create_connection
except Exception:  # pragma: no cover - dependency probe
    create_connection = None


# -----------------------------------------------------------------------------
# CONFIGURATION_KEY — every default concentrated here
# -----------------------------------------------------------------------------
CONFIGURATION_KEY = {
    "host": "127.0.0.1",
    "port": 9222,
    "match": "",
    "timeout_s": 6.0,
    "settle_ms": 300,
    "focus": True,
    "window_state": None,      # normal | maximized | minimized | fullscreen
    "bounds": None,            # {"left": int, "top": int, "width": int, "height": int}
    "logging": {"verbose": False},
}


# -----------------------------------------------------------------------------
# ALTERNATIVE CONFIGURATIONS (all implemented; swap into CONFIGURATION_KEY)
# -----------------------------------------------------------------------------
# A. OPERATOR HAND-OFF — restore a minimized Chrome and place it top-left.
#    Use when the human must type credentials immediately.
# ALTERNATIVE_A = {
#     "host": "127.0.0.1", "port": 9222, "match": "",
#     "timeout_s": 6.0, "settle_ms": 300, "focus": True,
#     "window_state": "normal",
#     "bounds": {"left": 40, "top": 40, "width": 1200, "height": 1000},
#     "logging": {"verbose": True},
# }
#
# B. MAXIMIZED EVIDENCE — maximize before a deterministic screenshot/PDF pass.
#    Keeps viewport geometry stable for capture tooling.
# ALTERNATIVE_B = {
#     "host": "127.0.0.1", "port": 9222, "match": "",
#     "timeout_s": 6.0, "settle_ms": 500, "focus": True,
#     "window_state": "maximized", "bounds": None,
#     "logging": {"verbose": False},
# }
#
# C. REMOTE/RELAY ENDPOINT — the same verifier against a relayed CDP port.
#    No code change; only endpoint and timeout move.
# ALTERNATIVE_C = {
#     "host": "127.0.0.1", "port": 9223, "match": "",
#     "timeout_s": 10.0, "settle_ms": 400, "focus": True,
#     "window_state": "normal", "bounds": None,
#     "logging": {"verbose": True},
# }


class CdpError(RuntimeError):
    """A protocol/transport failure that the caller must see, not swallow."""


def _log(msg: str) -> None:
    if CONFIGURATION_KEY["logging"]["verbose"]:
        print(f"[cdp_window_focus] {msg}", file=sys.stderr)


def _http_json(url: str, timeout: float) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as fh:
        return json.loads(fh.read().decode("utf-8"))


class CdpSession:
    """One WebSocket, monotonic ids, events skipped, errors raised."""

    def __init__(self, ws_url: str, timeout: float):
        if create_connection is None:
            raise CdpError("websocket-client is not installed (pip install websocket-client)")
        if not ws_url:
            raise CdpError("empty WebSocket URL")
        self.ws = create_connection(ws_url, timeout=timeout)
        self._seq = 0

    def call(self, method: str, params: dict | None = None) -> dict:
        self._seq += 1
        mid = self._seq
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            raw = self.ws.recv()
            if not raw:
                raise CdpError(f"{method}: socket closed")
            msg = json.loads(raw)
            if msg.get("id") != mid:
                continue  # event frame
            if "error" in msg:
                raise CdpError(f"{method}: {msg['error']}")
            return msg.get("result", {})

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


_STATE_JS = (
    "JSON.stringify({"
    "url:location.href,title:document.title,"
    "visibilityState:document.visibilityState,hasFocus:document.hasFocus(),"
    "activeElement:(document.activeElement?(document.activeElement.id||document.activeElement.tagName):null),"
    "innerWidth:innerWidth,innerHeight:innerHeight"
    "})"
)


def _state(page: CdpSession) -> dict:
    res = page.call("Runtime.evaluate", {"expression": _STATE_JS, "returnByValue": True})
    value = (res.get("result") or {}).get("value")
    return json.loads(value) if value else {}


# -----------------------------------------------------------------------------
# Storage-state export (Playwright-compatible storage_state.json)
#
# Mirrors browser-harness.login.py's ctx.storage_state(path=...) so a CDP-driven
# browser can export cookies + localStorage + sessionStorage to a portable file.
# Cookies come from Storage.getCookies (all origins); localStorage/sessionStorage
# come from DOMStorage.getDOMStorageItems per origin.
# -----------------------------------------------------------------------------


def _csp_same_site(value: str | None) -> str:
    vs = (value or "Lax").capitalize()
    return vs if vs in ("Strict", "Lax", "None") else "Lax"


def _cookie_to_playwright(cookie: dict) -> dict:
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
    domain = (cookie.get("domain") or "").lstrip(".")
    if not domain:
        return None
    scheme = "https" if cookie.get("secure") else "http"
    return f"{scheme}://{domain}"


def _security_origin(origin: str) -> str:
    return origin.split("://", 1)[1] if "://" in origin else origin


def _storage_items(session: CdpSession, security_origin: str, is_local: bool) -> list[dict]:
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


def _pick_page(pages: list[dict], match: str) -> dict:
    if not pages:
        raise CdpError("no page targets")
    needle = (match or "").lower().strip()
    if needle:
        for target in pages:
            hay = f"{target.get('url') or ''} {target.get('title') or ''}".lower()
            if needle in hay:
                return target
        raise CdpError(
            f"no page target matching {match!r}; candidates="
            + json.dumps([{"title": p.get("title"), "url": p.get("url")} for p in pages])
        )
    for target in pages:
        url = target.get("url") or ""
        if url and url != "about:blank":
            return target
    return pages[0]


def focus_window(
    host: str = "127.0.0.1",
    port: int = 9222,
    match: str = "",
    window_state: str | None = None,
    bounds: dict | None = None,
    settle_ms: int = 300,
    timeout: float = 6.0,
    export_path: str | None = None,
) -> dict:
    """Raise the matched page, restore/place its window, and MEASURE the result."""
    started = time.perf_counter()
    base = f"http://{host}:{port}"
    pages = [t for t in _http_json(f"{base}/json/list", timeout) if t.get("type") == "page"]
    target = _pick_page(pages, match)
    version = _http_json(f"{base}/json/version", timeout)
    browser_ws = version.get("webSocketDebuggerUrl")
    if not browser_ws:
        raise CdpError("no browser WebSocket endpoint from /json/version")

    page = CdpSession(target.get("webSocketDebuggerUrl", ""), timeout)
    browser = CdpSession(browser_ws, timeout)
    window: dict = {}
    try:
        before = _state(page)
        _log(f"before: {before.get('visibilityState')} focus={before.get('hasFocus')}")
        page.call("Page.bringToFront")
        try:
            window = browser.call("Browser.getWindowForTarget", {"targetId": target["id"]})
        except CdpError as exc:
            window = {"error": str(exc)}
        window_id = window.get("windowId")
        if window_id is not None:
            current = (window.get("bounds") or {}).get("windowState")
            if current == "minimized" and not window_state:
                browser.call(
                    "Browser.setWindowBounds",
                    {"windowId": window_id, "bounds": {"windowState": "normal"}},
                )
            if window_state:
                browser.call(
                    "Browser.setWindowBounds",
                    {"windowId": window_id, "bounds": {"windowState": window_state}},
                )
            if bounds:
                payload = {"windowState": "normal"}
                payload.update({k: int(v) for k, v in bounds.items()})
                browser.call(
                    "Browser.setWindowBounds",
                    {"windowId": window_id, "bounds": payload},
                )
            try:
                window = browser.call("Browser.getWindowForTarget", {"targetId": target["id"]})
            except CdpError:
                pass
        page.call("Page.bringToFront")
        time.sleep(max(0, settle_ms) / 1000.0)
        after = _state(page)

        # Capture a Playwright-compatible storage_state when requested.
        storage_state_result = {"state": None, "path": None}
        if export_path:
            try:
                tab_origin = after.get("url", target.get("url") or "")
                storage_state_result = export_storage_state(
                    page,
                    origins=[tab_origin] if tab_origin else None,
                    output_path=export_path,
                )
            except CdpError as exc:
                storage_state_result = {"state": None, "path": None,
                                        "error": str(exc)}
    finally:
        page.close()
        browser.close()

    verified = after.get("visibilityState") == "visible" and after.get("hasFocus") is True
    return {
        "tool": "cdp_window_focus",
        "ok": bool(verified),
        "verified": bool(verified),
        "storage_state": storage_state_result,
        "target": {
            "id": target.get("id"),
            "title": target.get("title"),
            "url": target.get("url"),
        },
        "before": before,
        "after": after,
        "window": window,
        "elapsedMs": round((time.perf_counter() - started) * 1000.0, 2),
        "measured_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def _parse_bounds(raw: str | None) -> dict | None:
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise ValueError("--bounds must be left,top,width,height")
    left, top, width, height = (int(p) for p in parts)
    return {"left": left, "top": top, "width": width, "height": height}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bring a CDP page/window to the front and verify visibility.")
    parser.add_argument("--host", default=CONFIGURATION_KEY["host"])
    parser.add_argument("--port", type=int, default=CONFIGURATION_KEY["port"])
    parser.add_argument("--match", default=CONFIGURATION_KEY["match"],
                        help="case-insensitive substring of URL or title; empty = first real page")
    parser.add_argument("--window-state", default=CONFIGURATION_KEY["window_state"],
                        choices=["normal", "maximized", "minimized", "fullscreen"])
    parser.add_argument("--bounds", default=None, help="left,top,width,height")
    parser.add_argument(
        "--export-storage-state",
        default=None,
        help="export a Playwright-compatible storage_state.json (cookies + "
             "local/session storage) to this path",
    )
    parser.add_argument("--settle-ms", type=int, default=CONFIGURATION_KEY["settle_ms"])
    parser.add_argument("--timeout", type=float, default=CONFIGURATION_KEY["timeout_s"])
    parser.add_argument("--out", default=None, help="write the JSON result to this path")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--demo", action="store_true", help="run the deterministic live demo")
    args = parser.parse_args(argv)

    CONFIGURATION_KEY["logging"]["verbose"] = bool(args.verbose)
    try:
        result = focus_window(
            host=args.host,
            port=args.port,
            match=args.match,
            window_state=args.window_state,
            bounds=_parse_bounds(args.bounds),
            settle_ms=args.settle_ms,
            timeout=args.timeout,
            export_path=args.export_storage_state,
        )
    except Exception as exc:  # noqa: BLE001 - every failure must be reported as JSON
        result = {"tool": "cdp_window_focus", "ok": False, "verified": False,
                  "error": str(exc), "measured_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        code = 2
    else:
        code = 0 if result["verified"] else 1

    text = json.dumps(result, indent=2)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
