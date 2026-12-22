#!/usr/bin/env python3
"""cdp-window MCP server — the missing bring-to-front capability for cdp-fleet.

Two tools, both backed by the verified cdp_window_focus library:
  cdp_window_focus  raise a page/window and prove document.visibilityState
  cdp_window_probe  read visibility/focus without changing anything

Register this server beside cdp-fleet; it takes no secrets and speaks only to
the local CDP endpoint.
"""
from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

import cdp_window_focus as core

svc = FastMCP("cdp-window")


@svc.tool(description="Bring the page matching `match` to the front, restore a minimized window, "
                      "optionally set window state/bounds, and MEASURE visibilityState + hasFocus. "
                      "Exit-verdict: verified=true only when the page is visible and focused.")
def cdp_window_focus(host: str = "127.0.0.1", port: int = 9222, match: str = "",
                     window_state: str | None = None, bounds: str | None = None,
                     settle_ms: int = 300) -> str:
    result = core.focus_window(
        host=host, port=port, match=match, window_state=window_state,
        bounds=core._parse_bounds(bounds), settle_ms=settle_ms,
    )
    return json.dumps(result, indent=2)


@svc.tool(description="Read-only: report the current visibilityState/hasFocus/title/url of the "
                      "page matching `match` without touching the window.")
def cdp_window_probe(host: str = "127.0.0.1", port: int = 9222, match: str = "") -> str:
    base = f"http://{host}:{port}"
    pages = [t for t in core._http_json(f"{base}/json/list", 6.0) if t.get("type") == "page"]
    target = core._pick_page(pages, match)
    session = core.CdpSession(target.get("webSocketDebuggerUrl", ""), 6.0)
    try:
        state = core._state(session)
    finally:
        session.close()
    return json.dumps({"tool": "cdp_window_probe", "target": {
        "id": target.get("id"), "title": target.get("title"), "url": target.get("url")},
        "state": state}, indent=2)


@svc.tool(description="Export a Playwright-compatible storage_state.json (cookies + "
                      "localStorage/sessionStorage per origin) from the page matching `match`. "
                      "Mirrors browser-harness.login.py's ctx.storage_state(path=...) so a "
                      "logged-in CDP session can be reused later.")
def cdp_storage_export(host: str = "127.0.0.1", port: int = 9222, match: str = "",
                       output_path: str = "storage_state.json",
                       origins: str | None = None) -> str:
    base = f"http://{host}:{port}"
    pages = [t for t in core._http_json(f"{base}/json/list", 6.0) if t.get("type") == "page"]
    target = core._pick_page(pages, match)
    origin_list = [o.strip() for o in origins.split(",") if o.strip()] if origins else None
    session = core.CdpSession(target.get("webSocketDebuggerUrl", ""), 6.0)
    try:
        tab_origin = target.get("url") or ""
        result = core.export_storage_state(
            session,
            origins=origin_list or ([tab_origin] if tab_origin else None),
            output_path=output_path,
        )
    finally:
        session.close()
    return json.dumps({"tool": "cdp_storage_export", "target": {
        "id": target.get("id"), "title": target.get("title"), "url": target.get("url")},
        "storage_state": result}, indent=2)


if __name__ == "__main__":
    svc.run()
