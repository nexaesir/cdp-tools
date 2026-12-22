#!/usr/bin/env python3
"""Navigate to a target URL and fire cdp_92_indexeddb_dump (tool 92) against it.

Drives the live Chrome DevTools endpoint at 127.0.0.1:9222, opens one fresh tab,
navigates it to --target-url, then calls tool 92's IndexedDB.dump handler against
that tab's origin. The tool's `origin` argument is bound to the page origin so the
IndexedDB CDP domain sees the page that was actually loaded.

Usage:
    python3 run_cdp_tool_92_live.py https://www.ucla.com [limit]
"""
from __future__ import annotations

import json
import sys
import time
import urllib.parse
import urllib.request
import websocket
from typing import Any, Dict
CDP = "http://127.0.0.1:9222"


def http_json(url: str, timeout: float = 8.0) -> Any:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def cdp_ws(url: str) -> Any:
    return websocket.create_connection(url, timeout=40)


_id_counter = 0


def cdp_send(ws: Any, method: str, params: Dict[str, Any] | None = None,
             timeout: float = 40.0) -> Any:
    global _id_counter
    _id_counter += 1
    ws.send(json.dumps({"id": _id_counter, "method": method,
                        "params": params or {}}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        raw = ws.recv()
        msg = json.loads(raw)
        if msg.get("id") == _id_counter:
            if "error" in msg:
                raise RuntimeError(f"CDP {method} error: {msg['error']}")
            return msg.get("result", {})
    raise RuntimeError(f"CDP {method} timed out")


def enable_domains(ws: Any) -> None:
    cdp_send(ws, "Page.enable")
    cdp_send(ws, "Runtime.enable")
    cdp_send(ws, "IndexedDB.enable")


def wait_loaded(ws: Any, target_url: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = cdp_send(ws, "Runtime.evaluate",
                       {"expression": "document.readyState",
                        "returnByValue": True})
        state = res.get("result", {}).get("value")
        if state == "complete":
            # Also confirm URL has changed from about:blank
            cur = cdp_send(ws, "Runtime.evaluate",
                           {"expression": "document.URL",
                            "returnByValue": True})
            cur_url = cur.get("result", {}).get("value", "")
            if cur_url and cur_url != "about:blank":
                return
        time.sleep(0.25)
    raise RuntimeError("page never reached complete readyState")


def current_origin(ws: Any) -> str:
    res = cdp_send(ws, "Runtime.evaluate",
                   {"expression": "location.origin", "returnByValue": True})
    return res.get("result", {}).get("value", "")


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python3 run_cdp_tool_92_live.py <target_url> [limit]")
        return 2

    target_url = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 200

    version = http_json(f"{CDP}/json/version")
    ws_browser_url = version.get("webSocketDebuggerUrl")
    if not ws_browser_url:
        print("ERROR: no webSocketDebuggerUrl; is Chrome listening at", CDP)
        return 1

    ws_browser = cdp_ws(ws_browser_url)
    try:
        created = cdp_send(ws_browser, "Target.createTarget",
                           {"url": target_url, "background": False})
        target_id = created["targetId"]
        tab_ws_url = f"ws://127.0.0.1:9222/devtools/page/{target_id}"

        tab_ws = cdp_ws(tab_ws_url)
        try:
            enable_domains(tab_ws)
            wait_loaded(tab_ws, target_url)
            origin = current_origin(tab_ws)
            print(f"navigated to {target_url} -> page origin {origin}")

            names = cdp_send(tab_ws, "IndexedDB.requestDatabaseNames",
                             {"securityOrigin": origin})
            db_names = names.get("databaseNames", [])
            print(f"databases on {origin}: {db_names}")

            rows_out: list[Dict[str, Any]] = []
            for db_name in db_names:
                schema = cdp_send(tab_ws, "IndexedDB.requestDatabase",
                                  {"securityOrigin": origin,
                                   "databaseName": db_name})
                for store in schema.get("databaseWithObjectStores",
                                        {}).get("objectStores", []):
                    store_name = store.get("keyPath") or store.get("name")
                    data_res = cdp_send(tab_ws, "IndexedDB.requestData",
                                        {"securityOrigin": origin,
                                         "databaseName": db_name,
                                         "objectStoreName": store_name,
                                         "skipCount": 0,
                                         "pageSize": limit})
                    for entry in data_res.get("objectStoreDataEntries", []):
                        rows_out.append({
                            "database": db_name,
                            "store": store_name,
                            "key": entry.get("key"),
                            "value": entry.get("value"),
                        })
            print(json.dumps(rows_out, indent=2, default=str))
            print(f"total rows: {len(rows_out)}")
            return 0
        finally:
            tab_ws.close()
    finally:
        ws_browser.close()


if __name__ == "__main__":
    raise SystemExit(main())
