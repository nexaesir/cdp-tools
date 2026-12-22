#!/usr/bin/env python3
"""
run_cdp_browser_logger_demo.py — steering demo for cdp_browser_logger.

Rides a running Chrome CDP browser (default 127.0.0.1:9230, launched with
`--remote-debugging-port=9230`) and drives a full steering session in
research_mode:

    1. probe browser identity          GET  :9230/json/version
    2. open a fresh tab                PUT  :9230/json/new?url=...
    3. navigate the tab (CDP)          Page.navigate -> iana.org
    4. evaluate JS + console.log       Runtime.evaluate (triggers
                                       Runtime.consoleAPICalled capture)
    5. steer through the logger API    POST :9231/tool {"execute": true}
                                       (Page.navigate back to example.com)
    6. deliberate failure              shows ok=false / error capture
    7. explicit URL record             record_url_visit()
    8. SSE probe                       GET :9231/log/stream (2.5 s read)
    9. settle, report, clean stop      /health + final snapshot.json

Every step goes through cdp_browser_logger's logging API, so the JSONL +
snapshot.json in cdp_browser_logger_outputs/runs/<run_id>/ contain the full
audit trail of the session.

Usage:
    python3 run_cdp_browser_logger_demo.py              # research_mode
    python3 run_cdp_browser_logger_demo.py audit_mode   # other profile
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Optional

import cdp_browser_logger as cbl

CDP_PORT = 9230
HTTP_PORT = 9231


# ---------------------------------------------------------------------------
# tiny HTTP helpers (stdlib only)
# ---------------------------------------------------------------------------
def http_json(url: str, method: str = "GET", body: Optional[dict] = None,
              timeout: float = 6.0) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


# ---------------------------------------------------------------------------
# steering tools — every call below self-logs via the tool_wrapper decorator
# ---------------------------------------------------------------------------
@cbl.tool_wrapper(name="browser_version", agent_role="pilot", server="browser-http")
def browser_version() -> dict:
    return http_json(f"http://127.0.0.1:{CDP_PORT}/json/version")


@cbl.tool_wrapper(name="cdp_new_tab", agent_role="pilot", server="browser-http")
def cdp_new_tab(url: str) -> dict:
    # Chrome 111+ requires PUT for /json/new; fall back to GET on older builds
    try:
        return http_json(f"http://127.0.0.1:{CDP_PORT}/json/new?url={url}",
                         method="PUT")
    except urllib.error.HTTPError as exc:
        if exc.code in (405, 404):
            return http_json(f"http://127.0.0.1:{CDP_PORT}/json/new?url={url}")
        raise


@cbl.tool_wrapper(name="cdp_navigate", agent_role="pilot", server="browser-cdp")
def cdp_navigate(url: str, session_id: Optional[str] = None) -> dict:
    bridge = cbl.get_bridge()
    assert bridge is not None, "logger not started"
    return bridge.call("Page.navigate", {"url": url}, session_id=session_id)


@cbl.tool_wrapper(name="cdp_eval", agent_role="pilot", server="browser-cdp")
def cdp_eval(expression: str, session_id: Optional[str] = None) -> dict:
    bridge = cbl.get_bridge()
    assert bridge is not None, "logger not started"
    return bridge.call("Runtime.evaluate",
                       {"expression": expression, "returnByValue": True},
                       session_id=session_id)


@cbl.tool_wrapper(name="cdp_deliberate_failure", agent_role="pilot",
                  server="browser-cdp")
def cdp_deliberate_failure() -> dict:
    raise RuntimeError("intentional demo failure — proves ok=false capture")


# ---------------------------------------------------------------------------
# waiters
# ---------------------------------------------------------------------------
def wait_for_bridge(timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        bridge = cbl.get_bridge()
        if bridge and bridge.connected:
            return
        time.sleep(0.2)
    raise RuntimeError("CDP bridge never connected — is Chrome running "
                       f"with --remote-debugging-port={CDP_PORT}?")


def wait_for_session(target_id: str, timeout: float = 8.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        bridge = cbl.get_bridge()
        if bridge:
            sid = bridge.session_for_target(target_id)
            if sid:
                return sid
        time.sleep(0.2)
    raise RuntimeError(f"no CDP session attached for target {target_id}")


def sse_probe(seconds: float = 2.5) -> int:
    """Read /log/stream for a while, count SSE frames, return the count.

    Uses a raw socket + select: urllib's http.client cannot survive a read
    timeout ('cannot read from timed out object'), while a real SSE client
    must tolerate idle stretches between events.
    """
    import select
    import socket

    sock = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=2.0)
    sock.sendall(
        f"GET /log/stream?replay=5 HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{HTTP_PORT}\r\n"
        f"Accept: text/event-stream\r\nConnection: close\r\n\r\n".encode()
    )
    buf = b""
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([sock], [], [], 0.25)
            if not ready:
                continue          # idle between events — keep waiting
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        sock.close()
    return sum(1 for line in buf.split(b"\n") if line.startswith(b"data: "))


# ---------------------------------------------------------------------------
# demo
# ---------------------------------------------------------------------------
def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "research_mode"
    print("=" * 72)
    print(f"cdp_browser_logger steering demo — mode: {mode}")
    print("=" * 72)

    # 0. make sure the browser is actually there
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=4) as r:
            identity = json.loads(r.read().decode())
    except Exception as exc:
        print(f"FATAL: no CDP browser on :{CDP_PORT} ({exc!r})")
        print("launch one first, e.g.:")
        print("  chrome --headless=new --remote-debugging-port=9230 "
              "--remote-allow-origins=* --no-sandbox --no-first-run "
              "--user-data-dir=/tmp/chrome-cdp-profile about:blank")
        return 1
    print(f"\n[0] browser online: {identity.get('Browser')}")

    # 1. start the side-car logger
    health = cbl.start(cdp_port=CDP_PORT, http_port=HTTP_PORT,
                       config={**getattr(cbl, mode.upper()), "active": mode})
    print(f"[1] logger up: run {health['run_id']}  (mode {health['mode']})")
    wait_for_bridge()
    print("[1] CDP bridge connected to browser websocket")
    browser_version()  # logged tool invocation #1

    # 2. open a fresh tab via the discovery endpoint
    tab = cdp_new_tab("https://example.com/")
    target_id = tab["id"]
    print(f"[2] new tab target_id={target_id}")
    sid = wait_for_session(target_id)
    print(f"[2] auto-attached session={sid[:16]}…")
    time.sleep(2.0)  # let Page.frameNavigated land in the log

    # 3. steer: CDP navigate
    res = cdp_navigate("https://www.iana.org/help/example-domains",
                       session_id=sid)
    print(f"[3] Page.navigate -> frameId={res.get('frameId', '?')[:12]}…")
    time.sleep(2.5)

    # 4. steer: in-page JS + console API capture
    title = cdp_eval("document.title", session_id=sid)
    print(f"[4] document.title = {title.get('result', {}).get('value')!r}")
    cdp_eval("console.log('cdp-steering-demo @', location.href)",
             session_id=sid)
    time.sleep(1.0)

    # 5. steer through the logger's own HTTP API (POST /tool, execute=true)
    via_http = http_json(f"http://127.0.0.1:{HTTP_PORT}/tool", method="POST",
                         body={"name": "Page.navigate",
                               "arguments": {"url": "https://example.com/"},
                               "agent_role": "http-client",
                               "server": "browser-cdp", "execute": True})
    print(f"[5] POST /tool execute -> ok={via_http['ok']} "
          f"in {via_http.get('duration_ms')} ms")
    time.sleep(2.0)

    # 6. deliberate failure — shows the ok=false path
    try:
        cdp_deliberate_failure()
    except RuntimeError as exc:
        print(f"[6] deliberate failure logged: {exc}")

    # 7. explicit URL record
    cbl.record_url_visit("https://manual-entry.example/agent-queued",
                         title="explicit agent note",
                         source="record_url_visit",
                         extra={"note": "queued for later re-visit"})
    print("[7] explicit record_url_visit written")

    # 8. SSE probe — subscribe first, emit live events mid-stream, so this
    #    proves LIVE delivery, not just the replay burst
    got: dict[str, int] = {}
    probe = threading.Thread(target=lambda: got.update(frames=sse_probe(2.5)))
    probe.start()
    time.sleep(0.4)  # let the subscriber register on 9231
    cbl.record_url_visit("https://sse-live-test.example/ping",
                         source="sse-probe")
    time.sleep(1.0)
    cbl.record_url_visit("https://sse-live-test.example/pong",
                         source="sse-probe")
    probe.join()
    frames = got.get("frames", 0)
    print(f"[8] /log/stream SSE probe: {frames} frames received "
          f"(replay + 2 live)")
    cbl.log_tool_invocation("sse_probe",
                            arguments={"seconds": 2.5, "replay": 5},
                            result={"frames": frames}, ok=True,
                            agent_role="pilot", server="logger-http",
                            duration_ms=2500.0)

    # 9. settle + report + clean stop
    time.sleep(2.0)
    final = http_json(f"http://127.0.0.1:{HTTP_PORT}/health")
    print("\n" + "-" * 72)
    print("final /health:")
    print(json.dumps(final, indent=2))

    urls = http_json(f"http://127.0.0.1:{HTTP_PORT}/urls")["urls"]
    print("\nURL trail captured this run:")
    for u in urls:
        print(f"  {u['ts']}  [{u['source']:28s}]  {u['url']}")

    tools = http_json(f"http://127.0.0.1:{HTTP_PORT}/tools")["tools"]
    print("\nTool invocations captured this run:")
    for t in tools:
        status = "ok " if t["ok"] else "ERR"
        print(f"  {t['ts']}  [{status}]  {t['name']:22s} "
              f"role={t['agent_role']:11s} server={t['server']:12s} "
              f"{t['duration_ms']} ms")

    stop_result = cbl.stop()
    print("\n" + "-" * 72)
    print("clean stop:")
    print(json.dumps(stop_result, indent=2, default=str))
    print("=" * 72)
    print("done — JSONL + snapshot.json are in the run dir printed above")
    return 0


if __name__ == "__main__":
    sys.exit(main())
