#!/usr/bin/env python3
"""
cdp_browser_logger.py — side-car logger for a running Chrome CDP browser.

=============================================================================
1. NARRATIVE INTRO
=============================================================================
This module is a *side car*: it rides alongside an already-running Chrome
instance that was launched with `--remote-debugging-port` (default 9230) and
records everything worth remembering, without ever getting in the way:

  * URLs the browser visits
      - via CDP events (Page.frameNavigated, Network.requestWillBeSent) as
        the browser auto-attaches to every tab, existing and future,
      - plus explicit `record_url_visit(...)` calls from your own code.

  * cdp_tool invocations — name, arguments, result, ok/error, agent_role,
    server, duration_ms
      - via `log_tool_invocation(...)` for manual logging, or
      - via the `@tool_wrapper(...)` decorator, which times the wrapped
        function and records success and failure automatically.

  * Raw CDP events (Runtime.consoleAPICalled, Page.frameNavigated,
    Network.*, Target.*, ...) filtered by the active mode's allowlist.

It exposes a live HTTP endpoint on port 9231 (GET /, /health, /log,
/log/stream SSE, /urls, /tools, /snapshot and POST /tool) and writes
JSONL + snapshot.json per run to:

      cdp_browser_logger_outputs/runs/<run_id>/

POST /tool is the steering hatch: submit a CDP method over HTTP and the
logger executes it against the browser, logs the invocation with the real
result and real duration_ms, and returns both to the caller.  Example:

      curl -s http://127.0.0.1:9231/tool -X POST \
           -H 'Content-Type: application/json' \
           -d '{"name":"Page.navigate","arguments":{"url":"https://example.com"},
                "agent_role":"pilot","server":"browser-cdp","execute":true}'

Dependencies: websockets (only external dependency), Python >= 3.9.
The browser itself is expected at cdp_port (default 9230); this module never
launches Chrome — it is a passenger, not a driver.

=============================================================================
2. CONFIGURATION_KEY
=============================================================================
CONFIGURATION_KEY documents every knob and selects the active profile via
its "active" field (overridable with env var CDP_LOGGER_MODE, or by passing
`config=` to start()):

    active                 one of "research_mode" | "audit_mode" | "ephemeral_mode"
    http_port              port for the live HTTP dashboard/API (9231)
    cdp_port               port of the Chrome remote-debugging endpoint (9230)
    run_root               where run directories are created
    capture_raw_events     master switch for raw CDP event capture
    raw_event_allowlist    event methods to keep; ["*"] = everything
    record_network_urls    also log document requests seen on the Network domain
    snapshot_interval_s    periodic snapshot.json rewrite interval
    sse_replay             how many recent entries a new /log/stream gets
    max_memory_entries     in-memory ring size per category (urls/tools/events)
    ephemeral_cleanup      delete the run directory when the logger stops

=============================================================================
3. ALTERNATIVE CONFIGS
=============================================================================
Three ready-made profiles ship with the module; pick one via
CONFIGURATION_KEY["active"] (or CDP_LOGGER_MODE):

    research_mode   keep everything, keep it on disk: full raw-event
                    allowlist, network URLs recorded, snapshots every 10 s.
    audit_mode      like research but paranoid: every event method ("*"),
                    snapshots every 5 s, never cleans up.
    ephemeral_mode  light touch: key events only, no network-URL mirroring,
                    sparse snapshots, and the run directory is deleted on
                    clean shutdown.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse
from urllib.request import urlopen

try:
    import websockets  # the one external dependency
except ImportError:  # pragma: no cover
    websockets = None  # logger still runs; CDP bridge reports it in /health

__all__ = [
    "CONFIGURATION_KEY", "RESEARCH_MODE", "AUDIT_MODE", "EPHEMERAL_MODE",
    "record_url_visit", "log_tool_invocation", "tool_wrapper",
    "start", "stop", "get_bridge",
]

# ---------------------------------------------------------------------------
# 2. CONFIGURATION_KEY
# ---------------------------------------------------------------------------
CONFIGURATION_KEY: dict[str, Any] = {
    "active": os.environ.get("CDP_LOGGER_MODE", "research_mode"),
    "http_port": 9231,
    "cdp_port": 9230,
    "run_root": "cdp_browser_logger_outputs/runs",
    "capture_raw_events": True,
    "raw_event_allowlist": ["*"],
    "record_network_urls": True,
    "snapshot_interval_s": 10,
    "sse_replay": 20,
    "max_memory_entries": 2000,
    "ephemeral_cleanup": False,
}

RESEARCH_MODE: dict[str, Any] = {
    **CONFIGURATION_KEY,
    "active": "research_mode",
    "capture_raw_events": True,
    "raw_event_allowlist": [
        "Page.frameNavigated", "Page.loadEventFired", "Page.frameStartedLoading",
        "Network.requestWillBeSent", "Network.responseReceived",
        "Runtime.consoleAPICalled", "Runtime.exceptionThrown",
        "Target.targetCreated", "Target.targetDestroyed", "Target.targetInfoChanged",
    ],
    "record_network_urls": True,
    "snapshot_interval_s": 10,
    "ephemeral_cleanup": False,
}

AUDIT_MODE: dict[str, Any] = {
    **RESEARCH_MODE,
    "active": "audit_mode",
    "raw_event_allowlist": ["*"],          # every event method, no filtering
    "snapshot_interval_s": 5,
    "ephemeral_cleanup": False,
}

EPHEMERAL_MODE: dict[str, Any] = {
    **RESEARCH_MODE,
    "active": "ephemeral_mode",
    "raw_event_allowlist": [               # key events only
        "Page.frameNavigated", "Runtime.exceptionThrown",
    ],
    "record_network_urls": False,
    "snapshot_interval_s": 30,
    "ephemeral_cleanup": True,             # wipe run dir on clean shutdown
}


def _resolve_config(explicit: Optional[dict] = None) -> dict:
    """Pick the active profile: explicit arg > env var > CONFIGURATION_KEY."""
    if explicit is not None:
        return dict(explicit)
    name = CONFIGURATION_KEY["active"]
    profiles = {"research_mode": RESEARCH_MODE, "audit_mode": AUDIT_MODE,
                "ephemeral_mode": EPHEMERAL_MODE}
    if name not in profiles:
        raise ValueError(f"unknown mode {name!r}; expected one of {list(profiles)}")
    return dict(profiles[name])


# ---------------------------------------------------------------------------
# 4. RUN STORE  (JSONL + snapshot.json per run)
# ---------------------------------------------------------------------------
def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class RunStore:
    """Owns the run directory, the unified JSONL file and snapshot.json."""

    def __init__(self, run_root: str, mode: str):
        started = datetime.now(timezone.utc)
        self.run_id = started.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        self.run_dir = os.path.join(run_root, self.run_id)
        self.mode = mode
        self.started_at = _utcnow_iso()
        self.started_monotonic = time.monotonic()
        os.makedirs(self.run_dir, exist_ok=True)
        self._jsonl_path = os.path.join(self.run_dir, "run_log.jsonl")
        self._snapshot_path = os.path.join(self.run_dir, "snapshot.json")
        self._lock = threading.Lock()
        self._fh = open(self._jsonl_path, "a", encoding="utf-8")

    def append(self, entry: dict) -> None:
        entry.setdefault("ts", _utcnow_iso())
        with self._lock:
            self._fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
            self._fh.flush()

    @property
    def uptime_s(self) -> float:
        return round(time.monotonic() - self.started_monotonic, 3)

    def write_snapshot(self, payload: dict) -> str:
        payload = {
            "run_id": self.run_id,
            "mode": self.mode,
            "started_at": self.started_at,
            "generated_at": _utcnow_iso(),
            "uptime_s": self.uptime_s,
            **payload,
        }
        tmp = self._snapshot_path + ".tmp"
        with self._lock:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False, default=str)
            os.replace(tmp, self._snapshot_path)
        return self._snapshot_path

    def close(self, cleanup: bool) -> None:
        with self._lock:
            self._fh.flush()
            self._fh.close()
        if cleanup and os.path.isdir(self.run_dir):
            shutil.rmtree(self.run_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# 5. CDP BRIDGE  (browser websocket, auto-attach, event pump)
# ---------------------------------------------------------------------------
class CDPBridge:
    """
    Connects to ws://<cdp_port>/devtools/browser/<id>, auto-attaches to every
    page target (existing and future, flattened sessions), enables
    Page/Network/Runtime per session and pumps every event into the log.
    A sync `call()` is exposed so threaded code (HTTP handlers, demo scripts)
    can steer the browser without touching asyncio.
    """

    def __init__(self, cdp_port: int, on_event: Callable[[str, Optional[str], dict], None],
                 on_connect: Callable[[dict], None]):
        self.cdp_port = cdp_port
        self._on_event = on_event            # (method, session_id, params)
        self._on_connect = on_connect        # (browser_identity_dict,)
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._ws: Any = None
        self._pending: dict[int, asyncio.Future] = {}
        self._next_id = 0
        self.sessions: dict[str, dict] = {}          # session_id -> target info
        self._sessions_lock = threading.Lock()
        self.connected = False
        self.last_error: Optional[str] = None

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="cdp-bridge", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.loop and self._ws is not None:
            async def _close():
                try:
                    await self._ws.close()
                except Exception:
                    pass
            try:
                asyncio.run_coroutine_threadsafe(_close(), self.loop).result(timeout=3)
            except Exception:
                pass

    def _run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._main())
        except Exception as exc:  # pragma: no cover
            self.last_error = repr(exc)

    async def _main(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                await self._connect_and_pump()
                backoff = 1.0
            except Exception as exc:
                self.connected = False
                self.last_error = repr(exc)
                self._on_event("Logger.cdpDisconnected", None, {"error": repr(exc)})
            if self._stop.is_set():
                break
            await asyncio.sleep(backoff)
            backoff = min(backoff * 1.6, 8.0)

    async def _connect_and_pump(self) -> None:
        if websockets is None:
            raise RuntimeError("websockets package not installed")
        with urlopen(f"http://127.0.0.1:{self.cdp_port}/json/version", timeout=4) as resp:
            identity = json.loads(resp.read().decode())
        ws_url = identity["webSocketDebuggerUrl"]
        async with websockets.connect(ws_url, max_size=32 * 1024 * 1024) as ws:
            self._ws = ws
            self.connected = True
            self.last_error = None
            self._on_connect(identity)
            await self._send(ws, "Target.setDiscoverTargets", {"discover": True})
            await self._send(ws, "Target.setAutoAttach",
                             {"autoAttach": True, "waitForDebuggerOnStart": False,
                              "flatten": True})
            while not self._stop.is_set():
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue  # quiet browser, not a dead socket
                self._dispatch_message(raw)

    # -- protocol plumbing ---------------------------------------------------
    async def _send(self, ws: Any, method: str, params: Optional[dict] = None,
                    session_id: Optional[str] = None) -> None:
        self._next_id += 1
        msg: dict[str, Any] = {"id": self._next_id, "method": method,
                               "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        await ws.send(json.dumps(msg))

    def _dispatch_message(self, raw: str | bytes) -> None:
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if "id" in msg:                       # response to a command
            fut = self._pending.pop(msg.get("id"), None)
            if fut and not fut.done():
                if "error" in msg:
                    fut.set_result({"__cdp_error__": msg["error"]})
                else:
                    fut.set_result(msg.get("result") or {})
            return
        if "method" in msg:                   # an event
            self._on_event(msg["method"], msg.get("sessionId"), msg.get("params", {}))

    # -- public steering API (sync, thread-safe) ------------------------------
    def call(self, method: str, params: Optional[dict] = None,
             session_id: Optional[str] = None, timeout: float = 10.0) -> dict:
        """Send a CDP command and wait for its result. Raises on failure."""
        if not (self.loop and self.connected):
            raise RuntimeError(f"CDP bridge not connected ({self.last_error!r})")
        if session_id is None:
            session_id = self.default_session_id()
        fut = asyncio.run_coroutine_threadsafe(
            self._call(method, params, session_id), self.loop)
        result = fut.result(timeout=timeout)
        if isinstance(result, dict) and "__cdp_error__" in result:
            raise RuntimeError(f"CDP error: {result['__cdp_error__']}")
        return result or {}

    def call_async(self, method: str, params: Optional[dict] = None,
                   session_id: Optional[str] = None) -> None:
        """Fire-and-forget CDP command. Safe from any thread, including the
        bridge's own loop thread (no .result() wait -> no deadlock)."""
        if self.loop and self.connected:
            asyncio.run_coroutine_threadsafe(
                self._call(method, params, session_id), self.loop)

    async def _call(self, method: str, params: Optional[dict],
                    session_id: Optional[str]) -> dict:
        if self._ws is None:
            raise RuntimeError("websocket not open")
        self._next_id += 1
        mid = self._next_id
        msg: dict[str, Any] = {"id": mid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        fut: asyncio.Future = self.loop.create_future()
        self._pending[mid] = fut
        await self._ws.send(json.dumps(msg))
        return await asyncio.wait_for(fut, timeout=15.0)

    # -- session bookkeeping ---------------------------------------------------
    def register_session(self, session_id: str, target_info: dict) -> None:
        with self._sessions_lock:
            self.sessions[session_id] = target_info

    def default_session_id(self) -> Optional[str]:
        """Most recently attached page session, for default steering."""
        with self._sessions_lock:
            pages = [(sid, ti) for sid, ti in self.sessions.items()
                     if ti.get("type") == "page"]
            return pages[-1][0] if pages else None

    def session_for_target(self, target_id: str) -> Optional[str]:
        with self._sessions_lock:
            for sid, ti in self.sessions.items():
                if ti.get("targetId") == target_id:
                    return sid
        return None


# ---------------------------------------------------------------------------
# 6. PUBLIC LOGGING API
# ---------------------------------------------------------------------------
class _LoggerState:
    """Process-wide singleton state shared by all public functions."""

    def __init__(self) -> None:
        self.config = _resolve_config()
        self.store: Optional[RunStore] = None
        self.bridge: Optional[CDPBridge] = None
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.identity: dict = {}
        self.urls: deque = deque(maxlen=self.config["max_memory_entries"])
        self.tools: deque = deque(maxlen=self.config["max_memory_entries"])
        self.events: deque = deque(maxlen=self.config["max_memory_entries"])
        self.seq = 0
        self.lock = threading.Lock()
        self.sse_clients: list[Queue] = []
        self._snapshot_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()


_STATE = _LoggerState()


def _next_seq() -> int:
    with _STATE.lock:
        _STATE.seq += 1
        return _STATE.seq


def _emit(kind: str, payload: dict) -> dict:
    """Stamp, store to JSONL + memory ring, and fan out to SSE clients."""
    entry = {"seq": _next_seq(), "kind": kind, **payload}
    if _STATE.store:
        _STATE.store.append(entry)
    ring = {"url": _STATE.urls, "tool": _STATE.tools, "event": _STATE.events}[kind]
    ring.append(entry)
    for q in list(_STATE.sse_clients):
        try:
            q.put_nowait(entry)
        except Exception:
            pass
    return entry


def record_url_visit(url: str, title: Optional[str] = None,
                     source: str = "explicit", extra: Optional[dict] = None) -> dict:
    """Explicitly record a URL visit (complements CDP-derived captures)."""
    return _emit("url", {"url": url, "title": title, "source": source,
                         "extra": extra or {}})


def log_tool_invocation(name: str, arguments: Optional[dict] = None,
                        result: Any = None, ok: bool = True,
                        error: Optional[str] = None,
                        agent_role: str = "agent", server: str = "browser",
                        duration_ms: Optional[float] = None) -> dict:
    """Manually record a cdp_tool invocation with full metadata."""
    return _emit("tool", {"name": name, "arguments": arguments or {},
                          "result": result, "ok": ok, "error": error,
                          "agent_role": agent_role, "server": server,
                          "duration_ms": round(duration_ms, 3) if duration_ms is not None else None})


def _summarize(args: tuple, kwargs: dict) -> dict:
    out: dict[str, Any] = {"args": list(args)[:6]} if args else {}
    out.update({k: kwargs[k] for k in list(kwargs)[:8]})
    return out


def tool_wrapper(name: Optional[str] = None, agent_role: str = "agent",
                 server: str = "browser") -> Callable:
    """Decorator: time the call, log ok/error + result + duration_ms."""
    def deco(fn: Callable) -> Callable:
        tool_name = name or fn.__name__

        def wrapped(*args: Any, **kwargs: Any) -> Any:
            t0 = time.perf_counter()
            try:
                result = fn(*args, **kwargs)
                dt = (time.perf_counter() - t0) * 1000.0
                log_tool_invocation(tool_name, arguments=_summarize(args, kwargs),
                                    result=result, ok=True, error=None,
                                    agent_role=agent_role, server=server,
                                    duration_ms=dt)
                return result
            except Exception as exc:
                dt = (time.perf_counter() - t0) * 1000.0
                log_tool_invocation(tool_name, arguments=_summarize(args, kwargs),
                                    result=None, ok=False, error=repr(exc),
                                    agent_role=agent_role, server=server,
                                    duration_ms=dt)
                raise

        wrapped.__name__ = fn.__name__
        wrapped.__doc__ = fn.__doc__
        return wrapped
    return deco


# ---------------------------------------------------------------------------
# CDP event handling
# ---------------------------------------------------------------------------
def _event_allowed(method: str) -> bool:
    allow = _STATE.config["raw_event_allowlist"]
    return "*" in allow or method in allow


def _target_info_for(session_id: Optional[str]) -> dict:
    if not session_id or not _STATE.bridge:
        return {}
    return _STATE.bridge.sessions.get(session_id, {})


def _safe_target(info: dict) -> dict:
    if not info:
        return {}
    return {k: info.get(k) for k in ("targetId", "type", "title", "url")
            if info.get(k) is not None}


def _on_cdp_event(method: str, session_id: Optional[str], params: dict) -> None:
    cfg = _STATE.config
    target = _target_info_for(session_id)

    if method == "Target.attachedToTarget":
        info = params.get("targetInfo", {})
        if _STATE.bridge:
            _STATE.bridge.register_session(params["sessionId"], info)
            for dom in ("Page.enable", "Runtime.enable", "Network.enable"):
                # fire-and-forget: we are ON the bridge loop thread here,
                # a blocking call() would deadlock the event pump
                _STATE.bridge.call_async(dom, {}, session_id=params["sessionId"])
        _emit("event", {"method": method, "session_id": session_id,
                        "target": _safe_target(info), "params": params})
        return

    if method == "Page.frameNavigated":
        frame = params.get("frame", {})
        if not frame.get("parentId"):       # main frame only
            record_url_visit(frame.get("url", ""),
                             source="Page.frameNavigated",
                             extra={"target": _safe_target(target)})
    elif (method == "Network.requestWillBeSent" and cfg["record_network_urls"]
          and params.get("type") == "Document"):
        record_url_visit(params.get("request", {}).get("url", ""),
                         source="Network.requestWillBeSent",
                         extra={"documentURL": params.get("documentURL", "")})

    if cfg["capture_raw_events"] and _event_allowed(method):
        _emit("event", {"method": method, "session_id": session_id,
                        "target": _safe_target(target), "params": params})


def _on_bridge_connect(identity: dict) -> None:
    _STATE.identity = identity
    _emit("event", {"method": "Logger.browserConnected", "session_id": None,
                    "target": {}, "params": identity})


# ---------------------------------------------------------------------------
# 7. HTTP DASHBOARD API  (9231)
# ---------------------------------------------------------------------------
def _run_id() -> str:
    return _STATE.store.run_id if _STATE.store else "no-active-run"


def _write_snapshot() -> str:
    assert _STATE.store is not None
    return _STATE.store.write_snapshot({
        "browser": _STATE.identity,
        "cdp_connected": bool(_STATE.bridge and _STATE.bridge.connected),
        "counts": {"urls": len(_STATE.urls), "tools": len(_STATE.tools),
                   "events": len(_STATE.events)},
        "urls": list(_STATE.urls),
        "tools": list(_STATE.tools),
        "events": list(_STATE.events)[-500:],
    })


def _esc(s: Any) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


class _Handler(BaseHTTPRequestHandler):
    server_version = "cdp-browser-logger/1.0"

    # -- helpers -------------------------------------------------------------
    def _json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _html(self, page: str, status: int = 200) -> None:
        body = page.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet access log
        pass

    # -- routes ---------------------------------------------------------------
    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        route = u.path.rstrip("/") or "/"
        try:
            if route == "/":
                self._html(self._dashboard())
            elif route == "/health":
                self._json(self._health())
            elif route == "/log":
                self._json(self._log(int(q.get("limit", ["200"])[0]),
                                     q.get("kind", [None])[0]))
            elif route == "/log/stream":
                self._sse(int(q.get("replay", [str(_STATE.config["sse_replay"])])[0]))
            elif route == "/urls":
                self._json({"run_id": _run_id(), "urls": list(_STATE.urls)})
            elif route == "/tools":
                self._json({"run_id": _run_id(), "tools": list(_STATE.tools)})
            elif route == "/snapshot":
                path = _write_snapshot()
                with open(path, encoding="utf-8") as fh:
                    self._json(json.load(fh))
            else:
                self._json({"error": f"unknown route {route}"}, status=404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._json({"error": repr(exc)}, status=500)
            except Exception:
                pass

    def do_POST(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        if u.path.rstrip("/") != "/tool":
            self._json({"error": "only POST /tool is supported"}, status=404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode() or "{}")
        except Exception as exc:
            self._json({"ok": False, "error": f"bad JSON body: {exc!r}"}, status=400)
            return
        self._json(_handle_tool_post(body))

    # -- endpoint payloads ------------------------------------------------------
    @staticmethod
    def _health() -> dict:
        return {
            "ok": _STATE.store is not None,
            "run_id": _run_id(),
            "mode": _STATE.config["active"],
            "uptime_s": _STATE.store.uptime_s if _STATE.store else 0,
            "cdp_port": _STATE.config["cdp_port"],
            "cdp_connected": bool(_STATE.bridge and _STATE.bridge.connected),
            "cdp_error": _STATE.bridge.last_error if _STATE.bridge else None,
            "browser": _STATE.identity.get("Browser"),
            "counts": {"urls": len(_STATE.urls), "tools": len(_STATE.tools),
                       "events": len(_STATE.events)},
            "run_dir": _STATE.store.run_dir if _STATE.store else None,
        }

    @staticmethod
    def _log(limit: int, kind: Optional[str]) -> dict:
        rings = {"url": _STATE.urls, "tool": _STATE.tools, "event": _STATE.events}
        if kind:
            entries = list(rings.get(kind, []))
        else:
            entries = sorted((*_STATE.urls, *_STATE.tools, *_STATE.events),
                             key=lambda e: e["seq"])
        return {"run_id": _run_id(), "entries": entries[-limit:]}

    def _sse(self, replay: int) -> None:
        """Server-Sent Events: recent entries as a burst, then live."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        q: Queue = Queue()
        _STATE.sse_clients.append(q)
        try:
            unified = sorted((*_STATE.urls, *_STATE.tools, *_STATE.events),
                             key=lambda e: e["seq"])[-replay:]
            for entry in unified:
                self.wfile.write(f"data: {json.dumps(entry, default=str)}\n\n".encode())
            self.wfile.write(b": live\n\n")
            self.wfile.flush()
            idle_ticks = 0
            while True:
                try:
                    entry = q.get(timeout=1.0)
                    self.wfile.write(f"data: {json.dumps(entry, default=str)}\n\n".encode())
                    self.wfile.flush()
                    idle_ticks = 0
                except Exception:
                    idle_ticks += 1
                if idle_ticks >= 15:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    idle_ticks = 0
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            if q in _STATE.sse_clients:
                _STATE.sse_clients.remove(q)

    @staticmethod
    def _dashboard() -> str:
        h = _Handler._health()
        unified = sorted((*_STATE.urls, *_STATE.tools, *_STATE.events),
                         key=lambda x: x["seq"])[-50:][::-1]
        rows = "".join(
            f"<tr><td>{e['seq']}</td><td>{e['ts']}</td><td>{e['kind']}</td>"
            f"<td><code>{_esc(e.get('url') or e.get('name') or e.get('method') or '')}</code></td></tr>"
            for e in unified)
        return f"""<!doctype html><html><head><title>cdp_browser_logger</title>
<style>body{{font-family:ui-monospace,monospace;background:#0d1117;color:#c9d1d9;margin:2rem}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #30363d;padding:4px 8px;font-size:13px}}
th{{background:#161b22;text-align:left}}code{{color:#79c0ff}}a{{color:#58a6ff}}</style></head><body>
<h1>cdp_browser_logger <small>run {_esc(_run_id())}</small></h1>
<p>mode <b>{_esc(h['mode'])}</b> | browser <b>{_esc(h['browser'] or 'n/a')}</b> |
cdp_connected <b>{h['cdp_connected']}</b> | urls <b>{h['counts']['urls']}</b> |
tools <b>{h['counts']['tools']}</b> | events <b>{h['counts']['events']}</b> |
uptime <b>{h['uptime_s']}s</b></p>
<p><a href="/health">/health</a> <a href="/log">/log</a> <a href="/urls">/urls</a>
<a href="/tools">/tools</a> <a href="/snapshot">/snapshot</a>
<a href="/log/stream">/log/stream</a></p>
<table><tr><th>seq</th><th>ts</th><th>kind</th><th>what</th></tr>{rows}</table>
</body></html>"""


# ---------------------------------------------------------------------------
# POST /tool — the steering hatch
# ---------------------------------------------------------------------------
def _handle_tool_post(body: dict) -> dict:
    name = body.get("name") or ""
    arguments = body.get("arguments") or {}
    agent_role = body.get("agent_role", "http-client")
    server = body.get("server", "browser-cdp")
    execute = bool(body.get("execute", False))
    target_id = body.get("target_id")
    if not name:
        return {"ok": False, "error": "missing 'name'"}

    if not execute:  # record-only invocation
        entry = log_tool_invocation(name, arguments=arguments,
                                    result=body.get("result"),
                                    ok=bool(body.get("ok", True)),
                                    error=body.get("error"),
                                    agent_role=agent_role, server=server,
                                    duration_ms=body.get("duration_ms"))
        return {"ok": True, "recorded": True, "entry": entry}

    bridge = _STATE.bridge
    if not (bridge and bridge.connected):
        err = bridge.last_error if bridge else "bridge missing"
        return {"ok": False, "error": f"CDP bridge not connected ({err!r})"}
    session_id = bridge.session_for_target(target_id) if target_id else None
    if target_id and session_id is None:
        return {"ok": False, "error": f"no session for target_id {target_id}"}
    t0 = time.perf_counter()
    try:
        result = bridge.call(name, arguments, session_id=session_id,
                             timeout=float(body.get("timeout_s", 10)))
        ok, error = True, None
    except Exception as exc:
        result, ok, error = None, False, repr(exc)
    dt = (time.perf_counter() - t0) * 1000.0
    entry = log_tool_invocation(name, arguments=arguments, result=result, ok=ok,
                                error=error, agent_role=agent_role, server=server,
                                duration_ms=dt)
    return {"ok": ok, "error": error, "result": result,
            "duration_ms": round(dt, 3), "entry": entry}


# ---------------------------------------------------------------------------
# 8. LIFECYCLE
# ---------------------------------------------------------------------------
def start(http_port: Optional[int] = None, cdp_port: Optional[int] = None,
          config: Optional[dict] = None, run_root: Optional[str] = None,
          quiet: bool = False) -> dict:
    """Start store + CDP bridge + HTTP server."""
    if _STATE.store is not None:
        return _Handler._health()
    cfg = _resolve_config(config)
    if http_port:
        cfg["http_port"] = http_port
    if cdp_port:
        cfg["cdp_port"] = cdp_port
    if run_root:
        cfg["run_root"] = run_root
    _STATE.config = cfg

    _STATE.store = RunStore(cfg["run_root"], cfg["active"])
    _emit("event", {"method": "Logger.started", "session_id": None, "target": {},
                    "params": {"mode": cfg["active"], "config": cfg}})

    _STATE.bridge = CDPBridge(cfg["cdp_port"], _on_cdp_event, _on_bridge_connect)
    _STATE.bridge.start()

    _STATE.httpd = ThreadingHTTPServer(("127.0.0.1", cfg["http_port"]), _Handler)
    threading.Thread(target=_STATE.httpd.serve_forever, name="logger-http",
                     daemon=True).start()

    _STATE._snapshot_thread = threading.Thread(
        target=_snapshot_loop, name="logger-snapshots", daemon=True)
    _STATE._snapshot_thread.start()

    if not quiet:
        print(f"[cdp_browser_logger] run {_run_id()}  mode={cfg['active']}  "
              f"http=127.0.0.1:{cfg['http_port']}  cdp=:{cfg['cdp_port']}")
        print(f"[cdp_browser_logger] run dir: {_STATE.store.run_dir}")
    return _Handler._health()


def _snapshot_loop() -> None:
    interval = _STATE.config["snapshot_interval_s"]
    while not _STATE._stop_event.wait(interval):
        try:
            _write_snapshot()
        except Exception:
            pass


def stop() -> dict:
    """Clean shutdown: final snapshot, close JSONL, ephemeral cleanup."""
    if _STATE.store is None:
        return {"ok": False, "error": "logger not started"}
    _emit("event", {"method": "Logger.stopping", "session_id": None, "target": {},
                    "params": {}})
    snapshot = _write_snapshot()
    health = _Handler._health()
    if _STATE.bridge:
        _STATE.bridge.stop()
    if _STATE.httpd:
        _STATE.httpd.shutdown()
    _STATE._stop_event.set()
    cleanup = bool(_STATE.config["ephemeral_cleanup"])
    _STATE.store.close(cleanup=cleanup)
    _STATE.store = None
    return {"ok": True, "snapshot": snapshot, "cleaned_run_dir": cleanup,
            "final_counts": health["counts"]}


def get_bridge() -> Optional[CDPBridge]:
    return _STATE.bridge


# ---------------------------------------------------------------------------
# 9. __main__ ENTRYPOINT
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    mode_cli = sys.argv[1] if len(sys.argv) > 1 else None
    if mode_cli:
        CONFIGURATION_KEY["active"] = mode_cli
        _STATE.config = _resolve_config()

    def _sigint(_sig: Any, _frm: Any) -> None:  # graceful Ctrl-C
        print("\n[cdp_browser_logger] shutting down...")
        print(json.dumps(stop(), indent=2, default=str))
        sys.exit(0)

    signal.signal(signal.SIGINT, _sigint)
    health = start()
    print(json.dumps(health, indent=2))
    print("[cdp_browser_logger] dashboard: http://127.0.0.1:9231/  "
          "(Ctrl-C to stop)")
    signal.pause()
