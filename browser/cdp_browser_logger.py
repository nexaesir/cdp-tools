# cdp_browser_logger.py — CDP Browser Activity Logging Vehicle
#
# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_browser_logger — a live, side-car logging vehicle that rides
# alongside a running Chrome DevTools Protocol (CDP) browser and records every
# URL the browser visits, every cdp_tool invocation (name, arguments, result),
# and the raw CDP event stream, then exposes it all through a live HTTP
# endpoint and a durable JSONL file on disk.
#
# Problem: A CDP browser on a port (e.g. http://127.0.0.1:9230) is observable
# only moment-to-moment. There is no durable, queryable record of *what the
# browser actually did*: which URLs were navigated to, which CDP/marketing_cdp
# tools were invoked, with what arguments, and what each returned. Agents
# operating the browser (especially marketing_cdp agents) have no shared,
# live-visible audit trail. The cdp-fleet and marketing_cdp servers measure
# per-call but do not persist a cross-session activity log.
#
# Approach: A standalone, stdlib-plus-websockets vehicle that:
#   1. Resolves the browser's webSocketDebuggerUrl from /json/version (URL-only
#      access; targetId references are internal and never logged).
#   2. Opens a CDP WebSocket to the browser, enables Page + Network + Runtime,
#      and listens for navigation events (Page.frameNavigated,
#      Network.requestWillBeSent, Page.navigatedToDocument) so every URL the
#      browser visits is recorded automatically.
#   3. Exposes log_tool_invocation() (and a decorator / context manager) so any
#      agent or wrapper can record a cdp_tool invocation: tool name, arguments,
#      result, ok/error, and optional agent_role + server.
#   4. Runs an embedded threaded HTTP server (the "live endpoint") on a
#      configurable port (default 9231) serving:
#         GET  /            — HTML live dashboard of the log
#         GET  /log         — full JSON log (all entries)
#         GET  /log/stream  — Server-Sent Events tail for live following
#         GET  /urls        — deduplicated URLs visited
#         GET  /tools       — tool-invocation summary (per tool: count, ok/fail)
#         POST  /tool       — record a tool invocation from an external caller
#         GET  /health      — liveness + mode
#   5. Writes every entry as JSONL to disk under output_dir/runs/<run_id>/
#      (cdp_browser_log.jsonl) plus a final snapshot (summary + full entries).
#
# Tech: Python 3.14 stdlib (json, threading, http.server, argparse, pathlib,
#       hashlib, time, datetime, collections, dataclasses, enum, typing,
#       urllib.request) + `websockets` for the CDP event listener (asyncio run
#       in a dedicated thread). No third-party browser automation library.
#
# Inputs: CDP endpoint URL (default http://127.0.0.1:9230), log HTTP port
#       (default 9231), output directory.
# Outputs: Live HTTP endpoint; JSONL log file; end-of-run snapshot JSON.
#
# Use cases:
#   - Audit every URL a marketing_cdp agent navigates to during research.
#   - Record each cdp_* tool call (navigate_survey, harvest_api_payloads,
#     accessibility_tree, ...) with its arguments and measured result.
#   - Tail the log live via /log/stream while agents operate the browser.
#   - Correlate URL visits with the tool invocations that produced them.
#
# Save locations: <output_dir>/runs/<run_id>/cdp_browser_log.jsonl  (JSONL,
#                 appended live) and <run_id>/snapshot.json (final summary).

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.error import URLError, HTTPError
from urllib.request import Request, urlopen

try:  # CDP event listener transport
    import websockets  # type: ignore
except Exception as exc:  # pragma: no cover - import-time probe only
    websockets = None  # type: ignore[assignment]
    _WEBSOCKETS_IMPORT_ERROR = exc
else:
    _WEBSOCKETS_IMPORT_ERROR = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Log entry model
# ---------------------------------------------------------------------------

@dataclass
class LogEntry:
    """A single immutable log record."""
    ts: str
    run_id: str
    type: str  # url_visit | cdp_event | tool_invocation | session_start | session_end | heartbeat
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Logger core
# ---------------------------------------------------------------------------

class CdpBrowserLogger:
    """Live CDP browser activity logger with an HTTP endpoint and file sink."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        base = dict(CONFIGURATION_KEY)
        if config:
            base.update(config)
        self.config = base
        self.run_id: str = self.config["run_id"]
        self.cdp_endpoint: str = self.config["cdp_endpoint"].rstrip("/")
        self.log_port: int = int(self.config["log_port"])
        self.output_dir: Path = Path(self.config["output_dir"])
        self.verbose: bool = bool(self.config["logging"]["verbose"])
        self.save_log: bool = bool(self.config["logging"]["save_log"])

        # Run output layout.
        self.run_dir: Path = self.output_dir / "runs" / self.run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.jsonl_path: Path = self.run_dir / "cdp_browser_log.jsonl"
        self.snapshot_path: Path = self.run_dir / "snapshot.json"
        if self.save_log and not self.jsonl_path.exists():
            self.jsonl_path.touch()

        # In-memory state (thread protected).
        self._lock = threading.Lock()
        self.entries: List[LogEntry] = []
        self._urls: Dict[str, Dict[str, Any]] = {}        # url -> first-seen meta
        self._tool_counts: Counter = Counter()            # tool_name -> count
        self._tool_ok: Counter = Counter()                # tool_name -> ok count
        self._started_at: Optional[str] = None
        self._stopped_at: Optional[str] = None

        # CDP listener transport (websockets asyncio on a worker thread).
        self._ws = None
        self._ws_loop: Optional[asyncio.AbstractEventLoop] = None
        self._ws_thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._browser_ws_url: Optional[str] = None

        # Embedded HTTP live endpoint.
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None

        self._log("session_init", {"run_id": self.run_id,
                                   "cdp_endpoint": self.cdp_endpoint,
                                   "log_port": self.log_port,
                                   "run_dir": str(self.run_dir)})

    # ------------------------------------------------------------------
    # Logging primitives
    # ------------------------------------------------------------------
    def _log(self, entry_type: str, data: Optional[Dict[str, Any]] = None) -> LogEntry:
        entry = LogEntry(
            ts=datetime.now(timezone.utc).isoformat(),
            run_id=self.run_id,
            type=entry_type,
            data=data or {},
        )
        with self._lock:
            self.entries.append(entry)
            if entry_type == "url_visit":
                url = data.get("url") if data else None
                if url and url not in self._urls:
                    self._urls[url] = {
                        "first_seen": entry.ts,
                        "type": data.get("type") if data else None,
                        "count": 1,
                    }
                elif url:
                    self._urls[url]["count"] = self._urls[url].get("count", 0) + 1
            elif entry_type == "tool_invocation":
                tname = data.get("tool_name") if data else None
                if tname:
                    self._tool_counts[tname] += 1
                    if data.get("ok") is True:
                        self._tool_ok[tname] += 1
        self._append_jsonl(entry)
        if self.verbose:
            print(f"[logger] {entry_type}: {json.dumps(data)[:220]}", file=sys.stderr)
        return entry

    def _append_jsonl(self, entry: LogEntry) -> None:
        if not self.save_log:
            return
        try:
            with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        except OSError as exc:  # never let logging break the caller
            print(f"[logger] jsonl write failed: {exc}", file=sys.stderr)

    def _emit(self, message: str) -> None:
        if self.verbose:
            print(f"[logger] {message}", file=sys.stderr)

    # ------------------------------------------------------------------
    # Public API: URL + tool recording
    # ------------------------------------------------------------------
    def record_url_visit(self, url: str, cdp_type: str = "agent_navigation",
                         frame_id: Optional[str] = None,
                         referrer: Optional[str] = None) -> LogEntry:
        """Record that the browser visited a URL (CDP events also do this auto)."""
        return self._log("url_visit", {
            "url": url,
            "type": cdp_type,
            "frame_id": frame_id,
            "referrer": referrer,
        })

    def log_tool_invocation(self, tool_name: str, args: Dict[str, Any],
                            result: Any, ok: bool = True,
                            error: Optional[str] = None,
                            agent_role: Optional[str] = None,
                            server: str = "marketing_cdp",
                            duration_ms: Optional[float] = None) -> LogEntry:
        """Record a cdp_tool invocation with arguments and result."""
        data: Dict[str, Any] = {
            "tool_name": tool_name,
            "server": server,
            "agent_role": agent_role,
            "args": args,
            "ok": ok,
            "result": result if result is not None else None,
        }
        if error is not None:
            data["error"] = error
        if duration_ms is not None:
            data["duration_ms"] = duration_ms
        return self._log("tool_invocation", data)

    def tool_wrapper(self, tool_name: str, server: str = "marketing_cdp",
                     agent_role: Optional[str] = None):
        """Decorator: wrap a cdp_tool callable to log args + result automatically."""
        def decorator(func: Callable) -> Callable:
            def wrapper(*a, **k):
                start = time.perf_counter()
                ok = True
                error = None
                try:
                    result = func(*a, **k)
                    return result
                except Exception as exc:  # noqa: BLE001 - capture and log, then re-raise
                    ok = False
                    error = f"{type(exc).__name__}: {exc}"
                    raise
                finally:
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    self.log_tool_invocation(
                        tool_name=tool_name, args={"args": a, "kwargs": k},
                        result=None if not ok else "invoked",
                        ok=ok, error=error,
                        agent_role=agent_role, server=server,
                        duration_ms=duration_ms,
                    )
            return wrapper
        return decorator

    def record_cdp_event(self, event_type: str, data: Dict[str, Any]) -> LogEntry:
        """Record a raw CDP event (used internally by the CDP listener)."""
        return self._log("cdp_event", {"event_type": event_type, "data": data})

    # ------------------------------------------------------------------
    # CDP endpoint discovery (URL-only; targetId never escapes this module)
    # ------------------------------------------------------------------
    def resolve_browser_ws_url(self) -> Optional[str]:
        """Resolve the browser CDP WebSocket URL from /json/version.

        Returns the webSocketDebuggerUrl string, or None if unreachable.
        The returned URL is used only internally to open the listener socket;
        it is never written into log entries.
        """
        version_url = f"{self.cdp_endpoint}/json/version"
        try:
            req = Request(version_url, headers={"Accept": "application/json"})
            with urlopen(req, timeout=5.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            self._browser_ws_url = payload.get("webSocketDebuggerUrl")
            self._emit(f"resolved browser CDP socket: {self._browser_ws_url}")
            return self._browser_ws_url
        except (URLError, HTTPError, OSError, json.JSONDecodeError) as exc:
            self._emit(f"could not resolve browser CDP socket ({version_url}): {exc}")
            self._browser_ws_url = None
            return None

    # ------------------------------------------------------------------
    # CDP event listener (asyncio + websockets on a worker thread)
    # ------------------------------------------------------------------
    def _start_cdp_listener(self) -> None:
        if websockets is None:
            self._emit(f"websockets unavailable ({_WEBSOCKETS_IMPORT_ERROR}); "
                       "CDP event listening disabled, URL capture manual only")
            return
        self._stop.clear()
        self._ws_thread = threading.Thread(target=self._run_ws_loop, daemon=True, name="cdp-listener")
        self._ws_thread.start()

    # NOTE: helper defined below with correct signature (thread entry).
    def _run_ws_loop(self) -> None:  # noqa: D401 - thread entry point
        asyncio.run(self._ws_coro())

    async def _ws_coro(self) -> None:
        if not self._browser_ws_url:
            self.resolve_browser_ws_url()
        if not self._browser_ws_url:
            self._emit("no browser CDP socket URL; listener exiting")
            return
        try:
            async with websockets.connect(self._browser_ws_url, max_size=2**22) as ws:
                self._ws = ws
                # Enable the domains we care about.
                for domain, method in (("Page", "Page.enable"),
                                       ("Network", "Network.enable"),
                                       ("Runtime", "Runtime.enable")):
                    await ws.send(json.dumps({
                        "id": 1, "method": method, "params": {},
                    }))
                self._emit("CDP listener enabled (Page/Network/Runtime)")
                self._log("session_start", {"cdp_endpoint": self.cdp_endpoint,
                                            "browser_ws_url_set": True})
                async for message in ws:
                    if self._stop.is_set():
                        break
                    try:
                        msg = json.loads(message)
                    except json.JSONDecodeError:
                        continue
                    self._handle_cdp_message(msg)
        except asyncio.CancelledError:  # pragma: no cover - shutdown path
            pass
        except Exception as exc:  # noqa: BLE001 - listener must not kill the logger
            self._emit(f"CDP listener error: {exc}")
        finally:
            self._ws = None

    def _handle_cdp_message(self, msg: Dict[str, Any]) -> None:
        method = msg.get("method", "")
        params = msg.get("params", {}) or {}

        # --- URL visits ---------------------------------------------------
        if method == "Page.frameNavigated":
            frame = params.get("frame", {}) or {}
            url = frame.get("url")
            if url:
                self.record_url_visit(url, cdp_type="Page.frameNavigated",
                                      frame_id=frame.get("id"))
        elif method == "Page.navigatedToDocument":
            url = params.get("url")
            if url:
                self.record_url_visit(url, cdp_type="Page.navigatedToDocument",
                                      frame_id=params.get("frameId"))
        elif method == "Network.requestWillBeSent":
            request = params.get("request", {}) or {}
            url = request.get("url")
            if url and url.startswith(("http://", "https://")):
                self.record_url_visit(url, cdp_type="Network.requestWillBeSent",
                                      frame_id=params.get("frameId"),
                                      referrer=request.get("referrer"))
        elif method == "Runtime.consoleAPICalled":
            args = params.get("args", []) or []
            text = " ".join(str(a.get("value", "")) for a in args if isinstance(a, dict))
            self.record_cdp_event("console", {"level": params.get("level"), "text": text[:500]})

        # --- keep a bounded raw echo for the most recent events -----------
        self.record_cdp_event(method, params)

    # ------------------------------------------------------------------
    # Embedded HTTP live endpoint
    # ------------------------------------------------------------------
    def _start_http_server(self) -> None:
        handler = self._make_handler()
        self._http_server = ThreadingHTTPServer(("127.0.0.1", self.log_port), handler)
        self._http_server.logger_obj = self  # type: ignore[attr-defined]
        self._http_thread = threading.Thread(target=self._http_server.serve_forever,
                                             daemon=True, name="logger-http")
        self._http_thread.start()
        self._emit(f"logger HTTP endpoint listening on http://127.0.0.1:{self.log_port}")

    def _make_handler(self) -> type:
        logger = self  # closure capture

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # silence default stderr noise
                if logger.verbose:
                    super().log_message(fmt, *args)

            def _send_json(self, code: int, payload: Any) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_text(self, code: int, body: str, ctype: str = "text/plain; charset=utf-8") -> None:
                b = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                if path == "/health":
                    self._send_json(200, logger.snapshot())
                    return
                if path == "/":
                    self._send_text(200, logger._dashboard_html(), "text/html; charset=utf-8")
                    return
                if path == "/log":
                    self._send_json(200, {"run_id": logger.run_id, "count": len(logger.entries),
                                          "entries": [e.to_dict() for e in logger.entries]})
                    return
                if path == "/log/stream":
                    self._sse_stream(logger)
                    return
                if path == "/urls":
                    with logger._lock:
                        urls = sorted(logger._urls.items(),
                                      key=lambda kv: kv[1].get("first_seen", ""))
                    self._send_json(200, {"run_id": logger.run_id, "count": len(urls),
                                          "urls": [{"url": u, **m} for u, m in urls]})
                    return
                if path == "/tools":
                    with logger._lock:
                        tools = {t: {"count": c, "ok": logger._tool_ok.get(t, 0),
                                     "fail": c - logger._tool_ok.get(t, 0)}
                                 for t, c in logger._tool_counts.items()}
                    self._send_json(200, {"run_id": logger.run_id, "tools": tools})
                    return
                self._send_text(404, "not found\n")

            def do_POST(self) -> None:
                path = self.path.split("?")[0]
                if path == "/tool":
                    length = int(self.headers.get("Content-Length", "0") or "0")
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        payload = json.loads(raw.decode("utf-8"))
                    except json.JSONDecodeError:
                        self._send_json(400, {"error": "invalid JSON body"})
                        return
                    entry = logger.log_tool_invocation(
                        tool_name=payload.get("tool_name", "unknown"),
                        args=payload.get("args", {}),
                        result=payload.get("result"),
                        ok=payload.get("ok", True),
                        error=payload.get("error"),
                        agent_role=payload.get("agent_role"),
                        server=payload.get("server", "marketing_cdp"),
                        duration_ms=payload.get("duration_ms"),
                    )
                    self._send_json(200, {"ok": True, "logged": entry.to_dict()})
                    return
                self._send_text(404, "not found\n")

            def _sse_stream(self, logger: "CdpBrowserLogger") -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                last_index = 0
                try:
                    while not logger._stop.is_set():
                        with logger._lock:
                            total = len(logger.entries)
                        if total > last_index:
                            for entry in logger.entries[last_index:total]:
                                self.wfile.write(f"data: {json.dumps(entry.to_dict())}\n\n".encode("utf-8"))
                                self.wfile.flush()
                            last_index = total
                        time.sleep(0.25)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

        return Handler

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        self.resolve_browser_ws_url()
        self._start_cdp_listener()
        self._start_http_server()
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._emit(f"logger started (run_id={self.run_id})")

    def stop(self) -> None:
        self._stopped_at = datetime.now(timezone.utc).isoformat()
        self._stop.set()
        if self._http_server is not None:
            try:
                self._http_server.shutdown()
            except Exception:
                pass
        self._log("session_end", {"started_at": self._started_at,
                                  "stopped_at": self._stopped_at,
                                  "entries": len(self.entries),
                                  "urls": len(self._urls),
                                  "tools": dict(self._tool_counts)})
        self._save_snapshot()
        self._emit(f"logger stopped; {len(self.entries)} entries, "
                   f"{len(self._urls)} URLs, {sum(self._tool_counts.values())} tool invocations")

    # ------------------------------------------------------------------
    # Snapshot + query
    # ------------------------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_id,
                "cdp_endpoint": self.cdp_endpoint,
                "log_endpoint": f"http://127.0.0.1:{self.log_port}",
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "entry_count": len(self.entries),
                "urls": {u: dict(m) for u, m in self._urls.items()},
                "tools": {t: {"count": c, "ok": self._tool_ok.get(t, 0),
                              "fail": c - self._tool_ok.get(t, 0)}
                          for t, c in self._tool_counts.items()},
                "recent": [e.to_dict() for e in self.entries[-25:]],
            }

    def _save_snapshot(self) -> None:
        if not self.save_log:
            return
        try:
            self.snapshot_path.write_text(json.dumps(self.snapshot(), indent=2,
                                                     ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            self._emit(f"snapshot write failed: {exc}")

    def _dashboard_html(self) -> str:
        with self._lock:
            count = len(self.entries)
            urls = sorted(self._urls.items(), key=lambda kv: kv[1].get("first_seen", ""))
            tools = sorted(self._tool_counts.items(), key=lambda kv: -kv[1])
        rows_urls = "".join(
            f"<tr><td>{m.get('first_seen','')}</td><td>{m.get('count',1)}</td>"
            f"<td><code>{u}</code></td><td>{m.get('type','')}</td></tr>" for u, m in urls[:50]
        )
        rows_tools = "".join(
            f"<tr><td>{t}</td><td>{c}</td><td>{self._tool_ok.get(t,0)}</td>"
            f"<td>{c - self._tool_ok.get(t,0)}</td></tr>" for t, c in tools[:25]
        )
        recent = "".join(
            f"<tr><td>{e.ts}</td><td>{e.type}</td><td><pre>{json.dumps(e.data)[:300]}</pre></td></tr>"
            for e in self.entries[-30:]
        )
        return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>CDP Browser Logger — {self.run_id}</title>
<style>body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:16px;}}
table{{border-collapse:collapse;width:100%;margin:12px 0;}}
th,td{{border:1px solid #ccc;padding:6px 8px;text-align:left;font-size:13px;}}
th{{background:#f0f0f0;}}code{{font-size:12px;background:#f7f7f7;padding:1px 4px;}}
h2{{font-size:16px;margin-top:24px;}}.mono{{font-family:ui-monospace,SFMono-Regular,monospace;}}
</style></head><body>
<h1>CDP Browser Logger — {self.run_id}</h1>
<p class="mono">CDP endpoint: {self.cdp_endpoint} &nbsp;|&nbsp;
Live endpoint: http://127.0.0.1:{self.log_port} &nbsp;|&nbsp;
JSONL: {self.jsonl_path}</p>
<h2>Entries: {count}</h2>
<table><thead><tr><th>Time</th><th>Type</th><th>Data</th></tr></thead><tbody>{recent}</tbody></table>
<h2>URLs visited ({len(urls)})</h2>
<table><thead><tr><th>First seen</th><th>Count</th><th>URL</th><th>CDP type</th></tr></thead>
<tbody>{rows_urls}</tbody></table>
<h2>CDP tool invocations ({sum(self._tool_counts.values())})</h2>
<table><thead><tr><th>Tool</th><th>Count</th><th>OK</th><th>Fail</th></tr></thead>
<tbody>{rows_tools}</tbody></table>
<p><a href="/log/stream">Tail live log (SSE)</a> &nbsp;|&nbsp;
<a href="/log">Full JSON log</a> &nbsp;|&nbsp;
<a href="/urls">URLs</a> &nbsp;|&nbsp;
<a href="/tools">Tools</a></p>
</body></html>"""

    # context-manager sugar
    def __enter__(self) -> "CdpBrowserLogger":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Module-level default logger (so agents can import and log without wiring)
# ---------------------------------------------------------------------------
_DEFAULT_LOGGER: Optional[CdpBrowserLogger] = None
_DEFAULT_LOCK = threading.Lock()


def get_default_logger(config: Optional[Dict[str, Any]] = None,
                       auto_start: bool = True) -> CdpBrowserLogger:
    """Return a module-level CdpBrowserLogger, creating/starting it once."""
    global _DEFAULT_LOGGER
    with _DEFAULT_LOCK:
        if _DEFAULT_LOGGER is None:
            _DEFAULT_LOGGER = CdpBrowserLogger(config or CONFIGURATION_KEY)
            if auto_start:
                _DEFAULT_LOGGER.start()
        return _DEFAULT_LOGGER


def stop_default_logger() -> None:
    global _DEFAULT_LOGGER
    with _DEFAULT_LOCK:
        if _DEFAULT_LOGGER is not None:
            _DEFAULT_LOGGER.stop()
            _DEFAULT_LOGGER = None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="CDP Browser Logger — live URL/tool/result logging vehicle "
                    "with an HTTP endpoint and JSONL file sink.")
    parser.add_argument("--cdp-endpoint", default=CONFIGURATION_KEY["cdp_endpoint"],
                        help="Chrome CDP JSON endpoint, e.g. http://127.0.0.1:9230")
    parser.add_argument("--log-port", type=int, default=CONFIGURATION_KEY["log_port"],
                        help="Port for the live logger HTTP endpoint")
    parser.add_argument("--output-dir", default=CONFIGURATION_KEY["output_dir"],
                        help="Directory for run JSONL + snapshot output")
    parser.add_argument("--run-id", default=None, help="Explicit run id (default timestamped)")
    parser.add_argument("--no-verbose", action="store_true", help="Suppress stderr log echo")
    parser.add_argument("--no-save", action="store_true", help="Disable JSONL/snapshot file writes")
    parser.add_argument("--foreground", action="store_true",
                        help="Run in foreground (block); default starts and returns immediately")
    args = parser.parse_args(argv)

    config = dict(CONFIGURATION_KEY)
    config["cdp_endpoint"] = args.cdp_endpoint
    config["log_port"] = args.log_port
    config["output_dir"] = args.output_dir
    config["logging"]["verbose"] = not args.no_verbose
    config["logging"]["save_log"] = not args.no_save
    if args.run_id:
        config["run_id"] = args.run_id

    logger = CdpBrowserLogger(config)
    logger.start()
    print(f"[cdp_browser_logger] run_id={logger.run_id}")
    print(f"[cdp_browser_logger] CDP endpoint: {args.cdp_endpoint}")
    print(f"[cdp_browser_logger] Live endpoint: http://127.0.0.1:{args.log_port}")
    print(f"[cdp_browser_logger] Output dir: {logger.run_dir}")
    print("[cdp_browser_logger] Press Ctrl+C to stop...", flush=True)

    if args.foreground:
        try:
            while not logger._stop.is_set():
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
    logger.stop()
    return 0


# 3. CONFIGURATION_KEY (all config concentrated here)
CONFIGURATION_KEY: Dict[str, Any] = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "cdp_browser_logger",
    "output_dir": "cdp_browser_logger_outputs",
    "output_filename": "cdp_browser_log",
    "run_id": f"blog_{int(time.time())}",
    "cdp_endpoint": "http://127.0.0.1:9230",
    "log_port": 9231,
    "save_jsonl": True,
    "save_snapshot": True,
    "ws_max_size": 2**22,
    "http_host": "127.0.0.1",
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out / inert)
#    Each is a complete configuration that can be elected by passing its values
#    into CdpBrowserLogger(config=...) — they are defined here for documentation
#    and reuse but not activated unless explicitly selected.

ALTERNATIVE_CONFIGURATION: Dict[str, Dict[str, Any]] = {}

ALTERNATIVE_CONFIGURATION["research_mode"] = {
    **CONFIGURATION_KEY,
    "logging": {"verbose": False, "save_log": True},
    "output_dir": "cdp_browser_logger_outputs/research",
    "run_id": f"research_{int(time.time())}",
    "cdp_endpoint": "http://127.0.0.1:9230",
    "log_port": 9231,
    # Quiet stderr; every URL + tool call still written to JSONL + snapshot.
}

ALTERNATIVE_CONFIGURATION["audit_mode"] = {
    **CONFIGURATION_KEY,
    "logging": {"verbose": True, "save_log": True},
    "output_dir": "cdp_browser_logger_outputs/audit",
    "run_id": f"audit_{int(time.time())}",
    "cdp_endpoint": "http://127.0.0.1:9230",
    "log_port": 9232,
    # Dedicated log port for compliance/audit review; everything echoed to stderr.
}

ALTERNATIVE_CONFIGURATION["ephemeral_mode"] = {
    **CONFIGURATION_KEY,
    "logging": {"verbose": True, "save_log": False},
    "output_dir": "/tmp/cdp_browser_logger_ephemeral",
    "run_id": f"ephemeral_{int(time.time())}",
    "cdp_endpoint": "http://127.0.0.1:9230",
    "log_port": 9233,
    # No disk writes; log lives only in memory + HTTP endpoint. For throwaway sessions.
}

# ---------------------------------------------------------------------------
# 5. DEMO SCRIPT: run_cdp_browser_logger_demo.py  (see sibling file)
#    Deterministic live demo: starts the logger against the running browser on
#    9230, navigates example.com via cdp_navigate_survey through the wrapper,
#    queries the live HTTP endpoint, then stops and reports the JSONL path.
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    raise SystemExit(main())
