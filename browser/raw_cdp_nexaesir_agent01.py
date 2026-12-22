#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 1. VERBOSE NARRATIVE INTRODUCTION
#    Reusable deterministic harness/wrapper: "Raw CDP Nexaesir Browser" (project-canonical
#    raw Chrome DevTools Protocol — HTTP /json + WebSocket JSON-RPC sessions, no
#    Puppeteer/Playwright high-level abstraction for browser control).
#    Problem: a single, one-command raw-CDP path to LAUNCH a Chrome instance on an open and
#    designated debugging port, fully equipped for instant/precondition-driven use of
#    the implemented 118 CDP tools, full cdp-fleet-mcp access (Phase 01 harness), the
#    forever_crawler_tether, and persistent harvest/workflow engines for the entire
#    browsing session — with verbose logging saved to disk and streamed in real time to
#    a dedicated log tab inside that same debugging-ported browser.
#    Approach (project-aligned, regenerated): Chrome is NOT required inside the project
#    directory. Binary discovery/launch follows the project’s canonical implementations:
#    (1) resolve the Chrome/Chromium binary via `cdp_browser.py`’s resolver
#    (`resolve_binary` / `binary_candidates`: CDP_BROWSER_BIN, extracted
#    ~/.local/opt/*/extract/opt/google/chrome/chrome, system/which, WSL paths) so the
#    environment’s installed/extracted browser is found exactly as the rest of the toolchain
#    does; (2) launch with the same core CDP semantics as `cdp_browser.py`/stacked launch
#    (--remote-debugging-port, --remote-debugging-address=127.0.0.1, isolated
#    --user-data-dir labeled `nexaesir_<PORT>`, endpoint wait/probe), augmented with the
#    WSL2/D-Bus-remediation flags from the project workarounds
#    (`cdp_chrome_launcher_workaround.py`: --disable-dbus, --disable-dev-shm-usage,
#    --no-sandbox/--no-zygote, --disable-gpu, --remote-allow-origins=* etc.) for robust
#    bring-up where needed; (3) open the target URL tab and a second tab titled `[PORT].log`
#    for real-time log rendering; (4) attach/persist the implemented stack against the same
#    endpoint: deterministic harvest engine (precondition-triggered, cdp_01–cdp_118),
#    workflow/rule engine (auto-invoke chaining), Phase 01 cdp-fleet-mcp harness (stdio MCP,
#    typed raw-CDP 90-tool routing, full access when built), dom_bounty_mcp/analyzer surface
#    availability, and cdp_forever_tether_crawler (target-agnostic, precondition survey,
#    trigger-save/fire, Redis-split headless workers); (5) fan out verbose structured logs
#    to terminal, run log files, and live to the `[PORT].log` tab via CDP Runtime.evaluate.
#    Tech: Python 3 stdlib (+ websocket-client when available for log streaming; graceful
#    degradation to file/terminal-only if unavailable). No network services required beyond
#    loopback CDP and optional Redis for crawler split. Inputs: --port (designated),
#    --target-url (default https://www.google.com/), --output-dir, toggles. Outputs:
#    <output_dir>/nexaesir_<port>_<ts>/ containing launch/tether manifests, ACCESS note,
#    component logs/stdout/err, harness/engine/tether artifacts, and live session log.
#    Use cases: fully equipped, persistent, observable CDP research/crawl session on a known
#    port; instant tool firing on discovered preconditions; auditable evidence.
#    Alternatives: project-canonical launch, WSL2/dbus-safe launch, headless, passive survey.
#    Caveats (fail-closed per layer): a resolvable Chrome/Chromium binary must exist in the
#    environment (resolved by project discovery, not the repo); port must be free; Phase 01
#    harness requires built dist + node; Redis optional (crawler falls back in-process);
#    log-tab streaming requires websocket-client + reachable page target.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
from __future__ import annotations

import argparse
import glob
import hashlib
import html
import json
import os
import platform
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

try:
    from websocket import create_connection  # type: ignore
except Exception:  # pragma: no cover
    create_connection = None  # type: ignore

TOOLS_DIR = Path(__file__).resolve().parent
HOME = Path.home()
START_TS = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())

# 3. CONFIGURATION_KEY (ALL config centralized; output_dir included)
CONFIGURATION_KEY: Dict[str, Any] = {
    "port": 9224,
    "target_url": "https://www.google.com/agent-discovery",
    "output_dir": "/home/felipe_arroyo/output/agent01_discovery",
    "log_name": "agent01_scout_log",
    "output_filename": "agent01_scout",
    "headed": True,
    "window_size": "1366,900",
    "startup_timeout_s": 45.0,
    "endpoint_probe_timeout_s": 2.0,
    "endpoint_probe_retries": 30,
    "endpoint_probe_interval_s": 0.5,
    "log_stream_enabled": True,
    "log_tab_title_fmt": "{port}.log",
    "instance_label_fmt": "nexaesir_{port}",
    "chrome_binary": None,  # None => auto-resolve via project cdp_browser resolver (NOT in project dir)
    "launch_mode": "project_cdp_browser",  # project_cdp_browser | wsl2_dbus_safe | minimal
    "wsl2_dbus_safe": True,               # apply project cdp_chrome_launcher_workaround remediation flags
    "no_sandbox": False,
    # components (implemented surfaces)
    "harvester": "cdp_deterministic_harvest_engine.py",
    "workflow": "cdp_browser_workflow_engine.py",
    "forever_tether": "cdp_forever_tether_crawler.py",
    "mcp_call": "mcp_call.py",
    "dom_bounty_mcp": "cdp_dom_bounty_mcp.py",
    "phase01_harness_dir": "cdp_harness/cdp-fleet-mcp",
    "with_harvester": True,
    "with_workflow": True,
    "with_harness": True,            # Phase 01 full access (if built)
    "with_forever_tether": True,
    "with_mcp_proof": True,
    "forever_profile": "DEFAULT_GOOGLE_TETHER",
    "harvest_settle_s": 10.0,
    "workflow_settle_s": 6.0,
    "harness_settle_s": 3.0,
    "tether_settle_s": 3.0,
    # live browsing follow + session persistence
    "follow_browser": True,         # attach to every page target and stream navigation/DOM events
    "follow_interval_s": 0.8,       # target re-discovery poll (new tabs, closed tabs)
    "extract_interval_s": 4.0,      # periodic DOM/link re-extraction per live page
    "capture_snapshots": True,      # write a DOM snapshot per main-frame navigation
    "session_seconds": 0.0,         # 0 => stay attached until SIGINT (browsing session)
    "detach": False,                # exit right after init (log tab streaming then stops)
    "health_interval_s": 10.0,
    "live_links_file": "live/browse_links.jsonl",
    "log_tab_format": "text",       # text (human log) | json (raw records)
    "capture_mhtml": True,          # per-navigation Page.captureSnapshot payload
    "follow_tools": ["cdp_34_dom_snapshot_diffing"],  # tools fired against each navigated page
    "follow_tool_args": {"cdp_34_dom_snapshot_diffing": {"include_dom_rects": False,
                                                        "wait_ms": 250, "computed_styles": []}},
    "follow_tool_min_interval_s": 6.0,
    "follow_tool_timeout_s": 90.0,
    "follow_tool_max_runs": 200,
    "dom_extract_timeout_s": 20.0,       # heavy pages get more than the old 8 s before degrading
    "max_dom_nodes_for_archive": 20000,  # above this, skip the MHTML archive (DOM + facts still saved)
    "crawl_engine": "auto",         # crawler link engine: auto|cdp|http
    "tether_fire_tools": True,      # let the tether fire harvest engines on triggers
    "redis_url": None,              # None => REDIS_URL env / project .env / redis://127.0.0.1:6379/0
    "logging": {"verbose": True, "save_log": True},
}

# 4. ALTERNATIVE CONFIGURATIONS (fully implemented, selectable via --profile)
# ALTERNATIVE 1: MAX_CAPACITY_EQUIPPED (default) - project-canonical resolve/launch, all equipped, max crawler
ALT_MAX_CAPACITY_EQUIPPED = {
    **CONFIGURATION_KEY,
    "with_harvester": True, "with_workflow": True, "with_harness": True, "with_forever_tether": True,
    "forever_profile": "MAX_CAPACITY_CRAWL",
}
# ALTERNATIVE 2: WSL2_DBUS_SAFE_EQUIPPED - explicit project workaround flags (dbus-free) for WSL2 bring-up
ALT_WSL2_DBUS_SAFE_EQUIPPED = {
    **CONFIGURATION_KEY,
    "headed": True, "launch_mode": "wsl2_dbus_safe", "wsl2_dbus_safe": True, "no_sandbox": True,
    "with_harvester": True, "with_workflow": True, "with_harness": True, "with_forever_tether": True,
    "forever_profile": "MAX_CAPACITY_CRAWL",
}
# ALTERNATIVE 3: PASSIVE_EQUIPPED - equip + persistent survey, no crawler fanout/firing
ALT_PASSIVE_EQUIPPED = {
    **CONFIGURATION_KEY,
    "headed": True, "launch_mode": "project_cdp_browser", "wsl2_dbus_safe": True,
    "with_harvester": True, "with_workflow": True, "with_harness": True, "with_forever_tether": True,
    "forever_profile": "PASSIVE_SURVEY",
}
PROFILES = {
    "MAX_CAPACITY_EQUIPPED": ALT_MAX_CAPACITY_EQUIPPED,
    "WSL2_DBUS_SAFE_EQUIPPED": ALT_WSL2_DBUS_SAFE_EQUIPPED,
    "PASSIVE_EQUIPPED": ALT_PASSIVE_EQUIPPED,
}


# ---- helpers ----
def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def http_get_json(url: str, timeout: float) -> Optional[Any]:
    try:
        req = Request(url, headers={"Accept": "application/json"})
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        return s.connect_ex(("127.0.0.1", port)) != 0


def ensure_scheme(url: str) -> str:
    """A bare host like `cloud.browser-use.com` is not a URL: Chrome searches for it and
    the crawler cannot resolve it. Normalize to https:// before anything is launched."""
    u = (url or "").strip()
    if not u:
        return u
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "https://" + u.lstrip("/")
    return u


def _read_env_file(path: Path) -> Optional[str]:
    """Read one KEY=VALUE without printing it (needed for a password-protected Redis)."""
    try:
        if not path.is_file():
            return None
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "REDIS_URL":
                return v.strip().strip('"').strip("'")
    except Exception:
        return None
    return None


def resolve_redis_url(explicit: Optional[str]) -> str:
    """Resolve the Redis endpoint: CLI > REDIS_URL env > project .env > loopback default."""
    if explicit:
        return explicit
    env_url = os.environ.get("REDIS_URL")
    if env_url:
        return env_url
    for name in (".env", ".env.local"):
        v = _read_env_file(TOOLS_DIR / name)
        if v:
            return v
    return "redis://127.0.0.1:6379/0"


def parse_redis_url(url: str) -> Dict[str, Any]:
    p = urlsplit(url if "://" in url else "redis://" + url)
    db = 0
    try:
        if p.path and p.path != "/":
            db = int(p.path.strip("/") or 0)
    except Exception:
        db = 0
    return {
        "host": p.hostname or "127.0.0.1",
        "port": int(p.port or 6379),
        "db": db,
        "username": p.username or None,
        "password": p.password or os.environ.get("REDIS_PASSWORD") or None,
    }


def redis_probe(url: str, timeout: float = 1.5) -> Dict[str, Any]:
    """Dependency-free Redis reachability probe.

    Distinguishes `not_listening` (no server) from `auth_required` (server is running but
    answered NOAUTH) and `ready` (PING answered PONG). A NOAUTH reply is positive proof the
    server is up, so it must never be reported as `redis unavailable`.
    """
    info = parse_redis_url(url)
    out: Dict[str, Any] = {
        "url": url, "host": info["host"], "port": info["port"], "db": info["db"],
        "auth_present": bool(info["password"]), "status": "unknown", "ok": False, "reply": "",
        "hint": "",
    }

    def _reply(sock) -> str:
        try:
            return sock.recv(256).decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    try:
        with socket.create_connection((info["host"], info["port"]), timeout=timeout) as s:
            s.settimeout(timeout)
            if info["password"]:
                auth = f"AUTH {info['password']}\r\n".encode("utf-8")
                s.sendall(auth)
                first = _reply(s)
                if first.startswith("-ERR") or first.startswith("-WRONGPASS"):
                    out["status"] = "auth_failed"
                    out["reply"] = first[:120]
                    out["hint"] = "Redis is running but rejected the password; set REDIS_URL/REDIS_PASSWORD or pass --redis-url"
                    return out
            s.sendall(b"PING\r\n")
            reply = _reply(s)
            out["reply"] = reply[:120]
            if reply.startswith("+PONG"):
                out["status"] = "ready"
                out["ok"] = True
            elif reply.startswith("-NOAUTH"):
                out["status"] = "auth_required"
                out["hint"] = "redis-server IS running on this port but requires AUTH; set REDIS_URL (redis://:PASSWORD@host:port/db), REDIS_PASSWORD, or pass --redis-url"
            elif reply.startswith("-"):
                out["status"] = "error"
                out["hint"] = f"unexpected Redis reply: {reply[:80]}"
            else:
                out["status"] = "error"
                out["hint"] = "empty reply from Redis port"
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        out["status"] = "not_listening"
        out["hint"] = f"no Redis server accepting connections ({type(e).__name__}); start redis-server or pass --redis-url"
    except Exception as e:  # pragma: no cover
        out["status"] = "error"
        out["hint"] = f"probe failed: {type(e).__name__}: {e}"
    return out


# D-Bus/WSL2 remediation flags (project: cdp_chrome_launcher_workaround.py)
WSL2_DBUS_FREE_FLAGS = [
    "--disable-dbus",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-software-rasterizer",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--no-zygote",
    "--remote-allow-origins=*",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-features=TranslateUI",
]


def resolve_chrome_binary(explicit: Optional[str]) -> Tuple[Optional[str], str]:
    """Resolve Chrome/Chromium binary via project-canonical implementation (NOT in project dir).

    Uses cdp_browser.resolve_binary/binary_candidates when available (CDP_BROWSER_BIN,
    extracted ~/.local/opt/*/extract/opt/google/chrome/chrome, system names/which, etc.),
    with safe fallbacks.
    """
    try:
        import cdp_browser  # project canonical resolver
        b = cdp_browser.resolve_binary(explicit)
        if b and Path(b).is_file():
            return b, "cdp_browser.resolve_binary"
    except Exception:
        pass
    # fallback: mirror project discovery patterns
    if explicit and Path(explicit).is_file():
        return explicit, "explicit"
    for envk in ("CDP_BROWSER_BIN", "CHROME_BIN"):
        env_bin = os.environ.get(envk)
        if env_bin and Path(env_bin).is_file():
            return env_bin, f"env:{envk}"
    candidates: List[str] = []
    candidates += sorted(str(p) for p in HOME.glob(".local/opt/*/extract/opt/google/chrome/chrome"))
    candidates += [str(HOME / ".local/opt/upwork-chrome/extract/opt/google/chrome/chrome")]
    candidates += ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium"]
    for c in candidates:
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return c, "project_extracted_or_system_candidate"
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        w = shutil.which(name)
        if w:
            return w, "which"
    for p in glob.glob("/mnt/c/Program Files*/Google/Chrome/Application/chrome.exe"):
        if Path(p).is_file():
            return p, "wsl_windows_path"
    return None, "not_found"


class _CdpCore:
    """Raw CDP WebSocket session: JSON-RPC calls plus an optional event callback.

    A reader thread owns the socket, resolves command replies by id and forwards every
    unsolicited event (Page.frameNavigated, Runtime.consoleAPICalled, Network.*, ...) to
    `on_event`. The previous inline receive loop swallowed events, which is why navigation
    could never be observed.
    """
    def __init__(self, ws_url: str, timeout: float = 5.0, on_event=None):
        if create_connection is None:
            raise RuntimeError("websocket-client not installed")
        self.ws = create_connection(ws_url, timeout=timeout, enable_multithread=True)
        try:
            self.ws.settimeout(None)
        except Exception:
            pass
        self.on_event = on_event
        self._id = 0
        self._pending: Dict[int, Dict[str, Any]] = {}
        self._cv = threading.Condition()
        self._send_lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, name="cdp-reader", daemon=True)
        self._reader.start()

    def _read_loop(self):
        while not self._closed:
            try:
                raw = self.ws.recv()
            except Exception as e:
                name = type(e).__name__
                if "Timeout" in name or "timeout" in str(e).lower():
                    continue
                break
            if not raw:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            mid = msg.get("id")
            if mid is not None:
                with self._cv:
                    # Deliver in place: popping here made the waiting call() see no entry
                    # and fail with `reply lost`, which silently broke every evaluate.
                    pending = self._pending.get(int(mid))
                    if pending is not None:
                        pending["msg"] = msg
                        self._cv.notify_all()
                continue
            cb = self.on_event
            if cb is not None:
                try:
                    cb(str(msg.get("method") or ""), msg.get("params") or {})
                except Exception:
                    pass
        with self._cv:
            self._closed = True
            for pending in self._pending.values():
                pending["msg"] = {"error": {"message": "socket closed"}}
            self._cv.notify_all()

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 10.0) -> dict:
        if self._closed:
            raise RuntimeError(f"{method}: socket closed")
        with self._cv:
            self._id += 1
            msg_id = self._id
            self._pending[msg_id] = {"msg": None}
        try:
            with self._send_lock:
                self.ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
        except Exception as e:
            with self._cv:
                self._pending.pop(msg_id, None)
            raise RuntimeError(f"{method}: send failed: {e}")
        deadline = time.time() + timeout
        with self._cv:
            while True:
                pending = self._pending.get(msg_id)
                if pending is None:
                    raise RuntimeError(f"{method}: reply lost")
                if pending["msg"] is not None:
                    msg = pending["msg"]
                    self._pending.pop(msg_id, None)
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    self._pending.pop(msg_id, None)
                    raise TimeoutError(f"{method}: timeout after {timeout}s")
                self._cv.wait(min(remaining, 0.5))
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error']}")
        return msg.get("result", {}) or {}

    def close(self):
        self._closed = True
        try:
            self.ws.close()
        except Exception:
            pass


class CdpWs(_CdpCore):
    """Command-only raw CDP session (log tab injection / tab setup)."""
    def __init__(self, ws_url: str, timeout: float = 5.0):
        super().__init__(ws_url, timeout=timeout, on_event=None)


class LogFanout:
    """Verbose logger: terminal + file + batched real-time [PORT].log tab.

    Tab writes are queued and flushed in batches by one background thread. The old
    one-Runtime.evaluate-per-line path serialized every log call behind a WebSocket
    round-trip, so navigation-heavy logging stalled and lines were dropped.
    """
    def __init__(self, file_path: Path, verbose: bool = True, max_tab_lines: int = 4000,
                 tab_format: str = "text"):
        self.file_path = file_path
        self.verbose = verbose
        self.max_tab_lines = int(max_tab_lines)
        self.tab_format = tab_format if tab_format in ("text", "json") else "text"
        self._fh = open(file_path, "a", encoding="utf-8")
        self._lock = threading.Lock()
        self._tab: Optional[CdpWs] = None
        self._tab_ready = False
        self._port: Optional[int] = None
        self._target_id = ""
        self._recover_lock = threading.Lock()
        self._dropped = 0
        self.on_attach = None  # callback(target_id): lets the follower skip the log tab
        self._q: "queue.Queue[str]" = queue.Queue(maxsize=50000)
        self._stop = threading.Event()
        self._flusher: Optional[threading.Thread] = None
        self._watchdog: Optional[threading.Thread] = None

    def attach_tab(self, ws_url: str, port: Optional[int] = None, target_id: Optional[str] = None,
                   start_flusher: bool = True) -> bool:
        try:
            tab = CdpWs(ws_url, timeout=6.0)
            tab.call("Runtime.enable", {}, timeout=6.0)
            tab.call("Page.enable", {}, timeout=6.0)
            probe = tab.call("Runtime.evaluate", {"expression": "!!document.getElementById('logroot')", "returnByValue": True}, timeout=6.0)
            if not ((probe.get("result") or {}).get("value")):
                raise RuntimeError("logroot container missing")
            old = self._tab
            self._tab = tab
            self._tab_ready = True
            if port is not None:
                self._port = int(port)
            if target_id:
                self._target_id = str(target_id)
            if old is not None and old is not tab:
                try:
                    old.close()
                except Exception:
                    pass
            if callable(self.on_attach) and self._target_id:
                try:
                    self.on_attach(self._target_id)
                except Exception:
                    pass
            if start_flusher and self._flusher is None:
                self._flusher = threading.Thread(target=self._flush_loop, name="log-tab-flush", daemon=True)
                self._flusher.start()
                self._watchdog = threading.Thread(target=self._watchdog_loop, name="log-tab-watch", daemon=True)
                self._watchdog.start()
            return True
        except Exception:
            self._tab_ready = False
            return False

    def _detach_tab(self) -> None:
        self._tab_ready = False
        tab = self._tab
        self._tab = None
        if tab is not None:
            try:
                tab.close()
            except Exception:
                pass

    def ensure_tab(self, port: Optional[int] = None) -> bool:
        """Rebuild the log tab if it was reloaded, replaced or its WebSocket died.

        The old flusher marked the tab dead forever on the first evaluate error, so a tab
        reload or a slow frame froze the live log permanently.
        """
        port = int(port or self._port or 0)
        if not port:
            return bool(self._tab_ready)
        with self._recover_lock:
            if self._tab_ready and self._tab is not None:
                try:
                    probe = self._tab.call("Runtime.evaluate",
                                           {"expression": "!!document.getElementById('logroot')",
                                            "returnByValue": True}, timeout=3.0)
                    if (probe.get("result") or {}).get("value"):
                        return True
                except Exception:
                    pass
            self._detach_tab()
            target = render_log_tab(port, target_id=self._target_id or None)
            if not target or not target.get("webSocketDebuggerUrl"):
                return False
            ok = self.attach_tab(target["webSocketDebuggerUrl"], port=port,
                                 target_id=target.get("id"), start_flusher=False)
            if ok:
                self.log("log_tab_recovered", target_id=target.get("id"), title=target.get("title"),
                         note="log container re-injected; live streaming resumed")
            return ok

    def _requeue(self, batch: List[str]) -> None:
        for line in reversed(batch):
            try:
                self._q.put_nowait(line)
            except queue.Full:
                self._dropped += 1
                break

    def _watchdog_loop(self) -> None:
        last_health = time.time()
        while not self._stop.is_set():
            time.sleep(5.0)
            if self._stop.is_set():
                break
            try:
                if self._port and not (self._tab_ready and self._tab):
                    self.ensure_tab(self._port)
                if time.time() - last_health >= 60:
                    last_health = time.time()
                    self.log("log_stream_health", tab_ready=self._tab_ready,
                             queued=self._q.qsize(), dropped=self._dropped,
                             tab_lines_cap=self.max_tab_lines, target_id=self._target_id)
            except Exception:
                pass

    def dump(self, trigger: str, path: Any, size: Optional[int] = None, artifact: str = "", **fields: Any) -> None:
        """Log `trigger: <name> saving <file> (<n> bytes) to disk` for a captured object."""
        p = Path(str(path)) if path else None
        if size is None and p is not None:
            try:
                size = p.stat().st_size if p.exists() else None
            except Exception:
                size = None
        self.log("trigger_dump", trigger=trigger, file=(p.name if p else ""),
                 path=(str(p) if p else ""), bytes=size, artifact=artifact, **fields)

    @staticmethod
    def format_record(rec: Dict[str, Any]) -> str:
        """One readable log line per event, carrying every field of the record.

        The tab used to show raw JSON, which buried the navigation facts. The file keeps
        JSON for machine audit; the tab gets timestamp + level + event + all fields.
        """
        ts = str(rec.get("ts", ""))[11:23]
        level = str(rec.get("level", "INFO"))
        msg = str(rec.get("msg", ""))
        # `trigger: <name> saving <file> (<n> bytes) to disk` is the canonical trigger line.
        if msg in ("trigger_dump", "trigger_saved"):
            artifact = rec.get("tool_artifact") if isinstance(rec.get("tool_artifact"), dict) else {}
            trig = rec.get("trigger") or rec.get("triggering_precondition") or "TRIGGER"
            path = rec.get("path") or artifact.get("saved") or rec.get("saved_to_disk") or ""
            name = rec.get("file") or Path(str(path)).name if path else ""
            size = rec.get("bytes", artifact.get("bytes"))
            if size is None and path:
                try:
                    size = Path(str(path)).stat().st_size
                except Exception:
                    size = None
            size_txt = f"{size} bytes" if size is not None else "size n/a"
            extra = []
            if rec.get("url"):
                extra.append(f"url={rec['url']}")
            if rec.get("artifact"):
                extra.append(f"artifact={rec['artifact']}")
            if artifact.get("failed_tools"):
                extra.append(f"failed_tools={artifact['failed_tools']}")
            tail = ("  " + " ".join(extra)) if extra else ""
            return f"{ts} {level:<5} trigger: {trig} saving {name} ({size_txt}) to disk{tail}"
        parts = []
        for k, v in rec.items():
            if k in ("ts", "level", "msg", "line"):
                continue
            if isinstance(v, (dict, list)):
                parts.append(f"{k}={json.dumps(v, ensure_ascii=False, default=str)}")
            else:
                parts.append(f"{k}={v}")
        return f"{ts} {level:<5} {msg}" + (" | " + " ".join(parts) if parts else "")

    def _flush_loop(self):
        failures = 0
        while not self._stop.is_set():
            batch: List[str] = []
            try:
                batch.append(self._q.get(timeout=0.4))
            except queue.Empty:
                continue
            while len(batch) < 80:
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            if not (self._tab_ready and self._tab):
                self._requeue(batch)
                if not self.ensure_tab(self._port):
                    time.sleep(0.5)
                continue
            try:
                js = (
                    "(() => { const r=document.getElementById('logroot'); if(!r) return false;"
                    "const lines=" + json.dumps(batch) + ";"
                    "for (const l of lines) { const d=document.createElement('div'); d.textContent=l; r.appendChild(d); }"
                    f"while (r.childElementCount > {self.max_tab_lines}) r.removeChild(r.firstElementChild);"
                    "window.scrollTo(0, document.body.scrollHeight); return r.childElementCount; })()"
                )
                res = self._tab.call("Runtime.evaluate", {"expression": js, "returnByValue": True}, timeout=4.0)
                if (res.get("result") or {}).get("value") is False:
                    # The tab was reloaded: evaluate succeeds but the container is gone, so
                    # lines would be dropped silently. Treat it as a stall and re-inject.
                    raise RuntimeError("logroot missing (tab reloaded)")
                failures = 0
            except Exception as e:
                failures += 1
                self._requeue(batch)
                if failures >= 2:
                    self._detach_tab()
                    if self.ensure_tab(self._port):
                        self.log("log_tab_reconnected", error=str(e)[:160], failures=failures,
                                 note="buffered lines replayed")
                    failures = 0
                time.sleep(0.2)

    def _append_tab(self, line: str):
        try:
            self._q.put_nowait(line)
        except queue.Full:
            try:
                self._q.get_nowait()
                self._q.put_nowait(line)
            except Exception:
                pass

    def log(self, msg: str, *args: Any, **fields: Any) -> None:
        """Accepts both `log("msg", k=v)` and `log("WARN", "msg", k=v)`.

        Component modules use a `(level, msg, **fields)` logger; passing that shape here
        raised TypeError inside follower error paths and silently killed the follower
        thread, so navigation was streamed but DOM capture never ran.
        """
        level = "INFO"
        if msg in ("WARN", "INFO", "DEBUG", "ERROR") and args:
            level, msg = msg, str(args[0])
        elif args:
            msg = str(msg)
        level = str(fields.pop("level", level))
        rec = {"ts": _ts(), "level": level, "msg": msg, **fields}
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            if self.verbose:
                print(line, flush=True)
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except Exception:
                pass
        self._append_tab(line if self.tab_format == "json" else self.format_record(rec))

    def close(self):
        self._stop.set()
        try:
            self._fh.close()
        except Exception:
            pass
        if self._tab:
            self._tab.close()


class LogTailer:
    """Stream a child component's log file into the fan-out log so the [PORT].log tab
    follows real component/crawl activity instead of only launcher messages."""
    def __init__(self, path: Path, logger: LogFanout, label: str, poll_s: float = 0.7, max_lines_per_cycle: int = 40):
        self.path = Path(path)
        self.logger = logger
        self.label = label
        self.poll_s = float(poll_s)
        self.max_lines = int(max_lines_per_cycle)
        self._pos = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self._thread = threading.Thread(target=self._loop, name=f"tail-{self.label}", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                if self.path.exists():
                    size = self.path.stat().st_size
                    if size < self._pos:
                        self._pos = 0
                    if size > self._pos:
                        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                            f.seek(self._pos)
                            chunk = f.read(262144)
                            self._pos = f.tell()
                        lines = [ln.strip() for ln in chunk.splitlines() if ln.strip()]
                        for ln in lines[-self.max_lines:]:
                            rec = None
                            if ln.startswith("{"):
                                try:
                                    rec = json.loads(ln)
                                except Exception:
                                    rec = None
                            if isinstance(rec, dict) and rec.get("msg"):
                                # Child components (crawler/harvester/workflow) already emit
                                # structured records: surface them as first-class log lines
                                # so crawler navigation, triggers and tool runs appear live.
                                fields = {k: v for k, v in rec.items() if k not in ("ts", "msg")}
                                self.logger.log(str(rec["msg"]), source=self.label, **fields)
                            else:
                                self.logger.log("child_log", src=self.label, line=ln[:1500])
            except Exception:
                pass
            time.sleep(self.poll_s)


def wait_for_endpoint(port: int, timeout_s: float, interval_s: float) -> Optional[dict]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        ver = http_get_json(f"http://127.0.0.1:{port}/json/version", 1.5)
        if isinstance(ver, dict) and ver.get("webSocketDebuggerUrl"):
            return ver
        time.sleep(interval_s)
    return None


def create_tab(port: int, url: str, timeout_s: float = 3.0) -> Optional[dict]:
    # Chrome expects PUT for /json/new in modern versions; try PUT then GET
    endpoint = f"http://127.0.0.1:{port}/json/new?{quote(url, safe=':/?&=#%')}"
    for method in ("PUT", "GET"):
        try:
            req = Request(endpoint, method=method)
            with urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            continue
    return None


def list_targets(port: int, timeout_s: float = 5.0) -> List[dict]:
    # A saturated renderer makes Chrome's own DevTools HTTP server slow to answer; a 2 s
    # probe reported endpoint_ok=false / page_count=0 on heavy pages while Chrome was up.
    data = http_get_json(f"http://127.0.0.1:{port}/json/list", timeout_s)
    return data if isinstance(data, list) else []


def find_target_by_title(port: int, title: str) -> Optional[dict]:
    for t in list_targets(port):
        if isinstance(t, dict) and str(t.get("title", "")) == title:
            return t
    return None


def popen_detached(cmd: List[str], stdout_path: Path, stderr_path: Path, cwd: Optional[str] = None, env: Optional[dict] = None) -> int:
    _ensure_dir(stdout_path.parent)
    out = open(stdout_path, "a", encoding="utf-8")
    err = open(stderr_path, "a", encoding="utf-8")
    try:
        p = subprocess.Popen(cmd, stdout=out, stderr=err, cwd=cwd, env=env, start_new_session=True)
        return p.pid
    finally:
        try: out.close()
        except Exception: pass
        try: err.close()
        except Exception: pass


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def build_log_tab_doc(port: int) -> str:
    """Log-tab document. Injected into an about:blank tab: top-level data: URLs are
    blocked/racy in current Chrome, which is why the tab used to be missing its container."""
    title = f"{port}.log"
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title>"
        "<style>body{margin:0;background:#0b1020;color:#d7e1ff}#hdr{position:sticky;top:0;background:#111833;"
        "padding:8px 12px;font:600 13px ui-monospace,monospace;border-bottom:1px solid #334}"
        "#logroot{margin:0;padding:10px 12px;white-space:pre-wrap;word-break:break-word;"
        "font:12px/1.45 ui-monospace,monospace}</style></head><body>"
        f"<div id='hdr'>{html.escape(title)} — real-time verbose log (nexaesir_{port})</div>"
        "<pre id='logroot'></pre></body></html>"
    )


def render_log_tab(port: int, timeout_s: float = 6.0, target_id: Optional[str] = None) -> Optional[dict]:
    """Create (or reuse) the [PORT].log tab and inject the log document. Returns the target."""
    title = f"{port}.log"
    target = None
    if target_id:
        # Prefer the known tab by id: a reloaded log tab loses its title, and matching on
        # title alone would spawn a duplicate tab on every recovery.
        for t in list_targets(port):
            if isinstance(t, dict) and str(t.get("id")) == str(target_id):
                target = t
                break
    target = target or find_target_by_title(port, title) or create_tab(port, "about:blank")
    if not target or not target.get("webSocketDebuggerUrl"):
        return None
    try:
        ws = CdpWs(target["webSocketDebuggerUrl"], timeout=timeout_s)
        ws.call("Page.enable", {}, timeout_s)
        js = "document.open();document.write(" + json.dumps(build_log_tab_doc(port)) + ");document.close();"
        ws.call("Runtime.evaluate", {"expression": js, "returnByValue": True}, timeout_s)
        ws.close()
    except Exception:
        return find_target_by_title(port, title) or target
    time.sleep(0.25)
    return find_target_by_title(port, title) or target


def _append_jsonl(path: Path, obj: Any) -> None:
    try:
        _ensure_dir(path.parent)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


class NavigationToolFirer:
    """Fire the CDP fleet tools against the page the open browser just navigated to.

    Every navigation is a trigger: the configured tools run in ONE MCP session
    (cdp_connect first, so they act on the freshly navigated target) and the complete
    tool result is written to `live/tool_runs/`. A tool that errors is disabled for the
    rest of the session instead of stalling every later navigation.
    """

    #: Arguments each tool needs beyond the implicit `target_id`. Tools are catalog-wide
    #: and take no url; the target is chosen with the hidden `target_id` call arg, so a
    #: firer that only passed a url silently ran against the FIRST page (the log tab).
    DEFAULT_TOOL_ARGS: Dict[str, Dict[str, Any]] = {
        "cdp_34_dom_snapshot_diffing": {"include_dom_rects": False, "wait_ms": 250,
                                        "computed_styles": []},
    }

    def __init__(self, endpoint: str, run_dir: Path, logger: "LogFanout", tools: List[str],
                 min_interval_s: float = 6.0, timeout_s: float = 90.0, max_runs: int = 200,
                 dedupe_window_s: float = 30.0, tool_args: Optional[Dict[str, Dict[str, Any]]] = None):
        self.endpoint = endpoint
        self.logger = logger
        self.tools = [str(t) for t in (tools or [])]
        self.tool_args: Dict[str, Dict[str, Any]] = dict(self.DEFAULT_TOOL_ARGS)
        for k, v in (tool_args or {}).items():
            if isinstance(v, dict):
                self.tool_args[str(k)] = {**self.tool_args.get(str(k), {}), **v}
        self._hashes: Dict[str, str] = {}
        self._target_hint = ""
        self.min_interval_s = float(min_interval_s)
        self.timeout_s = float(timeout_s)
        self.max_runs = int(max_runs)
        self.dedupe_window_s = float(dedupe_window_s)
        self.output_dir = _ensure_dir(run_dir / "live" / "tool_runs")
        self._q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=64)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._runs = 0
        self._last_url = ""
        self._last_ts = 0.0
        self._disabled: Dict[str, str] = {}

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="nav-tool-firer", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()

    def stats(self) -> Dict[str, Any]:
        return {"runs": self._runs, "queued": self._q.qsize(), "tools": self.tools,
                "disabled": self._disabled}

    def submit(self, event: Dict[str, Any]) -> None:
        if not self.tools:
            return
        try:
            self._q.put_nowait(dict(event))
        except queue.Full:
            self.logger.log("cdp_tool_queue_full", url=event.get("url"), note="dropping trigger")

    def _loop(self):
        while not self._stop.is_set():
            try:
                ev = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            if self._runs >= self.max_runs:
                continue
            url = str(ev.get("url") or "")
            now = time.time()
            if url and url == self._last_url and (now - self._last_ts) < self.dedupe_window_s:
                self.logger.log("cdp_tool_skipped", url=url, reason="duplicate_navigation_window",
                                window_s=self.dedupe_window_s)
                continue
            wait = self.min_interval_s - (now - self._last_ts)
            if self._last_ts and wait > 0:
                self._stop.wait(wait)
            self._last_url, self._last_ts = url, time.time()
            self._runs += 1
            try:
                self._run(ev)
            except Exception as e:
                self.logger.log("cdp_tool_error", url=url, error=str(e))

    def _run(self, ev: Dict[str, Any]):
        url = str(ev.get("url") or "")
        tools = [t for t in self.tools if t not in self._disabled]
        if not tools:
            self.logger.log("cdp_tool_skipped", url=url, reason="all_tools_disabled", disabled=self._disabled)
            return
        kind = str(ev.get("kind") or "NAVIGATION")
        self.logger.log("cdp_tool_trigger", url=url, precondition=kind, tools=tools,
                        target_id=ev.get("target_id"), title=ev.get("title"),
                        source="open-browser-navigation")
        target_id = str(ev.get("target_id") or "")
        seq = [{"tool": "cdp_connect", "args": {"browser_url": self.endpoint}},
               {"tool": "cdp_status", "args": {}}]
        for t in tools:
            args = {"target_id": target_id} if target_id else {}
            args.update(self.tool_args.get(t) or {})
            seq.append({"tool": t, "args": args})
        started = time.time()
        cmd = [sys.executable, str(TOOLS_DIR / "mcp_call.py"), "--quiet",
               "--sequence", json.dumps(seq), "--timeout", str(int(self.timeout_s))]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s + 20)
            stdout = (proc.stdout or "").strip()
            if stdout:
                try:
                    out: Any = json.loads(stdout)
                except Exception:
                    out = {"raw": stdout[:20000], "stderr": (proc.stderr or "")[-2000:]}
            else:
                out = {"error": (proc.stderr or "")[-2000:] or "no output"}
        except subprocess.TimeoutExpired:
            out = {"error": "mcp_timeout"}
        except Exception as e:
            out = {"error": f"{type(e).__name__}: {e}"}
        payload = {"ts": _ts(), "url": url, "title": ev.get("title"), "kind": kind,
                   "tools": tools, "endpoint": self.endpoint,
                   "duration_s": round(time.time() - started, 2), "result": out}
        name = f"{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}_{hashlib.sha1(url.encode()).hexdigest()[:10]}.json"
        path = self.output_dir / name
        try:
            path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        except Exception:
            pass
        self.logger.dump(f"{kind.upper()}:{','.join(tools)}", path, None,
                         artifact="cdp_tool_run", url=url, tools=tools)
        results = (out.get("results") or []) if isinstance(out, dict) else []
        failed = [r.get("tool") for r in results if isinstance(r, dict) and not r.get("ok")]
        for t in failed:
            if t in self.tools and t not in ("cdp_connect", "cdp_status"):
                self._disabled[t] = "tool_error"
                self.logger.log("cdp_tool_disabled", tool=t, reason="tool_error",
                                note="later navigations skip this tool")
        self.logger.log("cdp_tool_result", url=url, tools=tools, ok=not failed,
                        saved_to=str(path), duration_s=payload["duration_s"],
                        failed_tools=failed, precondition=kind, target_id=target_id or None)
        # Surface what the tools actually measured, so a run is verifiable from the log
        # tab instead of being an opaque "ok": for cdp_34 that is the DOMSnapshot diff.
        by_tool = {r.get("tool"): r for r in results if isinstance(r, dict)}
        for t in tools:
            res = by_tool.get(t) or {}
            body = res.get("result")
            if isinstance(body, dict):
                body = body.get("data", body)
            if not isinstance(body, dict):
                continue
            if "hashAfter" in body:
                prev = self._hashes.get(url)
                self._hashes[url] = str(body.get("hashAfter"))
                self.logger.log("cdp_snapshot_diff", tool=t, url=url, target_id=target_id or None,
                                hash_before=str(body.get("hashBefore"))[:16],
                                hash_after=str(body.get("hashAfter"))[:16],
                                changed=body.get("changed"), cache_hit=body.get("cacheHit"),
                                strings_before=body.get("stringsBefore"),
                                strings_after=body.get("stringsAfter"),
                                nodes=body.get("nodes"), documents=body.get("documents"),
                                vs_previous_capture=("same" if prev == str(body.get("hashAfter"))
                                                     else ("different" if prev else "first")))


class BrowserFollower:
    """Follow the live browser, not a fixed URL.

    Every page target is attached with a raw CDP session (no snapshotting of a stale
    target): Page/Runtime/Network/Log domains are enabled so frameNavigated,
    navigatedWithinDocument, loadEventFired, console messages, log entries and document
    responses are streamed into the log tab. Each main-frame navigation also captures the
    live DOM (title, node count, anchors) into `live/`, exposes it as
    `live/current_page.json`, and appends newly discovered URLs to
    `live/browse_links.jsonl` so the crawler can auto-crawl what the user actually browses.
    """

    #: Cheap fallback used when the full pass times out on a huge page (GitHub trending
    #: and friends block the renderer main thread): no per-node walk beyond anchors.
    EXTRACT_MIN_JS = r"""
(() => {
  const seen = new Set(); const out = [];
  const push = (raw) => {
    try {
      const u = new URL(raw, location.href);
      if (!/^https?:$/.test(u.protocol)) return;
      const h = u.href.split('#')[0];
      if (seen.has(h)) return;
      seen.add(h); out.push(h);
    } catch (e) {}
  };
  for (const a of document.querySelectorAll('a[href]')) push(a.getAttribute('href'));
  return JSON.stringify({url: location.href, title: document.title, ready: document.readyState,
                         referrer: document.referrer, links: out.slice(0, 400),
                         nodes: 0, forms: 0, scripts: 0, iframes: 0, cookies: 0,
                         storage_keys: [], lang: ''});
})()
"""

    #: Outer HTML is truncated IN THE PAGE so a 10 MB document is not serialised over the
    #: CDP socket only to be sliced on this side.
    EXTRACT_HTML_JS = ("(() => { try { const h = document.documentElement.outerHTML;"
                       " return h.length > 4000000 ? h.slice(0, 4000000) : h; }"
                       " catch (e) { return ''; } })()")

    EXTRACT_JS = r"""
(() => {
  const seen = new Set(); const out = [];
  const push = (raw) => {
    try {
      const u = new URL(raw, location.href);
      if (!/^https?:$/.test(u.protocol)) return;
      const h = u.href.split('#')[0];
      if (seen.has(h)) return;
      seen.add(h); out.push(h);
    } catch (e) {}
  };
  for (const a of document.querySelectorAll('a[href], area[href]')) push(a.getAttribute('href'));
  for (const e of document.querySelectorAll('[data-href],[data-url]')) {
    const v = e.getAttribute('data-href') || e.getAttribute('data-url'); if (v) push(v);
  }
  let storageKeys = [];
  try { storageKeys = Object.keys(localStorage).slice(0, 50); } catch (e) {}
  return JSON.stringify({url: location.href, title: document.title, ready: document.readyState,
                         referrer: document.referrer,
                         links: out.slice(0, 800), nodes: document.getElementsByTagName('*').length,
                         forms: document.forms.length, scripts: document.scripts.length,
                         iframes: document.querySelectorAll('iframe').length,
                         cookies: document.cookie ? document.cookie.split('; ').length : 0,
                         storage_keys: storageKeys, lang: document.documentElement.lang || navigator.language});
})()
"""

    def __init__(self, port: int, logger: LogFanout, live_dir: Path, interval_s: float = 0.8,
                 extract_interval_s: float = 4.0, skip_target_ids: Optional[set] = None,
                 capture_snapshots: bool = True, snapshot_dir: Optional[Path] = None,
                 capture_mhtml: bool = True, on_navigation_capture=None):
        self.port = int(port)
        self.logger = logger
        self.capture_mhtml = bool(capture_mhtml)
        self.on_navigation_capture = on_navigation_capture
        self.active_target = ""
        self.live_dir = _ensure_dir(live_dir)
        self.snapshot_dir = _ensure_dir(snapshot_dir or (self.live_dir / "snapshots"))
        self.interval_s = max(0.2, float(interval_s))
        self.extract_interval_s = max(0.5, float(extract_interval_s))
        self.capture_snapshots = bool(capture_snapshots)
        self.extract_timeout_s = 20.0
        self.max_dom_nodes = 20000
        self.skip = set(skip_target_ids or ())
        self.sessions: Dict[str, _CdpCore] = {}
        self.pages: Dict[str, Dict[str, Any]] = {}
        self._seen_links: set = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.links_path = self.live_dir / "browse_links.jsonl"
        self.events_path = self.live_dir / "navigation_events.jsonl"
        self.current_page_path = self.live_dir / "current_page.json"
        self.navigations = 0
        self.console_lines = 0
        self.snapshots = 0
        self.current_url = ""
        self.current_title = ""

    # ---- public ----
    def start(self):
        self._thread = threading.Thread(target=self._loop, name="browser-follower", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        for sess in list(self.sessions.values()):
            sess.close()
        self.sessions.clear()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "attached_targets": len(self.sessions),
                "pages": [{"target_id": tid, "url": p.get("url"), "title": p.get("title")} for tid, p in self.pages.items()],
                "navigations": self.navigations,
                "dom_captures": self.snapshots,
                "links_discovered": len(self._seen_links),
                "console_lines": self.console_lines,
                "current_url": self.current_url,
                "current_title": self.current_title,
            }

    # ---- discovery ----
    def _loop(self):
        while not self._stop.is_set():
            try:
                self._sync_targets()
            except Exception as e:
                self.logger.log("WARN", "follower_sync_error", error=str(e))
            time.sleep(self.interval_s)

    def _sync_targets(self):
        targets = [t for t in list_targets(self.port) if isinstance(t, dict) and t.get("type") == "page"]
        live_ids = {t.get("id") for t in targets}
        for tid in list(self.sessions):
            if tid not in live_ids:
                sess = self.sessions.pop(tid, None)
                page = self.pages.pop(tid, None)
                if sess:
                    sess.close()
                self.logger.log("page_detached", target_id=tid, url=(page or {}).get("url"))
        for t in targets:
            tid = t.get("id")
            if not tid or tid in self.skip:
                continue
            if tid in self.sessions:
                continue
            self._attach(t)
        now = time.time()
        for tid, page in list(self.pages.items()):
            if now - float(page.get("last_extract") or 0) >= self.extract_interval_s:
                self._capture(tid, snapshot=bool(page.get("dirty")))

    def _attach(self, target: dict):
        tid = str(target.get("id"))
        ws_url = target.get("webSocketDebuggerUrl")
        if not ws_url:
            return
        try:
            sess = _CdpCore(ws_url, timeout=6.0, on_event=lambda m, p, _t=tid: self._on_event(_t, m, p))
        except Exception as e:
            self.logger.log("WARN", "page_attach_failed", target_id=tid, url=target.get("url"), error=str(e))
            return
        enabled: List[str] = []
        for domain in ("Page.enable", "Runtime.enable", "Network.enable", "Log.enable"):
            try:
                sess.call(domain, {}, 5.0)
                enabled.append(domain)
            except Exception:
                pass
        with self._lock:
            self.sessions[tid] = sess
            self.pages[tid] = {"url": target.get("url") or "", "title": target.get("title") or "",
                               "last_extract": 0.0, "dirty": True, "nav": 0}
        self.logger.log("page_attached", target_id=tid, url=target.get("url"), title=target.get("title"), domains=enabled)
        self._capture(tid, snapshot=True)

    # ---- event stream ----
    def _on_event(self, tid: str, method: str, params: Dict[str, Any]):
        try:
            if method == "Page.frameNavigated":
                frame = params.get("frame") or {}
                if frame.get("parentId"):
                    return
                self._on_navigation(tid, frame.get("url") or "", frame.get("name") or "", "navigated")
            elif method == "Page.navigatedWithinDocument":
                self._on_navigation(tid, params.get("url") or "", "", "spa_route")
            elif method == "Page.loadEventFired":
                page = self.pages.get(tid) or {}
                self.logger.log("page_loaded", target_id=tid, url=page.get("url"), title=page.get("title"))
                page["dirty"] = True
                page["last_extract"] = 0.0
            elif method == "Runtime.consoleAPICalled":
                parts = []
                for a in (params.get("args") or [])[:6]:
                    parts.append(str(a.get("value", a.get("description", a.get("type", "")))))
                with self._lock:
                    self.console_lines += 1
                self.logger.log("page_console", target_id=tid, level=params.get("type"), text=" ".join(parts)[:800])
            elif method == "Log.entryAdded":
                entry = params.get("entry") or {}
                self.logger.log("page_log", target_id=tid, level=entry.get("level"),
                                text=str(entry.get("text"))[:600], source=entry.get("source"))
            elif method == "Network.responseReceived":
                resp = params.get("response") or {}
                rtype = params.get("type")
                if rtype == "Document":
                    timing = resp.get("timing") or {}
                    encoded = params.get("response", {}).get("encodedDataLength")
                    self.logger.log("document_response", target_id=tid, status=resp.get("status"),
                                    url=resp.get("url"), mime=resp.get("mimeType"),
                                    protocol=resp.get("protocol"), remote_ip=resp.get("remoteIPAddress"),
                                    remote_port=resp.get("remotePort"), from_cache=bool(resp.get("fromDiskCache") or resp.get("fromMemoryCache")),
                                    from_sw=bool(resp.get("fromServiceWorker")), encoded_bytes=encoded,
                                    ttfb_ms=round(max(0.0, float(timing.get("receiveHeadersEnd") or 0) - float(timing.get("requestTime") or 0)), 1) or None)
                    page = self.pages.get(tid)
                    if page is not None:
                        page["dirty"] = True
                        page["last_extract"] = 0.0
                        page.update({"status": resp.get("status"), "mime": resp.get("mimeType"),
                                     "protocol": resp.get("protocol"),
                                     "remote_ip": resp.get("remoteIPAddress"),
                                     "encoded_bytes": encoded,
                                     "from_cache": bool(resp.get("fromDiskCache") or resp.get("fromMemoryCache"))})
                        if resp.get("url"):
                            page["url"] = resp.get("url")
                elif int(resp.get("status") or 0) >= 400:
                    self.logger.log("failed_response", target_id=tid, status=resp.get("status"),
                                    url=resp.get("url"), rtype=rtype)
        except Exception as e:
            self.logger.log("WARN", "follower_event_error", method=method, error=str(e))

    def _on_navigation(self, tid: str, url: str, title: str, kind: str):
        page = self.pages.setdefault(tid, {"url": "", "title": "", "last_extract": 0.0, "dirty": True, "nav": 0})
        if url:
            page["url"] = url
        if title:
            page["title"] = title
        page["nav"] = int(page.get("nav") or 0) + 1
        page["nav_kind"] = kind
        page["dirty"] = True
        page["last_extract"] = 0.0
        with self._lock:
            self.navigations += 1
            self.current_url = page.get("url") or url
            self.current_title = page.get("title") or ""
            nav_total = self.navigations
        self._write_event({"kind": kind, "target_id": tid, "url": page.get("url"),
                           "title": page.get("title"), "ts": _ts()})
        self.logger.log("navigation", kind=kind, target_id=tid, url=page.get("url"),
                        title=page.get("title"), navigations=nav_total)

    def _write_event(self, obj: Dict[str, Any]):
        _append_jsonl(self.events_path, obj)

    # ---- DOM capture / link discovery ----
    def _capture(self, tid: str, snapshot: bool = True):
        sess = self.sessions.get(tid)
        page = self.pages.get(tid)
        if sess is None or page is None:
            return
        # Heavy pages (GitHub trending with ~20k nodes) block the renderer main thread:
        # a single 8 s evaluate used to time out AND drop the whole session, which is why
        # live logging died on github.com while the browser stayed up. Now a timeout is
        # retried with a cheap pass, the session is kept, and only a transport failure or
        # repeated unresponsiveness recycles it.
        data: Optional[Dict[str, Any]] = None
        last_err = ""
        transport_dead = False
        for attempt, (js, tmo) in enumerate(((self.EXTRACT_JS, self.extract_timeout_s),
                                             (self.EXTRACT_MIN_JS, 8.0))):
            try:
                res = sess.call("Runtime.evaluate", {"expression": js, "returnByValue": True,
                                                    "awaitPromise": False}, tmo)
                raw = (res.get("result") or {}).get("value")
                data = json.loads(raw) if isinstance(raw, str) else None
                if isinstance(data, dict):
                    if attempt:
                        self.logger.log("dom_capture_degraded", target_id=tid, url=page.get("url"),
                                        note="full extraction timed out; links captured with the cheap pass")
                    break
                last_err = "extraction returned no value"
            except Exception as e:
                last_err = str(e)
                low = last_err.lower()
                if "socket closed" in low or "reply lost" in low or "no session" in low:
                    transport_dead = True
                    break
                if "timeout" in low and attempt == 0:
                    page["extract_timeouts"] = int(page.get("extract_timeouts") or 0) + 1
                    self.logger.log("WARN", "dom_capture_timeout", target_id=tid,
                                    url=page.get("url"), error=last_err, attempt=attempt + 1,
                                    timeout_s=tmo,
                                    note="renderer busy; retrying with the cheap extraction (session kept)")
                    continue
        if data is None:
            page["last_extract"] = time.time()
            strikes = int(page.get("extract_strikes") or 0) + 1
            page["extract_strikes"] = strikes
            self.logger.log("WARN", "dom_capture_failed", target_id=tid, url=page.get("url"),
                            error=last_err or "no value", strikes=strikes,
                            session_kept=not transport_dead)
            if transport_dead or strikes >= 3:
                # Wedged/unreachable page session: recycle it so the follower re-attaches a
                # fresh session; every other target keeps streaming meanwhile.
                try:
                    sess.close()
                except Exception:
                    pass
                self.sessions.pop(tid, None)
                self.pages.pop(tid, None)
                self.logger.log("page_session_dropped", target_id=tid, reason=last_err,
                                transport_dead=transport_dead, strikes=strikes)
            return
        page["extract_strikes"] = 0

        prev_url = page.get("url") or ""
        page["url"] = data.get("url") or page.get("url")
        page["title"] = data.get("title") or page.get("title")
        page["last_extract"] = time.time()
        page["dirty"] = False
        links = data.get("links") or []
        new_links: List[str] = []
        with self._lock:
            for lk in links:
                if lk in self._seen_links:
                    continue
                self._seen_links.add(lk)
                new_links.append(lk)
        for lk in new_links:
            _append_jsonl(self.links_path, {"url": lk, "source_url": page.get("url"),
                                            "depth": 1, "title": page.get("title"), "ts": _ts()})
        with self._lock:
            self.snapshots += 1
            self.current_url = page.get("url") or self.current_url
            self.current_title = page.get("title") or self.current_title
            self.active_target = tid
        facts = {
            "url": page.get("url"), "title": page.get("title"), "ready": data.get("ready"),
            "nodes": data.get("nodes"), "links": len(links), "new_links": len(new_links),
            "referrer": data.get("referrer") or "", "forms": data.get("forms"),
            "scripts": data.get("scripts"), "iframes": data.get("iframes"),
            "cookies": data.get("cookies"), "storage_keys": data.get("storage_keys") or [],
            "lang": data.get("lang"), "status": page.get("status"), "mime": page.get("mime"),
            "protocol": page.get("protocol"), "remote_ip": page.get("remote_ip"),
            "encoded_bytes": page.get("encoded_bytes"), "from_cache": page.get("from_cache"),
        }
        self.logger.log("dom_captured", target_id=tid, url=page.get("url"), title=page.get("title"),
                        nodes=facts["nodes"], links=facts["links"], new_links=facts["new_links"],
                        forms=facts["forms"], iframes=facts["iframes"], cookies=facts["cookies"],
                        scripts=facts["scripts"], status=facts["status"], mime=facts["mime"],
                        remote_ip=facts["remote_ip"], referrer=facts["referrer"])
        try:
            (self.live_dir / "current_page.json").write_text(json.dumps(
                {"ts": _ts(), "target_id": tid, "active_target": self.active_target,
                 "facts": facts, "links": links[:500], "new_links": new_links[:200]}, indent=2), encoding="utf-8")
        except Exception:
            pass
        if not snapshot:
            return
        # Per-navigation payload: history, live DOM, MHTML archive and page facts are all
        # written to disk, then the navigation record (with paths) is logged and offered to
        # the CDP tool firer.
        history = self._navigation_history(sess)
        saved: Dict[str, Any] = {}
        if self.capture_snapshots:
            saved = self._save_payloads(tid, page, facts, sess)
        record = {"ts": _ts(), "target_id": tid, "kind": page.get("nav_kind") or "navigated",
                  "from_url": prev_url, "url": page.get("url"), "title": page.get("title"),
                  "referrer": facts["referrer"], "history": history,
                  "navigations": self.navigations, "links_new": len(new_links),
                  "nodes": facts["nodes"], "status": facts["status"], "mime": facts["mime"],
                  "remote_ip": facts["remote_ip"], "saved": saved}
        self._write_event({"kind": "navigation_capture", "ts": record["ts"],
                           "target_id": tid, "from_url": prev_url, "url": record["url"],
                           "title": record["title"], "saved": saved})
        self.logger.log("navigation_captured", **record)
        if self.on_navigation_capture is not None:
            try:
                self.on_navigation_capture(record)
            except Exception as e:
                self.logger.log("navigation_hook_failed", url=record.get("url"), error=str(e))

    def _navigation_history(self, sess: _CdpCore) -> Dict[str, Any]:
        try:
            hist = sess.call("Page.getNavigationHistory", {}, 6.0)
            entries = hist.get("entries") or []
            idx = int(hist.get("currentIndex") or 0)
            cur = entries[idx] if 0 <= idx < len(entries) else {}
            return {"current_index": idx, "entries": len(entries),
                    "transition": cur.get("transitionType"), "url": cur.get("url")}
        except Exception as e:
            return {"error": str(e)}

    def _save_payloads(self, tid: str, page: Dict[str, Any], facts: Dict[str, Any], sess: _CdpCore) -> Dict[str, Any]:
        """Download/copy the triggering object to disk: DOM, MHTML archive and facts."""
        saved: Dict[str, Any] = {}
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        base = hashlib.sha1((page.get("url") or "").encode()).hexdigest()[:16]
        seq = page.get("nav") or 0
        nodes = int(facts.get("nodes") or 0)
        try:
            dom = sess.call("Runtime.evaluate", {"expression": self.EXTRACT_HTML_JS,
                                                 "returnByValue": True}, 30.0)
            html_text = ((dom.get("result") or {}).get("value")) or ""
            if isinstance(html_text, str) and html_text:
                path = self.snapshot_dir / f"{stamp}_{base}_{seq}.html"
                path.write_text(html_text[:4_000_000], encoding="utf-8")
                saved["dom_html"] = {"path": str(path), "bytes": min(len(html_text), 4_000_000)}
        except Exception as e:
            saved["dom_html_error"] = str(e)
            self.logger.log("WARN", "dom_payload_failed", url=page.get("url"), error=str(e)[:200],
                            nodes=nodes, note="navigation record kept; only the HTML artifact is missing")
        if self.capture_mhtml and nodes > self.max_dom_nodes:
            # Page.captureSnapshot on a 20k-node document can wedge the renderer for tens of
            # seconds; the DOM + facts artifacts still capture the triggering object.
            saved["mhtml_skipped"] = f"nodes={nodes} > max_dom_nodes={self.max_dom_nodes}"
            self.logger.log("mhtml_skipped", url=page.get("url"), nodes=nodes,
                            max_dom_nodes=self.max_dom_nodes,
                            note="page too large for an MHTML archive; DOM + facts saved")
        elif self.capture_mhtml:
            try:
                snap = sess.call("Page.captureSnapshot", {"format": "mhtml"}, 40.0)
                mhtml = snap.get("data") or ""
                if isinstance(mhtml, str) and mhtml:
                    path = self.snapshot_dir / f"{stamp}_{base}_{seq}.mhtml"
                    path.write_text(mhtml[:8_000_000], encoding="utf-8")
                    saved["mhtml"] = {"path": str(path), "bytes": min(len(mhtml), 8_000_000)}
            except Exception as e:
                saved["mhtml_error"] = str(e)
                self.logger.log("WARN", "mhtml_failed", url=page.get("url"), error=str(e)[:200])
        try:
            facts_path = _ensure_dir(self.live_dir / "pages") / f"{base}.json"
            facts_path.write_text(json.dumps({"ts": _ts(), "target_id": tid, "facts": facts}, indent=2),
                                  encoding="utf-8")
            saved["facts"] = {"path": str(facts_path)}
        except Exception:
            pass
        trigger_name = f"NAVIGATION_{(page.get('nav_kind') or 'navigated').upper()}"
        for key in ("dom_html", "mhtml"):
            if key in saved:
                self.logger.log("payload_saved", kind=key, url=page.get("url"),
                                path=saved[key]["path"], bytes=saved[key]["bytes"])
                self.logger.dump(trigger_name, saved[key]["path"], saved[key]["bytes"],
                                 artifact=key, url=page.get("url"))
        if "facts" in saved:
            self.logger.dump(trigger_name, saved["facts"]["path"], None,
                             artifact="facts", url=page.get("url"))
        return saved


def launch_chrome(port: int, target_url: str, instance_label: str, cfg: Dict[str, Any], run_dir: Path) -> Tuple[Optional[int], str, str]:
    binary, source = resolve_chrome_binary(cfg.get("chrome_binary"))
    if not binary:
        return None, "chrome_binary_not_found", source
    profile_dir = run_dir / "chrome_profile" / instance_label
    _ensure_dir(profile_dir)
    log_dir = _ensure_dir(run_dir / "logs")

    launch_mode = cfg.get("launch_mode", "project_cdp_browser")
    wsl2_safe = bool(cfg.get("wsl2_dbus_safe", True)) or launch_mode == "wsl2_dbus_safe"

    # Core flags aligned with project cdp_browser.py semantics
    cmd = [
        binary,
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={str(profile_dir)}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={cfg.get('window_size','1366,900')}",
    ]

    if wsl2_safe:
        # Project workaround (cdp_chrome_launcher_workaround.py) D-Bus/WSL2 remediation
        for f in WSL2_DBUS_FREE_FLAGS:
            if f == "--no-first-run" or f == "--no-default-browser-check":
                continue
            if f not in cmd:
                cmd.append(f)
    else:
        cmd += ["--disable-background-networking", "--disable-sync"]

    # instance label hints (harmless where unsupported)
    cmd.append(f"--class={instance_label}")

    if cfg.get("headed", True):
        cmd += ["--start-maximized", "--window-position=0,0"]
    else:
        if "--headless=new" not in cmd:
            cmd.append("--headless=new")
        if "--disable-gpu" not in cmd:
            cmd.append("--disable-gpu")

    if cfg.get("no_sandbox") or wsl2_safe:
        if "--no-sandbox" not in cmd:
            cmd.append("--no-sandbox")

    cmd.append(target_url)
    stdout_p = log_dir / "chrome.stdout.log"
    stderr_p = log_dir / "chrome.stderr.log"
    pid = popen_detached(cmd, stdout_p, stderr_p)
    return pid, binary, source


def start_stack(port: int, target_url: str, cfg: Dict[str, Any], run_dir: Path, logger: LogFanout,
                redis_info: Optional[Dict[str, Any]] = None,
                live_links_path: Optional[Path] = None,
                crawl_events_path: Optional[Path] = None) -> Dict[str, Any]:
    endpoint = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["CDP_BROWSER_URL"] = endpoint
    redis_info = redis_info or {}
    # Children must inherit the SAME (possibly authenticated) Redis endpoint the launcher
    # probed, otherwise a password-protected Redis is silently replaced by in-process state.
    if redis_info.get("url"):
        env["REDIS_URL"] = str(redis_info["url"])
    if isinstance(cfg.get("redis_url"), str) and cfg.get("redis_url"):
        env["REDIS_URL"] = str(cfg["redis_url"])
    layers: Dict[str, Any] = {}
    log_dir = _ensure_dir(run_dir / "logs")
    tailers: List[LogTailer] = layers.setdefault("_tailers", [])  # type: ignore[assignment]

    # MCP proof (real connect+status in one session) if available
    mcp_call = TOOLS_DIR / cfg["mcp_call"]
    if cfg.get("with_mcp_proof") and mcp_call.exists():
        logger.log("mcp_proof_start", endpoint=endpoint)
        seq = [{"tool": "cdp_connect", "args": {"browser_url": endpoint}}, {"tool": "cdp_status", "args": {}}]
        cmd = [sys.executable, str(mcp_call), "--quiet", "--sequence", json.dumps(seq), "--timeout", "60"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            out = json.loads(proc.stdout) if proc.stdout else {}
        except Exception as e:
            out = {"sequence_ok": False, "error": str(e)}
        (run_dir / "mcp_connect_status.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        results = (out.get("results") or []) if isinstance(out, dict) else []
        by = {r.get("tool"): r for r in results if isinstance(r, dict)}
        st = ((by.get("cdp_status") or {}).get("result") or {})
        if isinstance(st, dict): st = st.get("data", st)
        layers["mcp_proof"] = {
            "ok": bool((by.get("cdp_connect") or {}).get("ok")) and bool(isinstance(st, dict) and st.get("connected")),
            "raw": out,
        }
        logger.log("mcp_proof_done", endpoint=endpoint, ok=layers["mcp_proof"]["ok"], saved=str(run_dir / "mcp_connect_status.json"))
    else:
        layers["mcp_proof"] = {"ok": False, "skipped": True}

    # Phase 01 harness (full fleet-mcp access) if built
    if cfg.get("with_harness"):
        harness_dir = TOOLS_DIR / cfg["phase01_harness_dir"]
        dist = harness_dir / "dist" / "index.js"
        if dist.exists() and shutil.which("node"):
            cmd = ["node", str(dist)]
            pid = popen_detached(cmd, log_dir / "harness.stdout.log", log_dir / "harness.stderr.log", cwd=str(harness_dir), env=env)
            time.sleep(float(cfg.get("harness_settle_s", 3)))
            layers["phase01_harness_fleet_mcp"] = {"started": True, "pid": pid, "alive": pid_alive(pid), "cwd": str(harness_dir), "CDP_BROWSER_URL": endpoint, "cmd": cmd}
            logger.log("harness_started", pid=pid, alive=pid_alive(pid), endpoint=endpoint, log=str(log_dir / "harness.stdout.log"))
        else:
            layers["phase01_harness_fleet_mcp"] = {"started": True, "skipped": "dist/index.js or node missing", "expected": str(dist)}
            logger.log("harness_skipped", expected=str(dist))

    # Harvester engine (precondition-triggered, 118-tool catalog)
    if cfg.get("with_harvester"):
        script = TOOLS_DIR / cfg["harvester"]
        if script.exists():
            h_out = _ensure_dir(run_dir / "harvester_engine_output")
            cmd = [sys.executable, str(script), "--cdp-endpoint", endpoint, "--target-url", target_url, "--output-dir", str(h_out)]
            pid = popen_detached(cmd, log_dir / "harvester.stdout.log", log_dir / "harvester.stderr.log", env=env)
            tailers.append(LogTailer(log_dir / "harvester.stdout.log", logger, "harvester").start())
            time.sleep(float(cfg.get("harvest_settle_s", 10)))
            layers["harvester_engine"] = {"started": True, "pid": pid, "alive": pid_alive(pid), "output_dir": str(h_out), "cmd": cmd}
            logger.log("harvester_started", pid=pid, alive=pid_alive(pid), output=str(h_out))
        else:
            layers["harvester_engine"] = {"started": False, "skipped": "missing"}

    # Workflow engine (rule-driven auto-invoke chaining cdp_01-cdp_118)
    if cfg.get("with_workflow"):
        script = TOOLS_DIR / cfg["workflow"]
        if script.exists():
            w_out = _ensure_dir(run_dir / "workflow_engine_output")
            cmd = [sys.executable, str(script), "--cdp-endpoint", endpoint, "--output-dir", str(w_out)]
            pid = popen_detached(cmd, log_dir / "workflow.stdout.log", log_dir / "workflow.stderr.log", env=env)
            tailers.append(LogTailer(log_dir / "workflow.stdout.log", logger, "workflow").start())
            time.sleep(float(cfg.get("workflow_settle_s", 6)))
            layers["workflow_engine"] = {"started": True, "pid": pid, "alive": pid_alive(pid), "output_dir": str(w_out), "cmd": cmd}
            logger.log("workflow_started", pid=pid, alive=pid_alive(pid), output=str(w_out))
        else:
            layers["workflow_engine"] = {"started": False, "skipped": "missing"}

    # Forever crawler tether (precondition survey + trigger save/fire + Redis split)
    if cfg.get("with_forever_tether"):
        script = TOOLS_DIR / cfg["forever_tether"]
        if script.exists():
            t_out = _ensure_dir(run_dir / "forever_tether_output")
            cmd = [sys.executable, str(script), "--target-url", target_url, "--cdp-endpoint", endpoint,
                   "--profile", str(cfg.get("forever_profile", "DEFAULT_GOOGLE_TETHER")), "--output-dir", str(t_out),
                   "--engine", str(cfg.get("crawl_engine", "auto"))]
            if live_links_path is not None:
                # Crawl what the real browser discovers, not only the seed URL. The stop
                # marker keeps the ingest-fed crawl alive for the whole browsing session.
                cmd += ["--ingest-links-file", str(live_links_path),
                        "--ingest-stop-file", str(Path(live_links_path).parent / "session_end")]
            if crawl_events_path is not None:
                # Shared, append-only crawl event feed: the launcher tails it into the log
                # tab, so crawler navigation/triggers/tool runs appear live in the browser.
                cmd += ["--crawl-events-file", str(crawl_events_path)]
            if isinstance(cfg.get("redis_url"), str) and cfg.get("redis_url"):
                cmd += ["--redis-url", str(cfg["redis_url"])]
            if not cfg.get("tether_fire_tools", True):
                cmd += ["--no-fire"]
            pid = popen_detached(cmd, log_dir / "forever_tether.stdout.log", log_dir / "forever_tether.stderr.log", env=env)
            if crawl_events_path is not None:
                # The shared feed already carries supervisor AND worker records; tailing the
                # stdout log as well would print every crawler event twice.
                tailers.append(LogTailer(crawl_events_path, logger, "crawler").start())
            else:
                tailers.append(LogTailer(log_dir / "forever_tether.stdout.log", logger, "forever_tether").start())
            time.sleep(float(cfg.get("tether_settle_s", 3)))
            layers["forever_crawler_tether"] = {"started": True, "pid": pid, "alive": pid_alive(pid), "output_dir": str(t_out), "cmd": cmd}
            logger.log("forever_tether_started", pid=pid, alive=pid_alive(pid), profile=cfg.get("forever_profile"),
                       output=str(t_out), engine=cfg.get("crawl_engine"), ingest_links_file=str(live_links_path or ""))
        else:
            layers["forever_crawler_tether"] = {"started": False, "skipped": "missing"}

    # Implemented tool surfaces inventory (instant availability in this environment)
    dom = TOOLS_DIR / cfg["dom_bounty_mcp"]
    isolated = sorted([p.name for p in TOOLS_DIR.glob("cdp_10*_isolated_world_*.py")] + [p.name for p in TOOLS_DIR.glob("cdp_11*_isolated_world_*.py")])
    layers["implemented_tool_surfaces"] = {
        "cdp_tools_catalog": "cdp_01-cdp_118 (engines/workflow/harness/analyzers in project)",
        "dom_bounty_mcp": {"path": str(dom), "exists": dom.exists()},
        "isolated_world_tools_present": isolated,
        "phase01_harness_dir": str(TOOLS_DIR / cfg["phase01_harness_dir"]),
    }
    logger.log("tool_surfaces_inventory", dom_bounty_exists=dom.exists(), isolated_world_count=len(isolated))
    layers["_tailers"] = tailers  # kept for shutdown; not part of the serialized manifest
    return layers


def run_session(cfg: Dict[str, Any], port: int, chrome_pid: int, layers: Dict[str, Any],
                follower: Optional[BrowserFollower], logger: LogFanout, run_dir: Path,
                firer: Optional[NavigationToolFirer] = None) -> int:
    """Stay attached for the browsing session.

    The previous entrypoint returned immediately after init, which closed the log-tab
    WebSocket: the tab froze and no later navigation could ever appear in it. This loop
    keeps the log stream, the follower and health reporting alive until Ctrl-C (or
    --session-seconds), while Chrome and the detached components keep running.
    """
    stop = threading.Event()

    def _sig(*_a): stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _sig)
        except Exception:
            pass

    duration = float(cfg.get("session_seconds") or 0)
    started = time.time()
    last_health = 0.0
    logger.log("session_live", note="attached for the browsing session; Ctrl-C to stop (Chrome and equipped components keep running)")
    try:
        while not stop.is_set():
            now = time.time()
            if duration > 0 and now - started >= duration:
                break
            if now - last_health >= float(cfg.get("health_interval_s", 10)):
                last_health = now
                ver = None
                for _attempt in range(2):
                    try:
                        ver = http_get_json(f"http://127.0.0.1:{port}/json/version", 6.0)
                    except Exception:
                        ver = None
                    if ver:
                        break
                    time.sleep(0.5)
                pages = [t for t in list_targets(port, 6.0) if isinstance(t, dict) and t.get("type") == "page"]
                if not ver or not pages:
                    logger.log("WARN", "endpoint_unresponsive", endpoint=f"http://127.0.0.1:{port}",
                               chrome_alive=pid_alive(chrome_pid), version_ok=bool(ver),
                               page_count=len(pages),
                               note="Chrome DevTools HTTP slow/blocked (heavy page); CDP sessions kept")
                children = {}
                for name, layer in layers.items():
                    if name.startswith("_") or not isinstance(layer, dict):
                        continue
                    pid = layer.get("pid")
                    if pid:
                        children[name] = pid_alive(int(pid))
                logger.log("session_health", chrome_alive=pid_alive(chrome_pid), endpoint_ok=bool(ver),
                           page_count=len(pages),
                           pages=[{"title": p.get("title"), "url": p.get("url")} for p in pages][:8],
                           follower=follower.stats() if follower else {"enabled": False},
                           cdp_tools=firer.stats() if firer else {"enabled": False},
                           children=children)
            time.sleep(0.5)
    finally:
        summary = {
            "ts": _ts(), "port": port, "seconds_attached": round(time.time() - started, 1),
            "follower": follower.stats() if follower else {"enabled": False},
            "cdp_tool_firer": firer.stats() if firer else {"enabled": False},
            "chrome_alive": pid_alive(chrome_pid),
            "output_dir": str(run_dir),
        }
        try:
            (run_dir / "session_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        except Exception:
            pass
        try:
            (run_dir / "live" / "session_end").write_text(_ts(), encoding="utf-8")
        except Exception:
            pass
        if follower:
            follower.stop()
        if firer:
            firer.stop()
        for tailer in layers.get("_tailers") or []:
            try:
                tailer.stop()
            except Exception:
                pass
        logger.log("session_ended", **{k: v for k, v in summary.items() if k != "follower"},
                   navigations=(summary["follower"] or {}).get("navigations"))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Launch Nexaesir-labeled Chrome on a designated CDP debugging port, fully equipped (118 tools, fleet-mcp, phase 01, forever tether), with persistent logging to file and [PORT].log tab.")
    ap.add_argument("--port", type=int, required=True, help="Designated/open debugging port to launch and equip (e.g. 9222)")
    ap.add_argument("--target-url", default=CONFIGURATION_KEY["target_url"], help="Target URL (default: https://www.google.com/)")
    ap.add_argument("--output-dir", default=CONFIGURATION_KEY["output_dir"], help="Designated output directory root")
    ap.add_argument("--profile", choices=list(PROFILES.keys()), default="MAX_CAPACITY_EQUIPPED", help="Configuration profile (alternative)")
    ap.add_argument("--headless", action="store_true", help="Launch headless instance (log tab still created)")
    ap.add_argument("--headed", action="store_true", help="Force headed instance")
    ap.add_argument("--chrome-binary", default=None, help="Explicit Chrome/Chromium binary path (resolved via project cdp_browser discovery when omitted)")
    ap.add_argument("--launch-mode", choices=["project_cdp_browser", "wsl2_dbus_safe", "minimal"], default=None, help="Chrome launch flag mode (project-aligned)")
    ap.add_argument("--wsl2-dbus-safe", dest="wsl2_dbus_safe", action="store_true", help="Force WSL2/D-Bus remediation flags (project workaround)")
    ap.add_argument("--no-wsl2-dbus-safe", dest="wsl2_dbus_safe", action="store_false", help="Disable WSL2/D-Bus remediation flags")
    ap.set_defaults(wsl2_dbus_safe=None)
    ap.add_argument("--no-harness", action="store_true", help="Skip Phase 01 harness launch")
    ap.add_argument("--no-forever-tether", action="store_true", help="Skip forever crawler tether")
    ap.add_argument("--no-harvester", action="store_true", help="Skip harvest engine")
    ap.add_argument("--no-workflow", action="store_true", help="Skip workflow engine")
    ap.add_argument("--no-follow", action="store_true", help="Do not attach the browser follower (no navigation/DOM streaming)")
    ap.add_argument("--detach", action="store_true", help="Exit after init instead of staying attached (log tab streaming stops)")
    ap.add_argument("--session-seconds", type=float, default=None, help="Stop following after N seconds (default: until Ctrl-C)")
    ap.add_argument("--redis-url", default=None, help="Redis endpoint, e.g. redis://:PASSWORD@127.0.0.1:6379/0 (default: REDIS_URL env / .env)")
    ap.add_argument("--crawl-engine", choices=["auto", "cdp", "http"], default=None, help="Crawler link engine passed to the forever tether")
    ap.add_argument("--no-tether-fire", action="store_true", help="Do not let the tether fire harvest engines on triggers")
    ap.add_argument("--no-follow-tools", action="store_true", help="Do not fire CDP tools on each browser navigation")
    ap.add_argument("--follow-tools", default=None,
                    help="Comma-separated CDP tools fired per navigation (default: cdp_34_dom_snapshot_diffing)")
    ap.add_argument("--log-tab-format", choices=["text", "json"], default=None, help="Log tab rendering format")
    ap.add_argument("--demo", action="store_true", help="Print resolved config/plan and binary resolution only (no launch)")
    args = ap.parse_args(argv)

    cfg = dict(PROFILES.get(args.profile, CONFIGURATION_KEY))
    cfg["port"] = int(args.port)
    # A bare host (e.g. `cloud.browser-use.com`) is a search query to Chrome and an
    # unresolvable URL to the crawler: normalize the scheme once, up front.
    cfg["target_url"] = ensure_scheme(args.target_url)
    cfg["output_dir"] = args.output_dir
    if args.chrome_binary: cfg["chrome_binary"] = args.chrome_binary
    if args.launch_mode: cfg["launch_mode"] = args.launch_mode
    if args.wsl2_dbus_safe is not None: cfg["wsl2_dbus_safe"] = bool(args.wsl2_dbus_safe)
    if args.headless: cfg["headed"] = False
    if args.headed: cfg["headed"] = True
    if args.no_harness: cfg["with_harness"] = False
    if args.no_forever_tether: cfg["with_forever_tether"] = False
    if args.no_harvester: cfg["with_harvester"] = False
    if args.no_workflow: cfg["with_workflow"] = False
    if args.no_follow: cfg["follow_browser"] = False
    if args.detach: cfg["detach"] = True
    if args.session_seconds is not None: cfg["session_seconds"] = float(args.session_seconds)
    if args.crawl_engine: cfg["crawl_engine"] = args.crawl_engine
    if args.no_tether_fire: cfg["tether_fire_tools"] = False
    if args.no_follow_tools: cfg["follow_tools"] = []
    if args.follow_tools: cfg["follow_tools"] = [t.strip() for t in args.follow_tools.split(",") if t.strip()]
    if args.log_tab_format: cfg["log_tab_format"] = args.log_tab_format
    cfg["redis_url"] = resolve_redis_url(args.redis_url)

    port = cfg["port"]
    instance_label = cfg["instance_label_fmt"].format(port=port)
    log_tab_title = cfg["log_tab_title_fmt"].format(port=port)
    run_dir = _ensure_dir(Path(cfg["output_dir"]).expanduser() / f"{instance_label}_{START_TS}")
    log_dir = _ensure_dir(run_dir / "logs")
    logger = LogFanout(log_dir / "session.log", verbose=True,
                       tab_format=str(cfg.get("log_tab_format", "text")))

    resolved_binary, resolve_source = resolve_chrome_binary(cfg.get("chrome_binary"))
    redis_info = redis_probe(cfg["redis_url"], timeout=1.5)
    plan = {
        "instance_label": instance_label,
        "port": port,
        "cdp_endpoint": f"http://127.0.0.1:{port}",
        "target_url": cfg["target_url"],
        "log_tab_title": log_tab_title,
        "log_tab_behavior": "real-time verbose log streamed to second tab + saved to file and terminal",
        "output_dir": str(run_dir),
        "profile": args.profile,
        "launch_mode": cfg.get("launch_mode"),
        "wsl2_dbus_safe": bool(cfg.get("wsl2_dbus_safe", True)),
        "chrome_binary_resolution": {
            "note": "No Chrome binary in project directory; resolved via project implementation (cdp_browser.resolve_binary/candidates, CDP_BROWSER_BIN, extracted ~/.local/opt, system/which, WSL paths).",
            "resolved_binary": resolved_binary,
            "source": resolve_source,
        },
        "redis": {
            "status": redis_info["status"], "ok": redis_info["ok"],
            "host": redis_info["host"], "port": redis_info["port"], "db": redis_info["db"],
            "auth_present": redis_info["auth_present"], "hint": redis_info["hint"],
            "note": "password never logged; propagated to children as REDIS_URL",
        },
        "browsing_follow": {
            "enabled": bool(cfg.get("follow_browser")),
            "attaches": "every page target (Page/Runtime/Network/Log domains), streams navigation + DOM capture into the [PORT].log tab",
            "publishes": str(run_dir / cfg["live_links_file"]),
            "note": "newly browsed URLs are ingested by the forever crawler as queue items",
        },
        "components": {
            "118_cdp_tools": "precondition-triggered via harvest/workflow engines + analyzers/harness catalog (instant on precondition)",
            "phase01_cdp_fleet_mcp_full_access": cfg["with_harness"],
            "forever_crawler_tether": cfg["with_forever_tether"],
            "harvester_engine": cfg["with_harvester"],
            "workflow_engine": cfg["with_workflow"],
            "persistence": "entire browsing session (detached endpoint-bound processes + disk artifacts)",
        },
    }
    (run_dir / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")

    if args.demo:
        logger.log("demo_plan", **plan)
        logger.close()
        print(json.dumps({"demo": True, **plan}, indent=2))
        print(f"[done] outputs saved: {run_dir}")
        return 0

    logger.log("launch_start", **plan)
    if redis_info["ok"]:
        logger.log("redis_ready", status=redis_info["status"], host=redis_info["host"],
                   port=redis_info["port"], db=redis_info["db"], auth_present=redis_info["auth_present"])
    else:
        logger.log("WARN", "redis_not_ready", status=redis_info["status"], host=redis_info["host"],
                   port=redis_info["port"], auth_present=redis_info["auth_present"],
                   reply=redis_info["reply"], hint=redis_info["hint"])

    if not port_free(port):
        logger.log("error", reason="port_not_free", port=port, hint="choose an open/designated free debugging port or stop the process using it")
        (run_dir / "error.json").write_text(json.dumps({"error": "port_not_free", "port": port}, indent=2), encoding="utf-8")
        logger.close()
        print(json.dumps({"ok": False, "error": "port_not_free", "port": port, "run_dir": str(run_dir)}, indent=2))
        return 2

    chrome_pid, chrome_bin, chrome_source = launch_chrome(port, cfg["target_url"], instance_label, cfg, run_dir)
    if not chrome_pid:
        logger.log("error", reason=chrome_bin, resolve_source=chrome_source, port=port,
                   hint="No Chrome binary in project dir; install/extract Chrome or set CDP_BROWSER_BIN/--chrome-binary (project cdp_browser discovery searched extracted ~/.local/opt, system bins, WSL paths)")
        logger.close()
        print(json.dumps({"ok": False, "error": chrome_bin, "resolve_source": chrome_source, "run_dir": str(run_dir)}, indent=2))
        return 2
    logger.log("chrome_launched", pid=chrome_pid, binary=chrome_bin, resolve_source=chrome_source,
               instance_label=instance_label, port=port, launch_mode=cfg.get("launch_mode"),
               wsl2_dbus_safe=bool(cfg.get("wsl2_dbus_safe", True)),
               profile_dir=str(run_dir / "chrome_profile" / instance_label))

    ver = wait_for_endpoint(port, float(cfg.get("startup_timeout_s", 45)), float(cfg.get("endpoint_probe_interval_s", 0.5)))
    if not ver:
        logger.log("error", reason="cdp_endpoint_not_ready", port=port)
        logger.close()
        print(json.dumps({"ok": False, "error": "cdp_endpoint_not_ready", "port": port, "chrome_pid": chrome_pid, "run_dir": str(run_dir)}, indent=2))
        return 1
    logger.log("cdp_endpoint_ready", browser=ver.get("Browser"), ws=ver.get("webSocketDebuggerUrl"))

    # Open/ensure the [PORT].log tab and inject its container, then attach the batched streamer
    log_tab = render_log_tab(port)
    attached = bool(log_tab and log_tab.get("webSocketDebuggerUrl") and
                    logger.attach_tab(log_tab["webSocketDebuggerUrl"], port=port,
                                      target_id=log_tab.get("id")))
    if attached:
        logger.log("log_tab_attached", title=log_tab_title, target_id=log_tab.get("id"), url=log_tab.get("url"),
                   note="navigation/DOM/console events stream here")
    else:
        logger.log("WARN", "log_tab_attach_skipped", title=log_tab_title,
                   reason="target_not_found_or_no_ws", note="verbose logging continues in file/terminal")

    # Ensure the target tab is present/navigable (best effort)
    try:
        existing = [t for t in list_targets(port) if isinstance(t, dict) and t.get("type") == "page"
                    and str(t.get("url", "")) not in ("", "about:blank")
                    and str(t.get("id")) != str((log_tab or {}).get("id"))]
        if not existing:
            create_tab(port, cfg["target_url"])
    except Exception:
        pass

    # Follow the real browser: attach to every page target so navigation, console, network
    # and DOM activity are streamed to the log tab and published for the crawler.
    live_dir = _ensure_dir(run_dir / "live")
    live_links_path = run_dir / cfg["live_links_file"]
    crawl_events_path = live_dir / "crawl_events.jsonl"
    follower: Optional[BrowserFollower] = None
    firer: Optional[NavigationToolFirer] = None
    if cfg.get("follow_browser"):
        if create_connection is None:
            logger.log("WARN", "browser_follower_unavailable", reason="websocket-client not installed",
                       hint="pip install websocket-client to follow navigation into the log tab")
        else:
            follower = BrowserFollower(
                port, logger, live_dir,
                interval_s=float(cfg.get("follow_interval_s", 0.8)),
                extract_interval_s=float(cfg.get("extract_interval_s", 4.0)),
                skip_target_ids={str((log_tab or {}).get("id"))} if log_tab else set(),
                capture_snapshots=bool(cfg.get("capture_snapshots", True)),
                capture_mhtml=bool(cfg.get("capture_mhtml", True)),
            )
            # Tools must follow the navigation of the open browser: every captured
            # navigation is submitted to the firer, which runs cdp_connect + the
            # configured tools against that page and saves the result.
            follow_tools = [t for t in (cfg.get("follow_tools") or []) if str(t).strip()]
            follower.extract_timeout_s = float(cfg.get("dom_extract_timeout_s", 20.0))
            follower.max_dom_nodes = int(cfg.get("max_dom_nodes_for_archive", 20000))
            if follow_tools:
                firer = NavigationToolFirer(
                    endpoint=f"http://127.0.0.1:{port}", run_dir=run_dir, logger=logger,
                    tools=[str(t) for t in follow_tools],
                    min_interval_s=float(cfg.get("follow_tool_min_interval_s", 6.0)),
                    timeout_s=float(cfg.get("follow_tool_timeout_s", 90.0)),
                    max_runs=int(cfg.get("follow_tool_max_runs", 200)),
                    tool_args=cfg.get("follow_tool_args"),
                ).start()
                follower.on_navigation_capture = firer.submit
                logger.log("cdp_tool_firer_started", tools=firer.tools,
                           min_interval_s=firer.min_interval_s, max_runs=firer.max_runs,
                           note="fires on every navigation of the open browser; results saved under live/tool_runs/")
            # A recovered log tab can have a new target id: keep it out of the follower.
            logger.on_attach = lambda tid: follower.skip.add(str(tid))
            follower.start()
            logger.log("browser_follower_started", interval_s=cfg.get("follow_interval_s"),
                       skip_target_ids=sorted(follower.skip),
                       live_links=str(live_links_path), capture_mhtml=bool(cfg.get("capture_mhtml", True)),
                       follow_tools=[str(t) for t in (cfg.get("follow_tools") or [])])

    logger.log("stack_attach_start", endpoint=f"http://127.0.0.1:{port}", target_url=cfg["target_url"])
    layers = start_stack(port, cfg["target_url"], cfg, run_dir, logger,
                         redis_info=redis_info, live_links_path=live_links_path,
                         crawl_events_path=crawl_events_path)

    manifest = {
        "ok": True,
        "instance_label": instance_label,
        "port": port,
        "cdp_endpoint": f"http://127.0.0.1:{port}",
        "ws_browser": ver.get("webSocketDebuggerUrl"),
        "browser": ver.get("Browser"),
        "target_url": cfg["target_url"],
        "log_tab": {"title": log_tab_title, "target": log_tab},
        "chrome": {"pid": chrome_pid, "binary": chrome_bin, "resolve_source": chrome_source, "launch_mode": cfg.get("launch_mode"), "wsl2_dbus_safe": bool(cfg.get("wsl2_dbus_safe", True)), "profile_dir": str(run_dir / "chrome_profile" / instance_label)},
        "redis": {"status": redis_info["status"], "ok": redis_info["ok"], "host": redis_info["host"],
                  "port": redis_info["port"], "db": redis_info["db"],
                  "auth_present": redis_info["auth_present"], "hint": redis_info["hint"]},
        "browsing_follow": {
            "enabled": bool(follower),
            "live_dir": str(live_dir),
            "browse_links": str(live_links_path),
            "navigation_events": str(live_dir / "navigation_events.jsonl"),
            "current_page": str(live_dir / "current_page.json"),
            "stats": follower.stats() if follower else {"enabled": False},
        },
        "layers": {k: v for k, v in layers.items() if not k.startswith("_")},
        "output_dir": str(run_dir),
        "logs": {
            "session_log_file": str(log_dir / "session.log"),
            "chrome_stdout": str(log_dir / "chrome.stdout.log"),
            "chrome_stderr": str(log_dir / "chrome.stderr.log"),
            "log_tab_title": log_tab_title,
        },
        "persistence": "detached endpoint-bound components run for the browsing session; artifacts saved continuously under output_dir",
    }
    (run_dir / "launch_manifest.json").write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")
    (run_dir / "ACCESS_URL_ONLY.md").write_text(
        "# Nexaesir Full-Stack CDP Instance\n\n"
        f"- Instance: **{instance_label}**\n- Port: **{port}**\n- Endpoint: http://127.0.0.1:{port}\n"
        f"- Browser WS: {ver.get('webSocketDebuggerUrl')}\n- Browser: {ver.get('Browser')}\n"
        f"- Target URL: {cfg['target_url']}\n- Log tab: **{log_tab_title}** (real-time verbose) + file `logs/session.log`\n"
        f"- Output dir: {run_dir}\n- Persistence: equipped stack attached for entire browsing session\n\n"
        "## Layers\n" + "\n".join([f"- {k}: {v}" for k, v in layers.items() if not k.startswith("_")]) + "\n",
        encoding="utf-8",
    )

    logger.log("stack_ready", instance_label=instance_label, port=port, output_dir=str(run_dir), log_tab=log_tab_title,
               session_log=str(log_dir / "session.log"), manifest=str(run_dir / "launch_manifest.json"))
    logger.log("session_persistent", note="Chrome + equipped components remain running; logs stream to file/terminal/[PORT].log tab for the browsing session.")
    print(json.dumps(manifest, indent=2, default=str))
    print(f"[done] nexaesir instance ready: {instance_label} on :{port} | output: {run_dir} | session log: {log_dir/'session.log'} | tab: {log_tab_title}")

    if cfg.get("detach"):
        logger.log("detached", note="launcher exits now; the [PORT].log tab stops receiving lines (run without --detach to keep following)")
        try:
            (run_dir / "live" / "session_end").write_text(_ts(), encoding="utf-8")
        except Exception:
            pass
        logger.close()
        return 0

    rc = run_session(cfg, port, chrome_pid, layers, follower, logger, run_dir, firer)
    logger.close()
    return rc


# 5. DEMO / EMBEDDED BENCHMARK (non-destructive plan) and live run alternatives
# Demo (no launch): python3 cdp_nexaesir_full_stack.py --port 9333 --demo --target-url https://www.google.com/
# Live max-capacity (headed, all equipped): python3 cdp_nexaesir_full_stack.py --port 9333 --target-url https://www.google.com/ --profile MAX_CAPACITY_EQUIPPED
# Headless equipped: python3 cdp_nexaesir_full_stack.py --port 9334 --headless --target-url https://www.google.com/

if __name__ == "__main__":
    raise SystemExit(main())
