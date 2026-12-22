#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 1. VERBOSE NARRATIVE INTRODUCTION
#    Reusable deterministic launcher: "nexaesir full-stack CDP browser instance".
#    Problem: a single, one-command path to LAUNCH a Chrome instance on an open and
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
import html
import json
import os
import platform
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
from urllib.parse import quote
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
    "port": 9222,
    "target_url": "https://www.google.com/",
    "output_dir": str(HOME / "cdp_artifacts"),
    "log_name": "nexaesir_full_stack_log",
    "output_filename": "nexaesir_full_stack",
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
    "logging": {"verbose": True, "save_log": True},
}

# 4. ALTERNATIVE CONFIGURATIONS (fully implemented, selectable via --profile)
# ALTERNATIVE 1: MAX_CAPACITY_EQUIPPED (default) - project-canonical resolve/launch, all equipped, max crawler
ALT_MAX_CAPACITY_EQUIPPED = {
    **CONFIGURATION_KEY,
    "headed": True, "launch_mode": "project_cdp_browser", "wsl2_dbus_safe": True,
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


class CdpWs:
    """Minimal raw CDP WebSocket session (for log streaming / tab setup)."""
    def __init__(self, ws_url: str, timeout: float = 5.0):
        if create_connection is None:
            raise RuntimeError("websocket-client not installed")
        self.ws = create_connection(ws_url, timeout=timeout, enable_multithread=True)
        self._id = 0
        self._lock = threading.Lock()

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 10.0) -> dict:
        with self._lock:
            self._id += 1
            msg_id = self._id
            self.ws.settimeout(timeout)
            self.ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
            while True:
                raw = self.ws.recv()
                if not raw:
                    raise RuntimeError(f"{method}: socket closed")
                msg = json.loads(raw)
                if msg.get("id") != msg_id:
                    continue
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {}) or {}

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


class LogFanout:
    """Verbose logger: terminal + file + real-time [PORT].log tab."""
    def __init__(self, file_path: Path, verbose: bool = True):
        self.file_path = file_path
        self.verbose = verbose
        self._fh = open(file_path, "a", encoding="utf-8")
        self._lock = threading.Lock()
        self._tab: Optional[CdpWs] = None
        self._tab_ready = False

    def attach_tab(self, ws_url: str):
        try:
            self._tab = CdpWs(ws_url, timeout=5.0)
            self._tab.call("Runtime.enable", {}, timeout=5.0)
            self._tab.call("Page.enable", {}, timeout=5.0)
            # ensure log container exists
            init_js = r"""
(() => {
  if (!document.getElementById('logroot')) {
    document.body.style.margin='0'; document.body.style.background='#0b1020'; document.body.style.color='#d7e1ff';
    const h=document.createElement('div'); h.id='hdr'; h.style.cssText='position:sticky;top:0;background:#111833;padding:8px 12px;font:600 13px monospace;border-bottom:1px solid #334';
    h.textContent=document.title+' — real-time verbose log'; document.body.appendChild(h);
    const p=document.createElement('pre'); p.id='logroot'; p.style.cssText='margin:0;padding:10px 12px;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,monospace;'; document.body.appendChild(p);
  }
  return true;
})()
"""
            self._tab.call("Runtime.evaluate", {"expression": init_js, "returnByValue": True}, timeout=5.0)
            self._tab_ready = True
        except Exception:
            self._tab_ready = False
            self._tab = None

    def _append_tab(self, line: str):
        if not (self._tab_ready and self._tab):
            return
        try:
            js = (
                "(() => { const r=document.getElementById('logroot'); if(!r) return false; "
                "const d=document.createElement('div'); d.textContent=" + json.dumps(line) + "; "
                "r.appendChild(d); window.scrollTo(0, document.body.scrollHeight); return true; })()"
            )
            self._tab.call("Runtime.evaluate", {"expression": js, "returnByValue": True}, timeout=5.0)
        except Exception:
            # best-effort; keep file/terminal logging
            self._tab_ready = False

    def log(self, msg: str, **fields: Any):
        rec = {"ts": _ts(), "msg": msg, **fields}
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            if self.verbose:
                print(line, flush=True)
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except Exception:
                pass
            self._append_tab(line)

    def close(self):
        try:
            self._fh.close()
        except Exception:
            pass
        if self._tab:
            self._tab.close()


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


def list_targets(port: int) -> List[dict]:
    data = http_get_json(f"http://127.0.0.1:{port}/json/list", 2.0)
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


def build_log_tab_html(port: int) -> str:
    title = f"{port}.log"
    body = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title>"
        "<style>body{margin:0;background:#0b1020;color:#d7e1ff}#hdr{position:sticky;top:0;background:#111833;"
        "padding:8px 12px;font:600 13px ui-monospace,monospace;border-bottom:1px solid #334}"
        "#logroot{margin:0;padding:10px 12px;white-space:pre-wrap;word-break:break-word;"
        "font:12px/1.45 ui-monospace,monospace}</style></head><body>"
        f"<div id='hdr'>{html.escape(title)} — real-time verbose log (nexaesir_{port})</div>"
        "<pre id='logroot'></pre></body></html>"
    )
    return "data:text/html;charset=utf-8," + quote(body)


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


def start_stack(port: int, target_url: str, cfg: Dict[str, Any], run_dir: Path, logger: LogFanout) -> Dict[str, Any]:
    endpoint = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["CDP_BROWSER_URL"] = endpoint
    layers: Dict[str, Any] = {}
    log_dir = _ensure_dir(run_dir / "logs")

    # MCP proof (real connect+status in one session) if available
    mcp_call = TOOLS_DIR / cfg["mcp_call"]
    if cfg.get("with_mcp_proof") and mcp_call.exists():
        logger.log("mcp_proof_start", endpoint=endpoint)
        seq = [{"tool": "cdp_connect", "args": {"browser_url": endpoint}}, {"tool": "cdp_status", "args": {}}]
        cmd = [sys.executable, str(mcp_call), "--quiet", "--sequence", json.dumps(seq), "--timeout", "60"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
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
            layers["phase01_harness_fleet_mcp"] = {"started": False, "skipped": "dist/index.js or node missing", "expected": str(dist)}
            logger.log("harness_skipped", expected=str(dist))

    # Harvester engine (precondition-triggered, 118-tool catalog)
    if cfg.get("with_harvester"):
        script = TOOLS_DIR / cfg["harvester"]
        if script.exists():
            h_out = _ensure_dir(run_dir / "harvester_engine_output")
            cmd = [sys.executable, str(script), "--cdp-endpoint", endpoint, "--target-url", target_url, "--output-dir", str(h_out)]
            pid = popen_detached(cmd, log_dir / "harvester.stdout.log", log_dir / "harvester.stderr.log", env=env)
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
                   "--profile", str(cfg.get("forever_profile", "DEFAULT_GOOGLE_TETHER")), "--output-dir", str(t_out)]
            pid = popen_detached(cmd, log_dir / "forever_tether.stdout.log", log_dir / "forever_tether.stderr.log", env=env)
            time.sleep(float(cfg.get("tether_settle_s", 3)))
            layers["forever_crawler_tether"] = {"started": True, "pid": pid, "alive": pid_alive(pid), "output_dir": str(t_out), "cmd": cmd}
            logger.log("forever_tether_started", pid=pid, alive=pid_alive(pid), profile=cfg.get("forever_profile"), output=str(t_out))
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
    return layers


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
    ap.add_argument("--demo", action="store_true", help="Print resolved config/plan and binary resolution only (no launch)")
    args = ap.parse_args(argv)

    cfg = dict(PROFILES.get(args.profile, CONFIGURATION_KEY))
    cfg["port"] = int(args.port)
    cfg["target_url"] = args.target_url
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

    port = cfg["port"]
    instance_label = cfg["instance_label_fmt"].format(port=port)
    log_tab_title = cfg["log_tab_title_fmt"].format(port=port)
    run_dir = _ensure_dir(Path(cfg["output_dir"]).expanduser() / f"{instance_label}_{START_TS}")
    log_dir = _ensure_dir(run_dir / "logs")
    logger = LogFanout(log_dir / "session.log", verbose=True)

    resolved_binary, resolve_source = resolve_chrome_binary(cfg.get("chrome_binary"))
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

    # Open/ensure [PORT].log tab and attach streaming
    log_tab = create_tab(port, build_log_tab_html(port)) or find_target_by_title(port, log_tab_title)
    # allow it to appear
    time.sleep(0.6)
    if not log_tab or str(log_tab.get("title", "")) != log_tab_title:
        log_tab = find_target_by_title(port, log_tab_title) or log_tab
    if log_tab and log_tab.get("webSocketDebuggerUrl"):
        logger.attach_tab(log_tab["webSocketDebuggerUrl"])
        logger.log("log_tab_attached", title=log_tab_title, target_id=log_tab.get("id"), url=log_tab.get("url"))
    else:
        logger.log("log_tab_attach_skipped", title=log_tab_title, reason="target_not_found_or_no_ws", note="verbose logging continues in file/terminal")

    # Ensure target tab is present/navigable (best effort)
    # (initial target_url was passed to chrome; create another if needed)
    try:
        existing = [t for t in list_targets(port) if isinstance(t, dict) and t.get("type") == "page" and str(t.get("url","")) not in ("", "about:blank")]
        if not existing:
            create_tab(port, cfg["target_url"])
    except Exception:
        pass

    logger.log("stack_attach_start", endpoint=f"http://127.0.0.1:{port}", target_url=cfg["target_url"])
    layers = start_stack(port, cfg["target_url"], cfg, run_dir, logger)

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
        "layers": layers,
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
        "## Layers\n" + "\n".join([f"- {k}: {v}" for k, v in layers.items()]) + "\n",
        encoding="utf-8",
    )

    logger.log("stack_ready", instance_label=instance_label, port=port, output_dir=str(run_dir), log_tab=log_tab_title,
               session_log=str(log_dir / "session.log"), manifest=str(run_dir / "launch_manifest.json"))
    logger.log("session_persistent", note="Chrome + equipped components remain running; logs stream to file/terminal/[PORT].log tab for the browsing session.")
    logger.close()
    print(json.dumps(manifest, indent=2, default=str))
    print(f"[done] nexaesir instance ready: {instance_label} on :{port} | output: {run_dir} | session log: {log_dir/'session.log'} | tab: {log_tab_title}")
    return 0


# 5. DEMO / EMBEDDED BENCHMARK (non-destructive plan) and live run alternatives
# Demo (no launch): python3 cdp_nexaesir_full_stack.py --port 9333 --demo --target-url https://www.google.com/
# Live max-capacity (headed, all equipped): python3 cdp_nexaesir_full_stack.py --port 9333 --target-url https://www.google.com/ --profile MAX_CAPACITY_EQUIPPED
# Headless equipped: python3 cdp_nexaesir_full_stack.py --port 9334 --headless --target-url https://www.google.com/

if __name__ == "__main__":
    raise SystemExit(main())
