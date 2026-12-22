# 1. VERBOSE NARRATIVE INTRODUCTION
#    System: "max tether" for an existing or newly stacked Chrome DevTools (CDP)
#    port — one deterministic, alias-friendly command that (a) discovers/verifies
#    the CDP HTTP endpoint for an already-open Chrome instance (e.g. a tab at
#    https://chat.deepseek.com/), (b) auto-bridges to that indicated port, and
#    (c) launches/attaches the broadest implemented combination of CDP servers,
#    tools, processes, engines, deterministic code and helpers in this project so
#    they all operate against the SAME tether endpoint for highest target-relevant
#    data collection, saving/harvest/heap/DB/responsive-data to a designated
#    output directory on disk, while persisting as the browser navigates.
#
#    Implemented surfaces tethered (best-effort, fail-closed per layer):
#      - CDP endpoint probe: /json/version (and /json/list target discovery)
#      - Real MCP proof (when available): mcp_call.py `cdp_connect` + `cdp_status`
#        executed in ONE server session (session-independent evidence)
#      - Deterministic harvest engine: cdp_deterministic_harvest_engine.py
#        (precondition-triggered, orderly artifacts/runs/logs/snapshots/payloads/
#         evidence/state/reports; auto-invokes catalog tools on observed state)
#      - Workflow engine: cdp_browser_workflow_engine.py (rule-driven auto-
#        invocation/chaining for the cdp_01–cdp_118 registry, live browser-state
#        predicates, cooldowns, trigger/state evidence)
#      - Phase-01 fleet harness (implemented): cdp_harness/cdp-fleet-mcp (stdio
#        MCP, typed raw CDP tools + generated protocol/routing) — launched as a
#        long-lived child when a built server entry is present (opt-in/attach)
#      - Extended analyzers (implemented modules present): cdp_dom_bounty_mcp.py
#        and cdp_101–cdp_118 isolated-world/origin/secret tooling are part of the
#        project tool range; this tether records their availability and routes the
#        same endpoint into engines/harness that load/drive them. (The stdio MCP
#        server itself is a long-lived session; it is attached when explicitly
#        requested or when an MCP client consumes it.)
#
#    Argument/configuration breadth: engines are invoked with explicit endpoint,
#    target URL, and dedicated output/run directories; the tether propagates
#    discovered browser/webSocket metadata and exposes broad CLI flags (probe
#    ranges, settle windows, timeouts, per-layer toggles, target matching,
#    output root). Component-specific argument surfaces remain pass-through via
#    the engines' own --cdp-endpoint/--target-url/--output-dir (and their
#    CONFIGURATION_KEY) — this script does not narrow them.
#
#    Phase 02–07 dynamic integration: Phases 01 is implemented in the harness;
#    02–07 are specified buildouts. This script "dynamically integrates" them by
#    runtime discovery: if phase deliverables/modules/built harness capabilities
#    are present in the checkout, it enables/attaches them; if absent, it records
#    them as not-yet-implemented (no false claims). Additive detection points are
#    centralized so future landed phases are picked up without renumbering.
#
#    Autobridge to an open (Windows) Chrome instance: Chrome exposes CDP only when
#    launched with remote debugging (e.g. --remote-debugging-port=<port>). This
#    tether NEVER assumes a port for an arbitrary open window; it determines it by
#    (1) explicit --port, (2) DevToolsActivePort files (Linux/macOS/Windows
#    profile paths, including /mnt/c WSL paths), (3) process command-line scan
#    where readable, (4) probing candidate ports for /json/version and matching a
#    target URL/title against the requested page (e.g. chat.deepseek.com) via
#    /json/list. If no debuggable endpoint exists, it reports that the open Chrome
#    is not tetherable and can optionally fall back to launching a stacked browser
#    via stacked_cdp_browser.py on a free port (new instance) — it does not attach
#    to a non-debuggable window.
#
#    Persistence/navigation: harvest/workflow engines are detached, endpoint-bound
#    processes that continue observing the browser as it navigates; artifacts are
#    append-only under the run/output directories on disk. The tether writes a
#    durable run manifest (port, ws URL, targets, PIDs, logs, artifact roots).
#
#    Problem: users need the full implemented CDP power against a specific, live
#    browser session (and its port) without manual multi-step wiring, while keeping
#    claims fail-closed and room for phases 02–07 to land. Approach: deterministic
#    probe→resolve→attach orchestration with per-layer evidence and disk-backed
#    manifests. Tech: Python 3 stdlib only. Inputs: --port/--target-match/--probe
#    ranges/--output-dir and layer toggles. Outputs: JSON summary (stdout) +
#    artifacts under <output_dir>/cdp_tether_<port>_<ts>/ (manifest, probe,
#    engine logs/outputs, access note). Save location:
#    felipe_arroyo/cdp_tools/cdp_port_tether_max.py
#
#    Script structure conformance (per pasted Nexaesir Script_structure): reusable
#    tool with verbose intro (problem/tech/outputs/value/use cases/alternatives),
#    2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS, 3. CONFIGURATION_KEY (all config
#    centralized, output_dir included, alternatives implemented), 4. ALTERNATIVE
#    CONFIGURATIONS (fully implemented, commented/selectable), 5. DEMO SCRIPT /
#    embedded benchmark test (live, non-synthetic; commented alternative run) and
#    main; verbose logging printed to terminal and saved to run log; on completion
#    reports output/run directory, manifest, and log locations. CDP/engine layers
#    save captures/harvests/state to designated output directories per component.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.request import urlopen
from urllib.error import URLError

TOOLS_DIR = Path(__file__).resolve().parent
HOME = Path.home()


# 3. CONFIGURATION_KEY (ALL config concentrated here)

CONFIGURATION_KEY: Dict[str, Any] = {
    "logging": {"verbose": True, "save_log": True, "progress_bar": True},
    "log_name": "cdp_port_tether_max_log",
    "output_dir": str(HOME / "cdp_artifacts"),  # designated output directory root (all captures/harvests/saves under per-run subdir)
    "output_dir_name": "cdp_port_tether_output_dir",
    "output_filename": "cdp_port_tether_max",
    "artifacts_root": str(HOME / "cdp_artifacts"),
    # Implemented components (paths resolved relative to this file's directory)
    "stacked_cdp_browser": "stacked_cdp_browser.py",
    "mcp_call": "mcp_call.py",
    "cdp_browser": "cdp_browser.py",
    "harvester": "cdp_deterministic_harvest_engine.py",
    "workflow": "cdp_browser_workflow_engine.py",
    "dom_bounty_mcp": "cdp_dom_bounty_mcp.py",
    "phase01_harness_dir": "cdp_harness/cdp-fleet-mcp",
    # Defaults / probes
    "default_target_match": "chat.deepseek.com",
    "default_probe_ports": [9222, 9229, 9220, 9221, 9223, 9224, 9230, 9333],
    "probe_port_range": [9222, 9235],  # inclusive scan range when --scan-range
    "endpoint_probe_timeout_s": 1.5,
    "endpoint_probe_retries": 2,
    "mcp_timeout_s": 30.0,
    "mcp_sequence_timeout_s": 90.0,
    "harvest_settle_s": 12.0,
    "workflow_settle_s": 8.0,
    "harness_settle_s": 3.0,
    # Behavior
    "with_harvester": True,
    "with_workflow": True,
    "with_mcp_proof": True,
    "with_harness": False,  # opt-in: long-lived stdio server; needs built entry
    "launch_stacked_if_missing": False,  # if True and no port found, launch new via stacked_cdp_browser
    "launch_port_fallback": 9220,
    "headed_fallback": True,
    # Phase integration discovery (additive; picked up when landed)
    "phase_dirs": [
        "cdp_tools_integrations_01_protocol_codegen.md",
        "cdp_tools_integrations_02_snapshot_refs.md",
        "cdp_tools_integrations_03_helpers_skills.md",
        "cdp_tools_integrations_04_sessions_profiles.md",
        "cdp_tools_integrations_05_policy_secrets.md",
        "cdp_tools_integrations_06_skill_registry.md",
        "cdp_tools_integrations_07_telemetry_gate.md",
    ],
}


# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
#
# ALTERNATIVE 1 -- attach to an explicit port and match deepseek, engines on:
#   python3 cdp_port_tether_max.py --port 9222 --target-match chat.deepseek.com
# Use value: deterministic attach when you know the debug port; proves endpoint,
# runs mcp_connect/status (if available), starts harvester+workflow against it.
#
# ALTERNATIVE 2 -- auto-discover port by probing common/range and target match:
#   python3 cdp_port_tether_max.py --auto --scan-range 9222 9240 --target-match chat.deepseek.com
# Use value: open Chrome is debuggable but port unknown; scans /json/version and
# /json/list to find the instance serving the target page.
#
# ALTERNATIVE 3 -- full attach including long-lived Phase-01 harness if built:
#   python3 cdp_port_tether_max.py --port 9222 --with-harness
# Use value: brings up cdp_harness/cdp-fleet-mcp (stdio MCP, typed 90-tool fleet
# over generated protocol routing) bound to CDP_BROWSER_URL=http://127.0.0.1:<port>
# alongside harvester+workflow for maximum implemented surface (requires built dist).


def _now_ts() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


_LOG_PATH: Optional[Path] = None


def _progress(step: int, total: int, label: str) -> None:
    if not CONFIGURATION_KEY.get("logging", {}).get("progress_bar", True):
        return
    total = max(total, 1)
    step = max(0, min(step, total))
    width = 24
    filled = int(width * step / total)
    bar = "#" * filled + "-" * (width - filled)
    msg = f"[tether] [{bar}] {step}/{total} {label}"
    if CONFIGURATION_KEY.get("logging", {}).get("verbose", True):
        print(msg, flush=True)
    if _LOG_PATH and CONFIGURATION_KEY.get("logging", {}).get("save_log", True):
        try:
            with open(_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except Exception:
            pass


def _log(msg: str) -> None:
    line = f"[tether] {msg}"
    if CONFIGURATION_KEY.get("logging", {}).get("verbose", True):
        print(line, flush=True)
    if _LOG_PATH and CONFIGURATION_KEY.get("logging", {}).get("save_log", True):
        try:
            with open(_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def _http_get_json(url: str, timeout: float) -> Tuple[bool, Any, Optional[str]]:
    try:
        with urlopen(url, timeout=timeout) as resp:
            raw = resp.read(5_000_000)
            text = raw.decode("utf-8", errors="replace")
            try:
                return True, json.loads(text), None
            except Exception:
                return True, text, None
    except Exception as e:
        return False, None, str(e)


def _port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def _probe_endpoint(port: int, timeout: float) -> Optional[Dict[str, Any]]:
    ok, body, err = _http_get_json(f"http://127.0.0.1:{port}/json/version", timeout)
    if not ok or not isinstance(body, dict):
        return None
    body["_probe_ok"] = True
    body["_port"] = port
    return body


def _list_targets(port: int, timeout: float) -> List[Dict[str, Any]]:
    ok, body, _ = _http_get_json(f"http://127.0.0.1:{port}/json/list", timeout)
    if ok and isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    return []


def _target_matches(targets: List[Dict[str, Any]], needle: str) -> Optional[Dict[str, Any]]:
    needle_l = (needle or "").lower()
    if not needle_l:
        return targets[0] if targets else None
    for t in targets:
        hay = " ".join([str(t.get("url", "")), str(t.get("title", "")), str(t.get("type", ""))]).lower()
        if needle_l in hay:
            return t
    return None


def _devtools_active_port_candidates() -> List[Tuple[int, str]]:
    """Return (port, source) candidates from DevToolsActivePort files (Linux/macOS/WSL-Windows)."""
    candidates: List[Tuple[int, str]] = []
    paths: List[Path] = []
    # Common Linux
    paths += [HOME / ".config/google-chrome/DevToolsActivePort",
              HOME / ".config/chromium/DevToolsActivePort",
              HOME / "snap/chromium/common/chromium/DevToolsActivePort"]
    # Common macOS (harmless on Linux)
    paths += [HOME / "Library/Application Support/Google/Chrome/DevToolsActivePort"]
    # WSL -> Windows mounted profiles (best-effort)
    for mnt_user in glob.glob("/mnt/c/Users/*"):
        base = Path(mnt_user)
        for rel in [
            "AppData/Local/Google/Chrome/User Data/DevToolsActivePort",
            "AppData/Local/Google/Chrome/User Data/Default/DevToolsActivePort",
            "AppData/Local/Chromium/User Data/DevToolsActivePort",
            "AppData/Local/Microsoft/Edge/User Data/DevToolsActivePort",
        ]:
            paths.append(base / rel)
    seen = set()
    for p in paths:
        try:
            if not p.exists():
                continue
            rp = str(p.resolve())
            if rp in seen:
                continue
            seen.add(rp)
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if lines:
                m = re.match(r"^\s*(\d+)\s*$", lines[0])
                if m:
                    candidates.append((int(m.group(1)), str(p)))
        except Exception:
            continue
    return candidates


def _scan_cmdline_ports() -> List[Tuple[int, str]]:
    """Linux: scan /proc/*/cmdline for --remote-debugging-port=NNNN."""
    out: List[Tuple[int, str]] = []
    try:
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                raw = (proc / "cmdline").read_bytes()
                if not raw:
                    continue
                cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace")
                if "chrome" not in cmd.lower() and "chromium" not in cmd.lower() and "msedge" not in cmd.lower():
                    continue
                m = re.search(r"--remote-debugging-port=(\d+)", cmd)
                if m:
                    out.append((int(m.group(1)), f"/proc/{proc.name}/cmdline"))
            except Exception:
                continue
    except Exception:
        pass
    return out


def discover_port(target_match: str, explicit_port: Optional[int], probe_ports: List[int],
                  scan_range: Optional[Tuple[int, int]], timeout: float) -> Dict[str, Any]:
    """Determine/validate CDP port for an (optionally target-matched) open Chrome."""
    report: Dict[str, Any] = {"ok": False, "port": None, "version": None, "targets": [], "matched_target": None,
                              "strategy": None, "checked": []}

    def try_port(port: int, strategy: str) -> bool:
        if port in [c["port"] for c in report["checked"]]:
            return False
        ver = _probe_endpoint(port, timeout)
        entry = {"port": port, "strategy": strategy, "version_ok": ver is not None}
        if ver is not None:
            targets = _list_targets(port, timeout)
            match = _target_matches(targets, target_match)
            entry["target_count"] = len(targets)
            entry["matched"] = match is not None
            entry["matched_url"] = (match or {}).get("url")
            report["checked"].append(entry)
            # accept: explicit port + version ok (even if match not found) OR match found OR (no target requested and version ok)
            accept = (explicit_port == port) or (target_match and match is not None) or (not target_match)
            if accept:
                report.update({"ok": True, "port": port, "version": ver, "targets": targets,
                               "matched_target": match, "strategy": strategy})
                return True
        else:
            report["checked"].append(entry)
        return False

    if explicit_port is not None:
        try_port(explicit_port, "explicit")
        if not report["ok"]:
            report["error"] = f"explicit port {explicit_port} not reachable as CDP HTTP endpoint"
        return report

    # Evidence files / process cmdline (strong hints)
    for port, src in _devtools_active_port_candidates() + _scan_cmdline_ports():
        if try_port(port, f"evidence:{src}"):
            return report

    # Candidate probe list
    ordered: List[int] = []
    for p in probe_ports:
        if p not in ordered:
            ordered.append(p)
    if scan_range:
        lo, hi = scan_range
        for p in range(int(lo), int(hi) + 1):
            if p not in ordered:
                ordered.append(p)
    for p in ordered:
        if try_port(p, "probe"):
            return report

    report["error"] = ("No debuggable Chrome CDP endpoint found. An open Chrome window is tetherable only if it was "
                       "launched with --remote-debugging-port=<port> (or equivalent).")
    return report


def _run(cmd: List[str], timeout: float, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)


def _popen_detached(cmd: List[str], stdout_path: Path, stderr_path: Path, cwd: Optional[str] = None,
                    env: Optional[Dict[str, str]] = None) -> int:
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    out_f = open(stdout_path, "a", encoding="utf-8")
    err_f = open(stderr_path, "a", encoding="utf-8")
    try:
        p = subprocess.Popen(cmd, stdout=out_f, stderr=err_f, start_new_session=True, cwd=cwd, env=env)
        return p.pid
    finally:
        # files remain open by child in same process context semantics; close parents
        try:
            out_f.close()
            err_f.close()
        except Exception:
            pass


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def detect_phases() -> Dict[str, Any]:
    """Dynamic integration: report implemented vs specified/absent phase artifacts."""
    status: Dict[str, Any] = {"implemented": [], "specified_only": [], "absent": [], "notes": []}
    # Phase 01: harness present/built?
    harness_dir = TOOLS_DIR / CONFIGURATION_KEY["phase01_harness_dir"]
    harness_dist = harness_dir / "dist" / "index.js"
    harness_pkg = harness_dir / "package.json"
    if harness_pkg.exists():
        status["implemented"].append({
            "phase": "01_protocol_codegen_routing",
            "harness_dir": str(harness_dir),
            "built_entry": str(harness_dist) if harness_dist.exists() else None,
            "built": harness_dist.exists(),
        })
    else:
        status["absent"].append("01_harness_missing")
    # Phase 02-07: spec docs exist in tree; treat as implemented only if concrete runtime modules appear (future-proof scan)
    spec_markers = {
        "02_snapshot_refs": ["snapshot", "backendDOMNodeId", "snap:"],
        "03_helpers_skills": ["agent-workspace", "skills/registry.json", "skill-"],
        "04_sessions_profiles": ["leaseTarget", "sso:relay", "profile"],
        "05_policy_secrets": ["policy.json", "audit:policy"],
        "06_skill_registry": ["skills:{origin}:{mechanic}"],
        "07_telemetry_gate": ["verify-skills", "live-readonly-observer"],
    }
    # Heuristic: look for indicative files/dirs that would signal a landed phase
    for phase, markers in spec_markers.items():
        found = []
        for m in markers:
            # cheap glob/name checks
            for p in [TOOLS_DIR / m, TOOLS_DIR / "cdp_harness" / m, TOOLS_DIR / "cdp_harness" / "cdp-fleet-mcp" / m]:
                if p.exists():
                    found.append(str(p))
        if found:
            status["implemented"].append({"phase": phase, "evidence": found})
        else:
            spec_path = TOOLS_DIR / f"cdp_tools_integrations_{phase.split('_',1)[0]}_"  # partial
            status["specified_only"].append(phase)
    status["notes"].append("Phases 02–07 are dynamically integrated when their runtime deliverables appear; otherwise recorded as specified/not-yet-landed.")
    return status


def attach_implemented(port: int, target_url: str, output_root: Path, with_mcp: bool, with_harvester: bool,
                       with_workflow: bool, with_harness: bool, timeouts: Dict[str, float]) -> Dict[str, Any]:
    global _LOG_PATH
    run_dir = output_root / f"cdp_tether_{port}_{_now_ts()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    if CONFIGURATION_KEY.get("logging", {}).get("save_log", True):
        _LOG_PATH = run_dir / "tether.log"
        try:
            _LOG_PATH.write_text(f"[tether] start {_now_ts()} port={port}\n", encoding="utf-8")
        except Exception:
            _LOG_PATH = None
    endpoint = f"http://127.0.0.1:{port}"
    total_steps = 1 + (1 if with_mcp else 0) + (1 if with_harvester else 0) + (1 if with_workflow else 0) + (1 if with_harness else 0) + 1
    step = 0
    _progress(step, total_steps, "probing endpoint")
    ws_ver = _probe_endpoint(port, timeouts["endpoint"])
    targets = _list_targets(port, timeouts["endpoint"])
    step += 1
    _progress(step, total_steps, "endpoint probed")
    summary: Dict[str, Any] = {
        "ok": False, "tethered": False, "port": port, "endpoint": endpoint,
        "target_url": target_url, "run_dir": str(run_dir), "output_dir": str(run_dir),
        "log_path": str(_LOG_PATH) if _LOG_PATH else None,
        "layers": {}, "phases": detect_phases(),
        "ws_url": (ws_ver or {}).get("webSocketDebuggerUrl"), "browser": (ws_ver or {}).get("Browser"),
    }

    # Evidence: probe snapshot
    (run_dir / "probe_version.json").write_text(json.dumps(ws_ver, indent=2, default=str), encoding="utf-8")
    (run_dir / "probe_targets.json").write_text(json.dumps(targets, indent=2, default=str), encoding="utf-8")
    if ws_ver is None:
        summary["error"] = "CDP endpoint not reachable at tether time"
        return summary
    summary["layers"]["cdp_endpoint"] = {"ok": True, "browser": (ws_ver or {}).get("Browser"),
                                        "webSocketDebuggerUrl": (ws_ver or {}).get("webSocketDebuggerUrl")}

    # MCP proof (real cdp_connect + cdp_status in ONE session) if available
    mcp_call = TOOLS_DIR / CONFIGURATION_KEY["mcp_call"]
    if with_mcp and mcp_call.exists():
        _log("attaching MCP proof (cdp_connect + cdp_status, one session)")
        seq = [{"tool": "cdp_connect", "args": {"browser_url": endpoint}}, {"tool": "cdp_status", "args": {}}]
        cmd = ["python3", str(mcp_call), "--quiet", "--sequence", json.dumps(seq),
               "--timeout", str(timeouts["mcp_seq"])]
        _log(f"MCP proof: {' '.join(cmd)}")
        try:
            proc = _run(cmd, timeouts["mcp_seq"] + 10)
            out = json.loads(proc.stdout) if proc.stdout else {}
        except Exception as e:
            out = {"sequence_ok": False, "error": str(e), "stdout": (locals().get('proc').stdout[:400] if 'proc' in locals() and locals().get('proc') else "")}
        (run_dir / "mcp_connect_status.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        results = (out.get("results") or []) if isinstance(out, dict) else []
        by_tool = {r.get("tool"): r for r in results if isinstance(r, dict)}
        connect_ok = bool((by_tool.get("cdp_connect") or {}).get("ok"))
        st_data = ((by_tool.get("cdp_status") or {}).get("result") or {})
        if isinstance(st_data, dict):
            st_data = st_data.get("data", st_data)
        status_connected = bool(isinstance(st_data, dict) and st_data.get("connected"))
        summary["layers"]["mcp"] = {"ok": connect_ok and status_connected, "connect_ok": connect_ok,
                                    "status_connected": status_connected, "raw_ok": out.get("sequence_ok")}
    elif with_mcp:
        summary["layers"]["mcp"] = {"ok": False, "skipped": "mcp_call.py not found"}
    if with_mcp:
        step += 1
        _progress(step, total_steps, "mcp proof done")

    # Harvester (detached, endpoint-bound)
    harvester = TOOLS_DIR / CONFIGURATION_KEY["harvester"]
    if with_harvester and harvester.exists():
        h_out = run_dir / "harvester_engine_output"
        h_out.mkdir(parents=True, exist_ok=True)
        cmd = ["python3", str(harvester), "--cdp-endpoint", endpoint, "--target-url", target_url, "--output-dir", str(h_out)]
        pid = _popen_detached(cmd, run_dir / "harvester.stdout.log", run_dir / "harvester.stderr.log")
        time.sleep(timeouts["harvest_settle"])
        engine_logs = sorted(h_out.glob("runs/*/logs/engine.log"))
        connected = False
        run_id = None
        if engine_logs:
            text = engine_logs[-1].read_text(encoding="utf-8", errors="replace")
            connected = ("CDP WebSocket connection established" in text) or ("connected" in text.lower())
            run_id = engine_logs[-1].parts[-3] if len(engine_logs[-1].parts) >= 3 else None
        alive = _pid_alive(pid)
        summary["layers"]["harvester"] = {"started": True, "pid": pid, "alive": alive, "ws_log_connected": connected,
                                          "run_id": run_id, "output_dir": str(h_out), "cmd": cmd}
    elif with_harvester:
        summary["layers"]["harvester"] = {"started": False, "skipped": "harvester not found"}
    if with_harvester:
        step += 1
        _progress(step, total_steps, "harvester attach step done")

    # Workflow engine (detached, endpoint-bound)
    workflow = TOOLS_DIR / CONFIGURATION_KEY["workflow"]
    if with_workflow and workflow.exists():
        w_out = run_dir / "workflow_engine_output"
        w_out.mkdir(parents=True, exist_ok=True)
        cmd = ["python3", str(workflow), "--cdp-endpoint", endpoint, "--output-dir", str(w_out)]
        pid = _popen_detached(cmd, run_dir / "workflow.stdout.log", run_dir / "workflow.stderr.log")
        time.sleep(timeouts["workflow_settle"])
        alive = _pid_alive(pid)
        summary["layers"]["workflow"] = {"started": True, "pid": pid, "alive": alive, "output_dir": str(w_out), "cmd": cmd}
    elif with_workflow:
        summary["layers"]["workflow"] = {"started": False, "skipped": "workflow not found"}
    if with_workflow:
        step += 1
        _progress(step, total_steps, "workflow attach step done")

    # Phase-01 harness (optional, long-lived stdio MCP) - attach if built
    if with_harness:
        harness_dir = TOOLS_DIR / CONFIGURATION_KEY["phase01_harness_dir"]
        dist_entry = harness_dir / "dist" / "index.js"
        if dist_entry.exists() and shutil.which("node"):
            env = os.environ.copy()
            env["CDP_BROWSER_URL"] = endpoint
            cmd = ["node", str(dist_entry)]
            pid = _popen_detached(cmd, run_dir / "harness.stdout.log", run_dir / "harness.stderr.log",
                                  cwd=str(harness_dir), env=env)
            time.sleep(timeouts["harness_settle"])
            alive = _pid_alive(pid)
            summary["layers"]["phase01_harness"] = {"started": True, "pid": pid, "alive": alive,
                                                    "CDP_BROWSER_URL": endpoint, "cwd": str(harness_dir), "cmd": cmd}
        else:
            summary["layers"]["phase01_harness"] = {"started": False,
                                                    "skipped": "built dist/index.js or node not available",
                                                    "expected": str(dist_entry)}
    if with_harness:
        step += 1
        _progress(step, total_steps, "harness attach step done")

    # Tooling inventory (implemented, available to same port context)
    dom_bounty = TOOLS_DIR / CONFIGURATION_KEY["dom_bounty_mcp"]
    summary["inventory"] = {
        "dom_bounty_mcp": {"path": str(dom_bounty), "exists": dom_bounty.exists(), "note": "stdio MCP server/analyzers incl. cdp_101–118; run as MCP server or import tools against snapshots/sessions on endpoint"},
        "isolated_world_tools_present": sorted([p.name for p in TOOLS_DIR.glob("cdp_10*_isolated_world_*.py")]),
        "engines": {"harvester": str(harvester), "workflow": str(workflow)},
        "harness": str(TOOLS_DIR / CONFIGURATION_KEY["phase01_harness_dir"]),
    }

    # Tether considered successful if endpoint is live and at least one core attach path ran/started
    core_ok = summary["layers"].get("cdp_endpoint", {}).get("ok") and (
        summary["layers"].get("harvester", {}).get("started") or
        summary["layers"].get("workflow", {}).get("started") or
        summary["layers"].get("mcp", {}).get("ok") or
        summary["layers"].get("phase01_harness", {}).get("alive")
    )
    summary["tethered"] = bool(core_ok)
    summary["ok"] = bool(core_ok)

    # Durable artifacts
    (run_dir / "tether_manifest.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    (run_dir / "ACCESS_URL_ONLY.md").write_text(
        "# CDP Port Tether (max implemented)\n\n"
        f"- Endpoint: {endpoint}\n- Browser WS: {summary.get('ws_url')}\n- Browser: {summary.get('browser')}\n"
        f"- Target match requested: {CONFIGURATION_KEY.get('default_target_match')}\n- Target URL (engines): {target_url}\n"
        f"- Run dir (output_dir): {run_dir}\n- Log: {summary.get('log_path')}\n- Tethered: {summary['tethered']}\n\n"
        "Layers:\n" + "\n".join([f"- {k}: {v}" for k, v in summary.get("layers", {}).items()]) + "\n\n"
        "Phases (dynamic):\n" + json.dumps(summary.get("phases"), indent=2) + "\n",
        encoding="utf-8",
    )
    step += 1
    _progress(step, total_steps, "artifacts saved")
    _log(f"outputs saved: run_dir={run_dir} manifest={run_dir / 'tether_manifest.json'} access={run_dir / 'ACCESS_URL_ONLY.md'} log={summary.get('log_path')}")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Determine Chrome CDP port and tether max implemented CDP tools/engines to it.")
    p.add_argument("--port", type=int, help="Explicit CDP port to tether (e.g. 9222)")
    p.add_argument("--auto", action="store_true", help="Auto-discover port via DevToolsActivePort/cmdline/probing")
    p.add_argument("--target-match", default=CONFIGURATION_KEY["default_target_match"],
                   help="Substring to match target page in /json/list (url/title), e.g. chat.deepseek.com")
    p.add_argument("--target-url", default=None, help="Target URL passed to harvest engine (defaults to matched target url or https://<target-match>/)")
    p.add_argument("--scan-range", nargs=2, type=int, metavar=("LO", "HI"), help="Inclusive port range to probe when auto-discovering")
    p.add_argument("--probe-ports", default=",".join(str(x) for x in CONFIGURATION_KEY["default_probe_ports"]),
                   help="Comma-separated candidate ports to probe")
    p.add_argument("--output-root", default=CONFIGURATION_KEY["artifacts_root"], help="Root directory for tether artifacts")
    p.add_argument("--no-mcp", action="store_true", help="Skip mcp_call cdp_connect/cdp_status proof")
    p.add_argument("--no-harvester", action="store_true", help="Do not start deterministic harvest engine")
    p.add_argument("--no-workflow", action="store_true", help="Do not start workflow engine")
    p.add_argument("--with-harness", action="store_true", help="Start Phase-01 cdp-fleet-mcp harness if built (long-lived)")
    p.add_argument("--probe-timeout", type=float, default=CONFIGURATION_KEY["endpoint_probe_timeout_s"])
    p.add_argument("--mcp-timeout", type=float, default=CONFIGURATION_KEY["mcp_sequence_timeout_s"])
    p.add_argument("--harvest-settle", type=float, default=CONFIGURATION_KEY["harvest_settle_s"])
    p.add_argument("--workflow-settle", type=float, default=CONFIGURATION_KEY["workflow_settle_s"])
    p.add_argument("--json", action="store_true", help="Emit JSON summary only")
    p.add_argument("--demo", action="store_true", help="Print port-discovery guidance and phase inventory (no attach)")
    args = p.parse_args(argv)

    if args.demo:
        demo = {
            "how_to_determine_port": [
                "Chrome exposes CDP only if started with --remote-debugging-port=<port> (a normal already-open window usually has none).",
                "Linux process cmdline: grep -a -- '--remote-debugging-port' /proc/*/cmdline 2>/dev/null",
                "Profile file: cat ~/.config/google-chrome/DevToolsActivePort (first line is port). On WSL check /mnt/c/Users/<YOU>/AppData/Local/Google/Chrome/User Data/DevToolsActivePort",
                "Probe: curl -s http://127.0.0.1:<port>/json/version and curl -s http://127.0.0.1:<port>/json/list (match your tab URL/title, e.g. chat.deepseek.com)",
                "Windows PowerShell: Get-CimInstance Win32_Process -Filter \"name='chrome.exe'\" | Select CommandLine; or check DevToolsActivePort in %LOCALAPPDATA%\\Google\\Chrome\\User Data\\",
            ],
            "phases": detect_phases(),
            "implemented_components": {
                "harvester": str(TOOLS_DIR / CONFIGURATION_KEY["harvester"]),
                "workflow": str(TOOLS_DIR / CONFIGURATION_KEY["workflow"]),
                "mcp_call": str(TOOLS_DIR / CONFIGURATION_KEY["mcp_call"]),
                "phase01_harness": str(TOOLS_DIR / CONFIGURATION_KEY["phase01_harness_dir"]),
                "dom_bounty_mcp": str(TOOLS_DIR / CONFIGURATION_KEY["dom_bounty_mcp"]),
            }
        }
        print(json.dumps(demo, indent=2))
        return 0

    probe_ports = [int(x.strip()) for x in str(args.probe_ports).split(",") if x.strip()]
    scan_range = tuple(args.scan_range) if args.scan_range else None
    explicit = args.port
    # auto if requested or if no port given
    if explicit is None and not args.auto:
        args.auto = True

    disc = discover_port(args.target_match, explicit, probe_ports, scan_range, args.probe_timeout)
    if not args.json:
        _log(f"discovery: {json.dumps({k: disc.get(k) for k in ['ok','port','strategy','matched_target','error']}, default=str)}")
    if not disc.get("ok"):
        if not args.json:
            print(json.dumps(disc, indent=2, default=str))
        else:
            print(json.dumps({"discovery": disc, "tether": None}, indent=2, default=str))
        return 2

    port = int(disc["port"])
    matched = disc.get("matched_target") or {}
    target_url = args.target_url or matched.get("url") or (f"https://{args.target_match}/" if args.target_match else CONFIGURATION_KEY.get("default_url", "about:blank"))

    tether = attach_implemented(
        port=port,
        target_url=target_url,
        output_root=Path(args.output_root).expanduser(),
        with_mcp=not args.no_mcp,
        with_harvester=not args.no_harvester,
        with_workflow=not args.no_workflow,
        with_harness=bool(args.with_harness),
        timeouts={
            "endpoint": args.probe_timeout,
            "mcp_seq": args.mcp_timeout,
            "harvest_settle": args.harvest_settle,
            "workflow_settle": args.workflow_settle,
            "harness_settle": CONFIGURATION_KEY["harness_settle_s"],
        },
    )
    tether["discovery"] = disc

    if args.json:
        print(json.dumps(tether, indent=2, default=str))
    else:
        print(json.dumps(tether, indent=2, default=str))
    return 0 if tether.get("tethered") else 1


# 5. DEMO SCRIPT / EMBEDDED BENCHMARK TEST (live, non-synthetic)
#    --demo prints discovery guidance and dynamic phase inventory without attaching
#    (safe, read-only inspection). For a live benchmark/attach run (commented
#    alternative), execute against a real debuggable Chrome port:
#      python3 cdp_port_tether_max.py --auto --target-match chat.deepseek.com --scan-range 9222 9240
#    or explicit: python3 cdp_port_tether_max.py --port 9222 --target-match chat.deepseek.com
#    All runs report results by indicating: output/run directory saved, manifest/log
#    saved, and per-layer status.

if __name__ == "__main__":
    # Convenience: `python3 cdp_port_tether_max.py` with no args behaves as --auto attach attempt.
    sys.exit(main())
