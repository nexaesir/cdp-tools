# 1. VERBOSE NARRATIVE INTRODUCTION
#    System: the "stacked" CDP browser launcher — one command that assembles the
#    FULLY ENABLED browser stack on a given port, exactly per the systemwide
#    playbook (CDP_BROWSER_LAUNCH_PLAYBOOK.md): (1) launch Chrome on <port>,
#    (2) verify the CDP HTTP endpoint, (3) cdp_connect through the real MCP
#    server via mcp_call.py (session-independent — the fix for "tool not
#    available"), (4) attach the deterministic harvester engine, (5) attach the
#    workflow engine, (6) save launch evidence + ARTIFACT_INDEX.json +
#    ACCESS_URL_ONLY.md under ~/cdp_artifacts/cdp_browser_launch_<port>/.
#    A browser is "stacked" only when ALL of the above are connected; the script
#    exits non-zero and reports which layer failed otherwise (fail-closed).
#
#    This revision extends the stacked browser with a full range of 30 OS-native
#    function-calling capabilities (local, deterministic, stdlib-first, robust
#    error handling) exposed via a function registry and CLI dispatcher
#    (--list-capabilities, --call <name> --args '<json>'). These capabilities let
#    an AI/CDP orchestration environment invoke host-side operations (filesystem,
#    process, environment, paths, hashing, JSON/text, time, network-local probes,
#    artifact/state handling) through a uniform, auditable interface while keeping
#    CDP stack assembly as the primary mode.
#
#    Problem: assembling this stack took dozens of manual steps and agents
#    previously substituted weak evidence when an MCP tool looked unavailable;
#    host-side actions also lacked a stable, enumerated function-calling surface.
#    Approach: one deterministic driver script with per-layer verification, a
#    machine-readable summary, and 30 named OS-native capabilities with structured
#    {ok,data,error,meta} results (never uncaught for capability calls). The MCP
#    layer is proven by a real cdp_connect round-trip, never by substitution.
#
#    Tech: Python 3 stdlib (+ subprocess, urllib, hashlib, platform, shutil,
#    socket, uuid, base64, tempfile). Reuses cdp_browser.py (launcher),
#    mcp_call.py (MCP client), cdp_deterministic_harvest_engine.py,
#    cdp_browser_workflow_engine.py.
#    Inputs: port (positional) for stack mode; or --call/--list-capabilities for
#    OS-native capability mode; --headed, --url, --no-engines, --args, --demo.
#    Outputs: JSON summary on stdout; artifacts under
#    ~/cdp_artifacts/cdp_browser_launch_<port>/ for stack mode.
#    Save location: /home/felipe_arroyo/cdp_tools/stacked_cdp_browser.py
#
#    Script structure conformance: this script preserves the numbered section
#    layout already established in stacked_cdp_browser.py (1. VERBOSE NARRATIVE
#    INTRODUCTION, 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS, 3. CONFIGURATION_KEY,
#    4. ALTERNATIVE CONFIGURATIONS, 5. DEMO SCRIPT / main). The requested
#    external template "/mnt/c/Users/Felipe Arro/Downloads/Script_structure.txt"
#    was not present in this environment at implementation time; conformance is
#    therefore applied against this canonical in-repo structure.
#
#    Use cases: `stacked-cdp 9200` shell alias; agent runs requesting a fully
#    enabled CDP browser on a specified port; AI tool dispatch to host OS-native
#    capabilities for deterministic local operations.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.request import urlopen

# 3. CONFIGURATION_KEY (ALL config concentrated here)

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "11_10_2026_stacked_cdp_browser_log",
    "output_dir": "stacked_cdp_browser_output_dir",
    "output_filename": "11_10_2026_stacked_cdp_browser",
    "cdp_browser": "/home/felipe_arroyo/cdp_tools/cdp_browser.py",
    "mcp_call": "/home/felipe_arroyo/cdp_tools/mcp_call.py",
    "harvester": "/home/felipe_arroyo/cdp_tools/cdp_deterministic_harvest_engine.py",
    "workflow": "/home/felipe_arroyo/cdp_tools/cdp_browser_workflow_engine.py",
    "artifacts_root": "/home/felipe_arroyo/cdp_artifacts",
    "default_url": "about:blank",
    "window_size": "1366,900",
    "startup_timeout": 45,
    "mcp_timeout_s": 30.0,
    "mcp_sequence_timeout_s": 90.0,
    "harvest_settle_s": 12.0,
    "workflow_settle_s": 8.0,
    "endpoint_probe_timeout_s": 3.0,
    "capability_read_limit_bytes": 2_000_000,
    "capability_command_timeout_s": 20.0,
    "capability_http_timeout_s": 5.0,
}


# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
#
# ALTERNATIVE 1 -- headed (visible window) stacked browser:
#   run as: python3 stacked_cdp_browser.py 9200 --headed
# Use value: interactive/debugging sessions where the window must be visible
# (verified on 9250: criterion window_focus, hasFocus true).
#
# ALTERNATIVE 2 -- custom target URL for the harvest engine:
#   run as: python3 stacked_cdp_browser.py 9200 --url https://example.com
# Use value: stacking against a live target instead of about:blank so harvester
# preconditions can fire on real page state.
#
# ALTERNATIVE 3 -- dry assembly (launch + connect only, no engines):
#   run as: python3 stacked_cdp_browser.py 9200 --no-engines
# Use value: quick CDP-only stacks for fleet/tooling tests without engine churn.


def _run(cmd: list, timeout: float, label: str) -> subprocess.CompletedProcess:
    print(f"[stacked] {label}: {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _probe_endpoint(port: int) -> dict:
    url = f"http://127.0.0.1:{port}/json/version"
    with urlopen(url, timeout=CONFIGURATION_KEY["endpoint_probe_timeout_s"]) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) != 0


def _cap_result(ok: bool, data=None, error: str | None = None, **meta):
    return {"ok": ok, "data": data, "error": error, "meta": meta}


def _expand(p: str | None, default: str | None = None) -> Path:
    raw = p if p is not None and str(p) != "" else (default or ".")
    return Path(os.path.expanduser(str(raw))).resolve()


def _safe_json_loads(s: str | None):
    if not s:
        return {}
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else {"value": obj}
    except Exception as e:
        raise ValueError(f"Invalid JSON args: {e}")


# ---- 30 OS-native function-calling capabilities (robust, structured results) ----

def cap_os_system_info(args: dict):
    return _cap_result(True, {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": sys.version.split()[0],
    })


def cap_os_time_now(args: dict):
    t = time.time()
    return _cap_result(True, {"epoch": t, "iso_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)), "local": time.strftime("%Y-%m-%dT%H:%M:%S%z")})


def cap_os_env_get(args: dict):
    key = args.get("key")
    if key:
        return _cap_result(True, {"key": key, "value": os.environ.get(str(key))})
    # return a non-sensitive subset by default
    safe_keys = ["PATH", "HOME", "USER", "SHELL", "PWD", "LANG", "TERM"]
    return _cap_result(True, {k: os.environ.get(k) for k in safe_keys})


def cap_os_cwd(args: dict):
    return _cap_result(True, {"cwd": os.getcwd()})


def cap_os_path_resolve(args: dict):
    p = _expand(args.get("path", "."), ".")
    return _cap_result(True, {"path": str(p), "exists": p.exists(), "is_dir": p.is_dir(), "is_file": p.is_file()})


def cap_os_list_dir(args: dict):
    p = _expand(args.get("path", "."), ".")
    if not p.exists() or not p.is_dir():
        return _cap_result(False, error=f"Not a directory: {p}")
    limit = max(1, min(int(args.get("limit", 200)), 2000))
    entries = []
    for child in sorted(p.iterdir(), key=lambda x: x.name.lower())[:limit]:
        try:
            st = child.stat()
            entries.append({"name": child.name, "path": str(child), "is_dir": child.is_dir(), "size": st.st_size, "mtime": st.st_mtime})
        except Exception:
            entries.append({"name": child.name, "path": str(child), "is_dir": child.is_dir()})
    return _cap_result(True, {"path": str(p), "entries": entries, "count": len(entries)})


def cap_os_stat_path(args: dict):
    p = _expand(args.get("path", "."), ".")
    if not p.exists():
        return _cap_result(False, error=f"Path not found: {p}")
    st = p.stat()
    return _cap_result(True, {"path": str(p), "size": st.st_size, "mtime": st.st_mtime, "ctime": st.st_ctime, "mode": oct(st.st_mode), "is_dir": p.is_dir(), "is_file": p.is_file()})


def cap_os_read_text(args: dict):
    p = _expand(args.get("path"), None)
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    if not p.exists() or not p.is_file():
        return _cap_result(False, error=f"Not a file: {p}")
    limit = max(1, min(int(args.get("max_bytes", CONFIGURATION_KEY["capability_read_limit_bytes"])), CONFIGURATION_KEY["capability_read_limit_bytes"]))
    with open(p, "rb") as f:
        raw = f.read(limit + 1)
    truncated = len(raw) > limit
    if truncated:
        raw = raw[:limit]
    text = raw.decode("utf-8", errors="replace")
    return _cap_result(True, {"path": str(p), "text": text, "truncated": truncated, "bytes": len(raw)})


def cap_os_write_text(args: dict):
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    p = _expand(args.get("path"), None)
    p.parent.mkdir(parents=True, exist_ok=True)
    content = args.get("content", "")
    if not isinstance(content, str):
        content = json.dumps(content, ensure_ascii=False, indent=2)
    p.write_text(content, encoding="utf-8")
    return _cap_result(True, {"path": str(p), "bytes": len(content.encode("utf-8"))})


def cap_os_append_text(args: dict):
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    p = _expand(args.get("path"), None)
    p.parent.mkdir(parents=True, exist_ok=True)
    content = args.get("content", "")
    if not isinstance(content, str):
        content = str(content)
    with open(p, "a", encoding="utf-8") as f:
        f.write(content)
    return _cap_result(True, {"path": str(p), "appended_bytes": len(content.encode("utf-8"))})


def cap_os_make_dir(args: dict):
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    p = _expand(args.get("path"), None)
    p.mkdir(parents=True, exist_ok=True)
    return _cap_result(True, {"path": str(p), "created_or_exists": True})


def cap_os_copy_path(args: dict):
    src = args.get("src"); dst = args.get("dst")
    if not src or not dst:
        return _cap_result(False, error="src and dst are required")
    s = _expand(src, None); d = _expand(dst, None)
    if not s.exists():
        return _cap_result(False, error=f"Source not found: {s}")
    d.parent.mkdir(parents=True, exist_ok=True)
    if s.is_dir():
        if d.exists() and d.is_dir():
            shutil.rmtree(d)
        shutil.copytree(s, d)
    else:
        shutil.copy2(s, d)
    return _cap_result(True, {"src": str(s), "dst": str(d)})


def cap_os_move_path(args: dict):
    src = args.get("src"); dst = args.get("dst")
    if not src or not dst:
        return _cap_result(False, error="src and dst are required")
    s = _expand(src, None); d = _expand(dst, None)
    if not s.exists():
        return _cap_result(False, error=f"Source not found: {s}")
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(s), str(d))
    return _cap_result(True, {"src": str(s), "dst": str(d)})


def cap_os_remove_path(args: dict):
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    p = _expand(args.get("path"), None)
    if not p.exists():
        return _cap_result(True, {"path": str(p), "removed": False, "reason": "not_found"})
    if p.is_dir():
        shutil.rmtree(p)
    else:
        p.unlink()
    return _cap_result(True, {"path": str(p), "removed": True})


def cap_os_glob_paths(args: dict):
    base = _expand(args.get("base", "."), ".")
    pattern = str(args.get("pattern", "*"))
    limit = max(1, min(int(args.get("limit", 500)), 5000))
    matches = [str(p) for p in list(base.glob(pattern))[:limit]]
    return _cap_result(True, {"base": str(base), "pattern": pattern, "matches": matches, "count": len(matches)})


def cap_os_file_hash(args: dict):
    if not args.get("path"):
        return _cap_result(False, error="path is required")
    p = _expand(args.get("path"), None)
    if not p.exists() or not p.is_file():
        return _cap_result(False, error=f"Not a file: {p}")
    algo = str(args.get("algo", "sha256")).lower()
    h = hashlib.new(algo)
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return _cap_result(True, {"path": str(p), "algo": algo, "hexdigest": h.hexdigest()})


def cap_os_temp_path(args: dict):
    prefix = str(args.get("prefix", "stacked_cdp_"))
    suffix = str(args.get("suffix", ""))
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=suffix)
    os.close(fd)
    return _cap_result(True, {"path": name})


def cap_os_user_home(args: dict):
    return _cap_result(True, {"home": str(Path.home()), "user": getpass.getuser()})


def cap_os_disk_usage(args: dict):
    p = _expand(args.get("path", str(Path.home())), str(Path.home()))
    target = p if p.exists() else Path.home()
    u = shutil.disk_usage(str(target))
    return _cap_result(True, {"path": str(target), "total": u.total, "used": u.used, "free": u.free})


def cap_os_which(args: dict):
    name = args.get("name")
    if not name:
        return _cap_result(False, error="name is required")
    found = shutil.which(str(name))
    return _cap_result(True, {"name": str(name), "path": found, "found": found is not None})


def cap_os_run_command(args: dict):
    cmd = args.get("command")
    if not isinstance(cmd, list) or not cmd:
        return _cap_result(False, error="command (non-empty list) is required")
    timeout = float(args.get("timeout_s", CONFIGURATION_KEY["capability_command_timeout_s"]))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=args.get("cwd"))
        out = proc.stdout or ""
        err = proc.stderr or ""
        cap = 20000
        return _cap_result(proc.returncode == 0, {
            "returncode": proc.returncode,
            "stdout": out[:cap] + ("\n...[truncated]" if len(out) > cap else ""),
            "stderr": err[:cap] + ("\n...[truncated]" if len(err) > cap else ""),
        }, error=None if proc.returncode == 0 else f"exit_{proc.returncode}")
    except subprocess.TimeoutExpired:
        return _cap_result(False, error=f"timeout_after_{timeout}s")
    except Exception as e:
        return _cap_result(False, error=str(e))


def cap_os_spawn_background(args: dict):
    cmd = args.get("command")
    if not isinstance(cmd, list) or not cmd:
        return _cap_result(False, error="command (non-empty list) is required")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, cwd=args.get("cwd"))
        return _cap_result(True, {"pid": p.pid, "command": cmd})
    except Exception as e:
        return _cap_result(False, error=str(e))


def cap_os_process_alive(args: dict):
    pid = args.get("pid")
    if pid is None:
        return _cap_result(False, error="pid is required")
    pid = int(pid)
    try:
        os.kill(pid, 0)
        return _cap_result(True, {"pid": pid, "alive": True})
    except ProcessLookupError:
        return _cap_result(True, {"pid": pid, "alive": False})
    except PermissionError:
        return _cap_result(True, {"pid": pid, "alive": True, "note": "no_signal_permission"})
    except Exception as e:
        return _cap_result(False, error=str(e))


def cap_os_network_hostname(args: dict):
    try:
        host = socket.gethostname()
        ip = socket.gethostbyname(host)
    except Exception:
        host = platform.node()
        ip = None
    return _cap_result(True, {"hostname": host, "ip": ip})


def cap_os_port_probe(args: dict):
    host = str(args.get("host", "127.0.0.1"))
    port = int(args.get("port", 0))
    if port <= 0:
        return _cap_result(False, error="port is required")
    timeout = float(args.get("timeout_s", 1.0))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        code = s.connect_ex((host, port))
    return _cap_result(True, {"host": host, "port": port, "open": code == 0, "code": code})


def cap_os_http_get_json(args: dict):
    url = str(args.get("url", ""))
    if not url.startswith("http://") and not url.startswith("https://"):
        return _cap_result(False, error="http(s) url is required")
    timeout = float(args.get("timeout_s", CONFIGURATION_KEY["capability_http_timeout_s"]))
    try:
        with urlopen(url, timeout=timeout) as resp:
            raw = resp.read(CONFIGURATION_KEY["capability_read_limit_bytes"] + 1)
            truncated = len(raw) > CONFIGURATION_KEY["capability_read_limit_bytes"]
            if truncated:
                raw = raw[: CONFIGURATION_KEY["capability_read_limit_bytes"]]
            text = raw.decode("utf-8", errors="replace")
            try:
                body = json.loads(text)
            except Exception:
                body = text
        return _cap_result(True, {"url": url, "status": getattr(resp, "status", 200), "body": body, "truncated": truncated})
    except Exception as e:
        return _cap_result(False, error=str(e), meta_url=url)


def cap_os_json_parse(args: dict):
    text = args.get("text")
    if not isinstance(text, str):
        return _cap_result(False, error="text (string) is required")
    try:
        return _cap_result(True, json.loads(text))
    except Exception as e:
        return _cap_result(False, error=str(e))


def cap_os_json_format(args: dict):
    obj = args.get("value", args.get("data"))
    try:
        return _cap_result(True, {"text": json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=bool(args.get("sort_keys", False)))})
    except Exception as e:
        return _cap_result(False, error=str(e))


def cap_os_text_search(args: dict):
    text = args.get("text", "")
    needle = args.get("needle", "")
    if not isinstance(text, str) or needle == "":
        return _cap_result(False, error="text and needle are required")
    count = text.count(str(needle))
    idx = text.find(str(needle))
    return _cap_result(True, {"found": idx >= 0, "index": idx, "count": count})


def cap_os_uuid(args: dict):
    n = max(1, min(int(args.get("count", 1)), 100))
    return _cap_result(True, {"uuids": [str(uuid.uuid4()) for _ in range(n)]})


def cap_os_base64(args: dict):
    mode = str(args.get("mode", "encode")).lower()
    text = args.get("text")
    if not isinstance(text, str):
        return _cap_result(False, error="text argument must be a string")
    try:
        if mode == "decode":
            try:
                decoded = base64.b64decode(text, validate=True).decode("utf-8", errors="replace")
                return _cap_result(True, {"mode": "decode", "text": decoded})
            except Exception:
                # fallback with validate=False for safety
                decoded = base64.b64decode(text, validate=False).decode("utf-8", errors="replace")
                return _cap_result(True, {"mode": "decode", "text": decoded, "note": "used_fallback_decode"})
        else:  # encode
            encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
            return _cap_result(True, {"mode": "encode", "text": encoded})
    except Exception as e:
        return _cap_result(False, error=f"base64 {mode} failed: {e}")


def cap_os_sleep(args: dict):
    seconds = float(args.get("seconds", 0))
    seconds = max(0.0, min(seconds, 30.0))
    time.sleep(seconds)
    return _cap_result(True, {"slept_seconds": seconds})


def cap_os_artifacts_root(args: dict):
    root = Path(CONFIGURATION_KEY["artifacts_root"])
    root.mkdir(parents=True, exist_ok=True)
    return _cap_result(True, {"path": str(root), "exists": root.exists()})


def cap_os_save_json_artifact(args: dict):
    name = str(args.get("name", f"artifact_{int(time.time())}.json"))
    safe_name = "".join(c for c in name if c.isalnum() or c in ("-", "_", "."))
    if not safe_name.endswith(".json"):
        safe_name += ".json"
    subdir = str(args.get("subdir", "stacked_cdp_capabilities"))
    root = Path(CONFIGURATION_KEY["artifacts_root"]) / "".join(c for c in subdir if c.isalnum() or c in ("-", "_", "/"))
    root.mkdir(parents=True, exist_ok=True)
    path = root / safe_name
    data = args.get("data", args.get("value", {}))
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return _cap_result(True, {"path": str(path), "bytes": path.stat().st_size})


OS_NATIVE_CAPABILITIES = {
    "os_system_info": cap_os_system_info,
    "os_time_now": cap_os_time_now,
    "os_env_get": cap_os_env_get,
    "os_cwd": cap_os_cwd,
    "os_path_resolve": cap_os_path_resolve,
    "os_list_dir": cap_os_list_dir,
    "os_stat_path": cap_os_stat_path,
    "os_read_text": cap_os_read_text,
    "os_write_text": cap_os_write_text,
    "os_append_text": cap_os_append_text,
    "os_make_dir": cap_os_make_dir,
    "os_copy_path": cap_os_copy_path,
    "os_move_path": cap_os_move_path,
    "os_remove_path": cap_os_remove_path,
    "os_glob_paths": cap_os_glob_paths,
    "os_file_hash": cap_os_file_hash,
    "os_temp_path": cap_os_temp_path,
    "os_user_home": cap_os_user_home,
    "os_disk_usage": cap_os_disk_usage,
    "os_which": cap_os_which,
    "os_run_command": cap_os_run_command,
    "os_spawn_background": cap_os_spawn_background,
    "os_process_alive": cap_os_process_alive,
    "os_network_hostname": cap_os_network_hostname,
    "os_port_probe": cap_os_port_probe,
    "os_http_get_json": cap_os_http_get_json,
    "os_json_parse": cap_os_json_parse,
    "os_json_format": cap_os_json_format,
    "os_text_search": cap_os_text_search,
    "os_uuid": cap_os_uuid,
    "os_base64": cap_os_base64,
    "os_sleep": cap_os_sleep,
    "os_artifacts_root": cap_os_artifacts_root,
    "os_save_json_artifact": cap_os_save_json_artifact,
}


def list_capabilities() -> dict:
    return {"count": len(OS_NATIVE_CAPABILITIES), "capabilities": sorted(OS_NATIVE_CAPABILITIES.keys())}


def invoke_capability(name: str, args: dict) -> dict:
    fn = OS_NATIVE_CAPABILITIES.get(name)
    if not fn:
        return _cap_result(False, error=f"Unknown capability: {name}", known=sorted(OS_NATIVE_CAPABILITIES.keys()))
    try:
        return fn(args or {})
    except Exception as e:
        return _cap_result(False, error=f"{type(e).__name__}: {e}", capability=name)


# ---- Stacked CDP browser assembly (existing core behavior, preserved) ----

def assemble(port: int, headed: bool, target_url: str, with_engines: bool = True) -> dict:
    """Build the full stack on `port`; return a fail-closed summary dict."""
    cfg = CONFIGURATION_KEY
    summary: dict = {
        "stacked": False,
        "port": port,
        "mode": "headed" if headed else "headless",
        "layers": {},
    }
    run_dir = Path(cfg["artifacts_root"]) / f"cdp_browser_launch_{port}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Layer 0: port must be free
    if not _port_free(port):
        summary["error"] = f"port {port} already in use — refusing to stack"
        return summary
    summary["layers"]["port_free"] = True

    # Layer 1: launch browser (isolated per-port profile — the shared
    # profile-user dir is locked by any already-running cdp_browser instance)
    profile_dir = Path.home() / ".local/opt/cdp-chrome" / f"profile-stacked-{port}"
    launch_cmd = [
        "python3", cfg["cdp_browser"],
        "--port", str(port), "--url", cfg["default_url"], "--json",
        "--startup-timeout", str(cfg["startup_timeout"]),
        "--window-size", cfg["window_size"],
        "--profile", str(profile_dir),
    ]
    if not headed:
        launch_cmd.append("--headless")
    proc = _run(launch_cmd, cfg["startup_timeout"] + 30, "launch browser")
    try:
        launch = json.loads(proc.stdout) if proc.stdout else {}
    except json.JSONDecodeError:
        summary["error"] = f"launcher returned non-JSON: {(proc.stdout or '')[:400]}"
        summary["stderr"] = (proc.stderr or "")[:400]
        return summary
    (run_dir / "launch_evidence.json").write_text(json.dumps(launch, indent=2, default=str))
    if not (launch.get("ok") and launch.get("connected")):
        summary["error"] = f"launch failed: {launch}"
        return summary
    summary["layers"]["browser"] = {
        "pid": launch.get("pid"),
        "browser": launch.get("browser"),
        "criterion": launch.get("criterion"),
        "verified": launch.get("verified"),
    }

    # Layer 2: verify CDP HTTP endpoint
    try:
        ver = _probe_endpoint(port)
    except Exception as e:
        summary["error"] = f"CDP endpoint probe failed: {e}"
        return summary
    summary["layers"]["cdp_endpoint"] = {
        "browser": ver.get("Browser"),
        "webSocketDebuggerUrl": ver.get("webSocketDebuggerUrl"),
    }

    # Layer 3: real MCP cdp_connect + cdp_status in ONE server session
    seq_steps = [
        {"tool": "cdp_connect", "args": {"browser_url": f"http://127.0.0.1:{port}"}},
        {"tool": "cdp_status", "args": {}},
    ]
    conn = _run([
        "python3", cfg["mcp_call"], "--quiet",
        "--sequence", json.dumps(seq_steps),
        "--timeout", str(cfg["mcp_sequence_timeout_s"]),
    ], cfg["mcp_sequence_timeout_s"] + 10, "MCP cdp_connect + cdp_status (one session)")
    try:
        conn_out = json.loads(conn.stdout) if conn.stdout else {}
    except json.JSONDecodeError:
        conn_out = {"sequence_ok": False, "raw": (conn.stdout or "")[:400]}
    results = conn_out.get("results") or []
    by_tool = {r.get("tool"): r for r in results}
    connect_res = by_tool.get("cdp_connect", {})
    status_res = by_tool.get("cdp_status", {})
    if not connect_res.get("ok"):
        summary["error"] = f"cdp_connect failed: {connect_res or conn_out}"
        return summary
    summary["layers"]["cdp_connect"] = {
        "via": "mcp_call.py --sequence (stdio MCP client, one session)",
        "ok": True,
        "result": connect_res.get("result"),
    }

    # Layer 3b: cdp_status proves connected state
    st_data = (status_res.get("result") or {}).get("data", {}) if isinstance(status_res.get("result"), dict) else {}
    summary["layers"]["cdp_status"] = {
        "connected": st_data.get("connected"),
        "browserURL": st_data.get("browserURL"),
        "registeredTools": st_data.get("registeredTools"),
    }
    if not st_data.get("connected"):
        summary["error"] = "cdp_status reports connected=false after cdp_connect"
        return summary

    # Layer 4: harvester engine (detached)
    if with_engines:
        harvest_out = run_dir / "harvester_engine_output"
        with open(run_dir / "harvester_engine_stdout.log", "w", encoding="utf-8") as logf:
            subprocess.Popen(
                ["setsid", "nohup", "python3", cfg["harvester"],
                 "--cdp-endpoint", f"http://127.0.0.1:{port}",
                 "--target-url", target_url,
                 "--output-dir", str(harvest_out)],
                stdout=logf, stderr=logf, start_new_session=True,
            )
        time.sleep(cfg["harvest_settle_s"])
        engine_logs = sorted(harvest_out.glob("runs/*/logs/engine.log"))
        connected = False
        run_id = None
        if engine_logs:
            text = engine_logs[-1].read_text(encoding="utf-8", errors="replace")
            connected = "CDP WebSocket connection established" in text
            run_id = engine_logs[-1].parts[-3] if len(engine_logs[-1].parts) >= 3 else None
        summary["layers"]["harvester"] = {
            "connected": connected, "run_id": run_id,
            "log": str(engine_logs[-1]) if engine_logs else None,
        }
        if not connected:
            summary["error"] = "harvester engine did not establish WebSocket"
            return summary

        # Layer 5: workflow engine (detached)
        wf_out = run_dir / "workflow_engine_output"
        with open(run_dir / "workflow_engine_stdout.log", "w", encoding="utf-8") as logf:
            subprocess.Popen(
                ["setsid", "nohup", "python3", cfg["workflow"],
                 "--cdp-endpoint", f"http://127.0.0.1:{port}",
                 "--output-dir", str(wf_out)],
                stdout=logf, stderr=logf, start_new_session=True,
            )
        time.sleep(cfg["workflow_settle_s"])
        wf_alive = subprocess.run(
            ["pgrep", "-f", f"[c]dp_browser_workflow_engine.py --cdp-endpoint http://127.0.0.1:{port}"],
            capture_output=True,
        ).returncode == 0
        summary["layers"]["workflow"] = {"alive": wf_alive}
        if not wf_alive:
            summary["error"] = "workflow engine not running"
            return summary

    # Layer 6: artifacts index
    summary["stacked"] = True
    summary["run_dir"] = str(run_dir)
    evidence = dict(launch)
    evidence["stacked_summary"] = summary
    (run_dir / "launch_evidence_stacked.json").write_text(
        json.dumps(evidence, indent=2, default=str))
    index = {
        "run_id": f"cdp_browser_launch_{port}",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mode": summary["mode"],
        "description": "Stacked (fully enabled) CDP browser: launch + CDP endpoint "
                       "+ MCP cdp_connect (mcp_call.py) + harvester + workflow.",
        "os_native_capabilities": {"count": len(OS_NATIVE_CAPABILITIES), "names": sorted(OS_NATIVE_CAPABILITIES.keys())},
        "artifacts": sorted(
            str(p.relative_to(run_dir)) for p in run_dir.rglob("*") if p.is_file()
        ),
    }
    (run_dir / "ARTIFACT_INDEX.json").write_text(json.dumps(index, indent=2))
    ws = ver.get("webSocketDebuggerUrl", "")
    (run_dir / "ACCESS_URL_ONLY.md").write_text(
        f"# Access URL Only — cdp_browser_launch_{port} (STACKED, {summary['mode']})\n\n"
        f"**Endpoint:** http://127.0.0.1:{port}\n"
        f"**Browser WS:** {ws}\n"
        f"**Chrome:** {ver.get('Browser')}\n"
        f"**PID:** {launch.get('pid')}\n\n"
        f"**Stack layers:** browser ✓ · cdp_endpoint ✓ · cdp_connect ✓ (mcp_call.py) · "
        f"cdp_status connected=true ✓"
        + (" · harvester ✓ · workflow ✓\n" if with_engines else "\n")
        + f"\n**OS-native capabilities:** {len(OS_NATIVE_CAPABILITIES)} registered\n"
    )

    return summary


def run_stacked_cdp_browser_demo() -> int:
    """Deterministic demo: list capabilities and show capability invocation shape."""
    print("=== DEMO: stacked_cdp_browser capabilities ===")
    caps = list_capabilities()
    print(json.dumps(caps, indent=2))
    sample = invoke_capability("os_system_info", {})
    print(json.dumps({"sample_call": "os_system_info", "result": sample}, indent=2, default=str))
    sample2 = invoke_capability("os_uuid", {"count": 2})
    print(json.dumps({"sample_call": "os_uuid", "result": sample2}, indent=2, default=str))
    return 0 if caps.get("count", 0) >= 30 else 1


# 5. DEMO SCRIPT: run_stacked_cdp_browser_demo.py

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Launch a fully enabled ('stacked') CDP browser on a port or invoke OS-native capabilities")
    parser.add_argument("port", type=int, nargs="?", help="CDP port to stack on")
    parser.add_argument("--headed", action="store_true", help="visible window instead of headless")
    parser.add_argument("--url", default=CONFIGURATION_KEY["default_url"], help="harvester target URL")
    parser.add_argument("--no-engines", action="store_true", help="launch + MCP connect only (no engines)")
    parser.add_argument("--demo", action="store_true", help="run capability demo (no browser launch)")
    parser.add_argument("--list-capabilities", action="store_true", help="list 30 OS-native function-calling capabilities")
    parser.add_argument("--call", metavar="NAME", help="invoke a named OS-native capability")
    parser.add_argument("--args", default="{}", help="JSON object of arguments for --call")
    ns = parser.parse_args()

    if ns.list_capabilities:
        print(json.dumps(list_capabilities(), indent=2))
        sys.exit(0)

    if ns.call:
        try:
            call_args = _safe_json_loads(ns.args)
        except Exception as e:
            print(json.dumps(_cap_result(False, error=str(e)), indent=2))
            sys.exit(2)
        result = invoke_capability(ns.call, call_args)
        print(json.dumps(result, indent=2, default=str))
        sys.exit(0 if result.get("ok") else 1)

    if ns.demo:
        sys.exit(run_stacked_cdp_browser_demo())

    if ns.port is None:
        parser.print_help()
        sys.exit(2)

    result = assemble(ns.port, ns.headed, ns.url, with_engines=not ns.no_engines)
    print(json.dumps(result, indent=2, default=str))
    sys.exit(0 if result.get("stacked") else 1)
