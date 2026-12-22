#!/usr/bin/env python3
"""Passive monitor for forever_crawler_cdp_v2.py.

Detects a running crawler process or its structured log, tails JSON log events,
observes key output artifacts, and writes a distinct JSONL data log plus a JSON
configuration/session summary. It does not modify or control the crawler.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

SCRIPT = Path(__file__).resolve()
DEFAULT_SOURCE = Path("forever_crawler_cdp_v2.py")
EXIT = False


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def emit(fp, record: Dict[str, Any]) -> None:
    record.setdefault("observed_at", utc_now())
    fp.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    fp.flush()


def crawler_pids(script_name: str) -> list[int]:
    """Best-effort Linux process discovery; never treats this monitor as target."""
    found = []
    proc = Path("/proc")
    if proc.exists():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
                if script_name in raw and "crawler_tool_logger.py" not in raw:
                    found.append(int(entry.name))
            except (OSError, PermissionError):
                continue
    return found


def parse_json_line(line: str) -> Dict[str, Any]:
    try:
        data = json.loads(line)
        return data if isinstance(data, dict) else {"raw": data}
    except Exception:
        return {"raw": line.rstrip("\n")}


def compact_event(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize high-interest crawler messages while preserving source fields."""
    msg = str(obj.get("msg", obj.get("message", "")))
    fields = {k: v for k, v in obj.items() if k not in {"ts", "timestamp", "level", "msg", "message", "thread", "crawler"}}
    tags = {
        "supervisor starting": "run_start", "crawler online": "worker_start",
        "crawler offline": "worker_stop", "spawned crawler": "worker_spawn",
        "claimed url": "url_claim", "page parsed": "page_discovery",
        "cdp heap extraction": "heap_discovery", "cdp memory hit": "memory_hit",
        "match stored": "file_match", "duplicate content skipped": "duplicate_download",
        "cdp extraction failed; falling back to HTTP": "cdp_fallback",
        "giving up on url": "url_failed", "requeueing url": "url_retry",
        "recovered abandoned URL claims": "lease_recovery",
        "search discovery complete": "search_discovery",
        "crypto manifest written": "evidence_sealed",
        "fleet memory dump written": "fleet_memory_dump",
        "supervisor stopped": "run_stop", "consensus complete; finishing": "run_complete",
        "frontier drained and fleet idle; finishing": "run_complete",
        "coordination temporarily unavailable; supervisor backing off": "coordination_issue",
        "worker lease lost; standing down": "worker_lease_lost",
    }
    event = next((v for k, v in tags.items() if msg == k or msg.startswith(k)), "crawler_log")
    return {"event": event, "crawler_ts": obj.get("ts", obj.get("timestamp")),
            "level": obj.get("level"), "crawler_id": obj.get("crawler", fields.get("crawler_id", fields.get("worker_id"))),
            "thread": obj.get("thread"), "message": msg, **fields}


def file_signature(path: Path) -> Optional[tuple[int, int]]:
    try:
        st = path.stat()
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


def safe_config_from_source(source: Path) -> Dict[str, Any]:
    """Extract the CONFIG_KEY assignment via AST literal_eval; never execute crawler code."""
    import ast
    def redact(value: Any) -> Any:
        if isinstance(value, dict):
            cleaned = {}
            for key, item in value.items():
                if re.search(r"password|secret|token|private.?key|credential", str(key), re.I):
                    cleaned[key] = "[REDACTED]" if item else item
                else:
                    cleaned[key] = redact(item)
            return cleaned
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, tuple):
            return [redact(item) for item in value]
        return value
    try:
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "CONFIG_KEY":
                return redact(ast.literal_eval(node.value))
            if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "CONFIG_KEY" for t in node.targets):
                return redact(ast.literal_eval(node.value))
    except Exception as exc:
        return {"config_extract_error": str(exc)}
    return {"config_extract_error": "CONFIG_KEY not found"}


def artifact_snapshot(out_dir: Path) -> Dict[str, Any]:
    names = ["matches.jsonl", "manifest.csv", "vt_evidence.jsonl", "crypto_manifest.json",
             "fleet_memory_dump.json", "forever_crawler_cdp_v2_checkpoint.json"]
    result: Dict[str, Any] = {}
    for name in names:
        path = out_dir / name
        sig = file_signature(path)
        if sig is None:
            continue
        item: Dict[str, Any] = {"path": str(path.resolve()), "size_bytes": sig[1], "modified_ns": sig[0]}
        try:
            if name.endswith(".jsonl"):
                with path.open("r", encoding="utf-8", errors="replace") as f:
                    item["records"] = sum(1 for line in f if line.strip())
            elif name == "manifest.csv":
                with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
                    item["rows"] = max(0, sum(1 for _ in csv.reader(f)) - 1)
            elif name.endswith(".json") and sig[1] < 20_000_000:
                data = json.loads(path.read_text(encoding="utf-8"))
                if name == "crypto_manifest.json" and isinstance(data, dict):
                    item.update({k: data.get(k) for k in ("root_hash", "merkle_leaves", "signature")})
                elif name == "fleet_memory_dump.json":
                    item["entries"] = len(data) if isinstance(data, list) else None
        except Exception as exc:
            item["read_error"] = str(exc)
        result[name] = item
    pages = out_dir / "pages"
    if pages.is_dir():
        try:
            item = {"records": sum(1 for p in pages.glob("*.json")), "path": str(pages.resolve())}
            result["pages/"] = item
        except OSError:
            pass
    downloads = out_dir / "downloads"
    if downloads.is_dir():
        try:
            result["downloads/"] = {"files": sum(1 for p in downloads.iterdir() if p.is_file()),
                                    "path": str(downloads.resolve())}
        except OSError:
            pass
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Passively monitor forever_crawler_cdp_v2 and log salient run events.")
    ap.add_argument("--source", default=str(DEFAULT_SOURCE), help="crawler source path (used for configuration metadata)")
    ap.add_argument("--out-dir", default="forever_crawler_cdp_v2_out", help="crawler artifact directory")
    ap.add_argument("--crawler-log", help="crawler JSON log path; defaults to <out-dir>/forever_crawler_cdp_v2.log")
    ap.add_argument("--project-dir", default=".", help="directory receiving logger data/config outputs")
    ap.add_argument("--poll-seconds", type=float, default=1.0, help="poll interval")
    ap.add_argument("--idle-timeout", type=float, default=0.0, help="exit after this many seconds without crawler process/log changes (0=wait indefinitely)")
    ap.add_argument("--once", action="store_true", help="take a single snapshot and exit")
    args = ap.parse_args()

    source = Path(args.source).expanduser().resolve()
    out_dir = Path(args.out_dir).expanduser().resolve()
    crawler_log = Path(args.crawler_log).expanduser().resolve() if args.crawler_log else out_dir / "forever_crawler_cdp_v2.log"
    project = Path(args.project_dir).expanduser().resolve()
    project.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = f"crawler_tool_logger_{stamp}"
    data_path, config_path = project / f"{stem}_data.jsonl", project / f"{stem}_config.json"
    try:
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    except OSError:
        source_hash = None
    config = {
        "logger_script": str(SCRIPT), "logger_version": "1.0.0",
        "generated_at": utc_now(), "data_file": str(data_path),
        "config_file": str(config_path), "crawler_source": str(source),
        "crawler_source_sha256": source_hash, "crawler_declared_defaults": safe_config_from_source(source),
        "crawler_out_dir": str(out_dir), "crawler_log": str(crawler_log),
        "project_dir": str(project), "poll_seconds": args.poll_seconds,
        "monitor_mode": "passive; process discovery + structured-log tail + artifact polling",
        "important_signals": ["run/worker lifecycle", "URL claims/outcomes/retries", "CDP memory/extraction/fallback",
                              "download matches and SHA-256", "discovery/queue/worker coordination", "signed evidence and artifacts"]
    }
    config_path.write_text(json.dumps(config, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    print(f"crawler_tool_logger: writing {data_path} and {config_path}", flush=True)

    log_pos = 0
    last_sig = None
    last_artifacts: Dict[str, Any] = {}
    active_seen = False
    last_activity = time.monotonic()
    session_id = f"{stamp}-{os.getpid()}"
    with data_path.open("a", encoding="utf-8") as data:
        emit(data, {"event": "monitor_started", "session_id": session_id,
                    "crawler_processes": crawler_pids(source.name), "crawler_log": str(crawler_log)})
        while True:
            pids = crawler_pids(source.name)
            sig = file_signature(crawler_log)
            if (pids or sig) and not active_seen:
                active_seen = True
                last_activity = time.monotonic()
                emit(data, {"event": "crawler_detected", "session_id": session_id,
                            "pids": pids, "log_exists": bool(sig), "source": str(source)})
            if sig and sig != last_sig:
                last_activity = time.monotonic()
                try:
                    with crawler_log.open("r", encoding="utf-8", errors="replace") as log:
                        if sig[1] < log_pos:
                            log_pos = 0
                            emit(data, {"event": "crawler_log_rotated", "size_bytes": sig[1]})
                        log.seek(log_pos)
                        for line in log:
                            if line.strip():
                                obj = parse_json_line(line)
                                emit(data, {"event": "crawler_event", "session_id": session_id,
                                            **compact_event(obj)})
                        log_pos = log.tell()
                except OSError as exc:
                    emit(data, {"event": "monitor_read_error", "path": str(crawler_log), "error": str(exc)})
                last_sig = sig
            current_artifacts = artifact_snapshot(out_dir)
            if current_artifacts != last_artifacts:
                if current_artifacts:
                    emit(data, {"event": "artifact_snapshot", "session_id": session_id,
                                "artifacts": current_artifacts})
                last_artifacts = current_artifacts
                last_activity = time.monotonic()
            if args.once:
                emit(data, {"event": "monitor_snapshot_complete", "pids": pids,
                            "artifacts": last_artifacts})
                break
            if args.idle_timeout > 0 and active_seen and not pids and time.monotonic() - last_activity >= args.idle_timeout:
                emit(data, {"event": "monitor_idle_exit", "idle_seconds": args.idle_timeout,
                            "artifacts": artifact_snapshot(out_dir)})
                break
            if EXIT:
                emit(data, {"event": "monitor_stopped", "reason": "signal"})
                break
            time.sleep(max(0.2, args.poll_seconds))
    print(f"crawler_tool_logger: stopped; data={data_path}; config={config_path}", flush=True)
    return 0


def _stop(_sig, _frame):
    global EXIT
    EXIT = True


if __name__ == "__main__":
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    raise SystemExit(main())

