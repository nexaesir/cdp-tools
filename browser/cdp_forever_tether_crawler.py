#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 1. VERBOSE NARRATIVE INTRODUCTION
#    Reusable deterministic tool: "CDP Forever Tether Crawler" (target_url-agnostic).
#    Category: CDP browser tethering / precondition-driven harvesting / Redis-coordinated
#    crawling. Technology: Python 3 stdlib (+ optional redis, requests, bs4; graceful
#    in-process fallbacks). Deploys against a debugging-ported Chrome CDP endpoint and a
#    target_url (default https://www.google.com/), persists for all browsing/navigation,
#    surveys CDP/browser-state preconditions, fires on encountering them, saves each
#    trigger subject to disk, and spawns headless max-capacity forever-crawler workers
#    (modeled on Forever_crawler_tool_02.txt) to the triggering URL. Each crawler is
#    preconfigured to fire cdp_tools/processes on discovered triggers, headlessly crawls
#    the triggering URL, enqueues and crawls discovered sub-URLs until exhausted,
#    persistently saves the enqueued/seen/done URLs, and splits after 100 URLs are
#    back-enqueued USING REDIS workers (with in-process fallback when Redis unavailable).
#
#    COMBINATION OF IMPLEMENTED PRINCIPLES (consolidated from project components):
#    - Debug-port tether (stacked_cdp_browser.py / cdp_port_tether_max.py): single
#      attach point http://127.0.0.1:<port>; endpoint probe (/json/version,/json/list),
#      WS resolution, durable run manifests/evidence/ACCESS notes, fail-closed per layer,
#      additive dynamic integration of landed phases.
#    - Deterministic harvest engine (cdp_deterministic_harvest_engine.py): precondition-
#      triggered, orderly auto-invocation of catalog tools cdp_01–cdp_118 over observed
#      CDP/browser state (events, DOM/network/storage/shadow DOM/workers/frames), cooldown/
#      max-invocation control, trigger/evidence/state/invocation logs, disk-backed output
#      organization (logs,snapshots,payloads,evidence,state,reports) and feedback chaining.
#    - Workflow/rule engine (cdp_browser_workflow_engine.py): live state model + rule
#      registry (trigger events, precondition predicates/expr, objectives, dependencies,
#      cooldowns, max invocations) with auto-invoke chaining and evidence capture.
#    - Forever crawler v2 (Forever_crawler_tool_02.txt): Redis+Lua atomic claim/enqueue/
#      heartbeat/leader/quorum/recovery, persistent frontier + disk checkpointing, split
#      scaling (Split_Trigger), per-worker/crawler identity, verbose structured logging,
#      CDP tool-plane leverage (cdp_92–cdp_100) with fail-open per stage, in-process
#      consensus fallback, headless crawl/politeness/link extraction patterns.
#    - Harness / session-redis (cdp_harness cdp-fleet-mcp src/session/redis.ts, worker.ts,
#      fleet state concepts): namespaced Redis ops (leases/locks, SSO, heartbeats, worker
#      bus, pub/sub envelopes), Dedicated/Shared worker patterns (t72/t74/t86/t79),
#      typed 90-tool raw-CDP routing and policy/skills registries (implemented where built).
#    - DOM bounty / isolated-world analyzers (cdp_dom_bounty_mcp.py, cdp_101–cdp_118):
#      snapshot/origin/secret/session/cross-frame/worker/heap/bridge analyzers invokable
#      as tool processes against live or captured artifacts.
#    - 118-tool catalog & integrations: cdp_tools/README + integration specs (01–07);
#      raw-CDPSession discipline, capture-first harvest, deterministic outputs.
#
#    Problem: unify implemented, precondition-aware capture and unbounded URL exploration
#    into one always-on, disk-persistent, Redis-scaled crawler that reacts to live browser
#    triggers and fans out safely. Approach: a tethered trigger surveyor + Redis frontier +
#    split-spawn worker pool with per-event trigger/tool firing and evidence persistence.
#    Outputs (high value): run manifest, principles manifest, persistent queue/seen/done
#    state, trigger artifacts, per-crawl evidence/pages, and verbose real-time logs
#    enabling audit/replay/coverage. Save locations: <output_dir>/cdp_forever_tether_<ts>/.
#
#    Three fully implemented configuration alternatives are provided in section 4
#    (DEFAULT_GOOGLE_TETHER, MAX_CAPACITY_CRAWL, PASSIVE_SURVEY) and selectable via --profile.
#    Verbose logging prints to terminal and is saved to disk (tether.log / worker logs).
#    Demo/benchmark: see section 5 / --demo (non-destructive probe) and commented live run.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue as queue_mod
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urljoin, urlparse, urldefrag
from urllib.request import Request, urlopen

try:
    import redis as redis_lib  # type: ignore
except Exception:  # pragma: no cover
    redis_lib = None  # type: ignore

try:
    from websocket import create_connection as _ws_connect  # type: ignore
except Exception:  # pragma: no cover
    _ws_connect = None  # type: ignore

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore

try:
    from bs4 import BeautifulSoup  # type: ignore
except Exception:  # pragma: no cover
    BeautifulSoup = None  # type: ignore

START_TS = time.time()
HOME = Path.home()
TOOLS_DIR = Path(__file__).resolve().parent
RUN_ID = f"forever_tether_{int(START_TS)}"

# 3. CONFIGURATION_KEY (ALL config centralized; output_dir included)
CONFIGURATION_KEY: Dict[str, Any] = {
    "target_url": "https://cloud.browser-use.com",
    "cdp_endpoint": "http://127.0.0.1:9225",
    "output_dir": str(HOME / "cdp_artifacts"),
    "run_subdir_prefix": "cdp_forever_tether",
    "logging": {"verbose": True, "save_log": True, "progress": True},
    # frontier / split / workers
    "redis_enabled": True,
    "redis_url": None,                     # None => REDIS_URL env / project .env / redis://127.0.0.1:6379/0
    "redis_host": "127.0.0.1",
    "redis_port": 6379,
    "redis_db": 0,
    "redis_password": None,
    "redis_namespace": "cdp_forever_tether",
    "split_trigger_backlog": 100,          # split after 100 URLs back-enqueued
    "split_check_interval_s": 2.0,
    "max_workers": 8,
    "base_workers": 1,
    "max_capacity": True,                   # allow scaling up to max_workers
    "worker_poll_timeout_s": 2.0,
    "claim_ttl_s": 120,
    "heartbeat_ttl_s": 30,
    # crawl
    "max_depth": 6,
    "max_pages_total": 0,                  # 0 = until exhausted
    "same_host_only": False,
    "request_timeout_s": 15.0,
    "user_agent": "cdp-forever-tether/1.0 (+target_url_agnostic)",
    "crawl_events_file": None,             # shared event mirror tailed by the launcher's log tab
    "capture_content": True,               # save the crawled object itself (html/json/txt/mhtml)
    "crawl_capture_mhtml": True,           # save an MHTML archive of each crawled page
    "max_triggers_per_page": 3,            # bound tool firing per crawled URL
    "max_concurrent_tool_runs": 2,         # bound MCP tool processes
    "tool_run_timeout_s": 90.0,
    "tool_disable_after_errors": 3,
    "persist_every_n": 10,
    # link engine: cdp reads the LIVE DOM through the debug port (JS/SPA routes), http reads
    # server HTML; auto prefers cdp when the endpoint answers, then falls back to http.
    "crawl_engine": "auto",
    "cdp_page_wait_s": 15.0,
    "cdp_settle_s": 1.0,
    "ingest_links_file": None,             # browser-follow link feed published by the launcher
    "ingest_stop_file": None,              # marker written when the browsed session ends
    "ingest_idle_exit_s": 1800.0,          # with a live feed, give up after this much silence
    "quiet_exit_s": 6.0,                   # exit only after the frontier is drained AND idle
    # precondition survey / firing
    "survey_interval_s": 2.0,
    "fire_cdp_tools_on_trigger": True,
    # Trigger firing is now tool-first: the mapped CDP tools run and save their capture.
    # Spawning a harvest engine per trigger is opt-in (it multiplied processes per page).
    "harvester_on_trigger": False,
    "max_harvest_engines": 4,               # HARD CAP on concurrently live harvest engines (0 = uncapped)
    "harvester_script": "cdp_deterministic_harvest_engine.py",
    "workflow_script": "cdp_browser_workflow_engine.py",
    "trigger_cooldown_s": 10.0,
    # headless spawn
    "headless_workers": True,
}

# 4. ALTERNATIVE CONFIGURATIONS (fully implemented, selectable via --profile)
ALTERNATIVE_CONFIGURATIONS: Dict[str, Dict[str, Any]] = {
    "DEFAULT_GOOGLE_TETHER": {
        **CONFIGURATION_KEY,
        "target_url": "https://www.google.com/",
        "max_workers": 4, "base_workers": 1, "split_trigger_backlog": 100,
    },
    "MAX_CAPACITY_CRAWL": {
        **CONFIGURATION_KEY,
        "target_url": "https://www.google.com/",
        # 16 workers x up to 8 harvest engines per page saturated an 8-thread CPU and
        # leaked hundreds of blocked children; keep worker fan-out under the core count.
        "max_workers": 6, "base_workers": 1, "split_trigger_backlog": 100,
        "max_capacity": True, "max_depth": 8, "max_harvest_engines": 4,
    },
    "PASSIVE_SURVEY": {
        **CONFIGURATION_KEY,
        "target_url": "https://www.google.com/",
        "fire_cdp_tools_on_trigger": False, "harvester_on_trigger": False,
        "base_workers": 0, "max_workers": 0,
    },
}

# Precondition registry (implemented principles from harvest/workflow engines)
PRECONDITION_REGISTRY: List[Dict[str, Any]] = [
    {"name": "CDP_CONNECTED", "expr": "endpoint_reachable", "objective": "CDP endpoint attached; enable all CDP-driven tools"},
    {"name": "DOM_READY", "expr": "page_present", "objective": "Page/DOM available (snapshot/AX/forms/shadow roots)"},
    {"name": "NETWORK_RESPONSE", "expr": "navigation_or_response_observed", "objective": "Capture payloads/headers/timing (harvest engine)"},
    {"name": "STORAGE_PRESENT", "expr": "page_present", "objective": "Cookies/storage/IndexedDB/OPFS opportunities"},
    {"name": "SHADOW_DOM_PRESENT", "expr": "page_present", "objective": "Shadow-root/isolated-world surface (cdp_110 etc.)"},
    {"name": "WORKER_PRESENT", "expr": "page_present", "objective": "Service/Dedicated/Shared workers (cdp_72,106,111)"},
    {"name": "LOGIN_FORM_DETECTED", "expr": "page_present", "objective": "Session/auth transition surfaces (cdp_101,104,118)"},
    {"name": "CROSS_ORIGIN_FRAME", "expr": "page_present", "objective": "Cross-origin/origin-surface mapping (cdp_99,103)"},
]

# Frontier ops are issued directly (not via Lua batches): a batched enqueue stamped the
# first URL's depth onto every sibling, which corrupted crawl depth.

@dataclass
class CrawlItem:
    url: str
    depth: int
    source_url: str = ""
    triggering_precondition: str = ""
    discovered_at: str = ""

# ---------- logging ----------
class RunLogger:
    """Structured logger with an optional shared mirror.

    Worker processes write their own log file, so crawler navigation/trigger/tool events
    never reached the launcher. A mirror file (`--crawl-events-file`) is appended by every
    process and tailed live into the browser's [PORT].log tab.
    """
    def __init__(self, log_path: Path, verbose: bool = True, mirror_path: Optional[Path] = None):
        self.log_path = log_path
        self.verbose = verbose
        self._lock = threading.Lock()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(log_path, "a", encoding="utf-8")
        self.mirror_path = Path(mirror_path) if mirror_path else None
        self._mirror = None
        if self.mirror_path:
            try:
                self.mirror_path.parent.mkdir(parents=True, exist_ok=True)
                self._mirror = open(self.mirror_path, "a", encoding="utf-8")
            except Exception:
                self._mirror = None

    def close(self):
        try: self._fh.close()
        except Exception: pass
        try:
            if self._mirror: self._mirror.close()
        except Exception: pass

    def log(self, level: str, msg: str, **fields: Any) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "msg": msg,
            **fields,
        }
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            if self.verbose:
                print(line, flush=True)
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except Exception:
                pass
            if self._mirror is not None:
                try:
                    self._mirror.write(line + "\n")
                    self._mirror.flush()
                except Exception:
                    pass

    def event(self, *, crawler: str, worker: str, url: str, triggering_precondition: str,
              process_triggered: str, saved_to_disk: str, level: str = "INFO", msg: str = "event", **extra: Any) -> None:
        self.log(level, msg,
                 crawler=crawler, worker=worker, worker_number=worker,
                 url_being_crawled=url, url=url,
                 triggering_precondition_discovered=triggering_precondition,
                 triggering_precondition=triggering_precondition,
                 process_triggered=process_triggered,
                 saved_to_disk=saved_to_disk, **extra)

# ---------- persistence ----------
def _ensure_dirs(root: Path) -> Dict[str, Path]:
    dirs = {k: root / k for k in ["logs", "triggers", "pages", "queue", "evidence", "state", "workers"]}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return dirs


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    tmp.replace(path)


def append_jsonl(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")

# ---------- CDP helpers (lightweight, implemented endpoint contract) ----------
def http_get_json(url: str, timeout: float = 2.0) -> Optional[Any]:
    try:
        req = Request(url, headers={"User-Agent": "cdp-forever-tether"})
        with urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def probe_endpoint(cdp_endpoint: str) -> Dict[str, Any]:
    base = cdp_endpoint.rstrip("/")
    return {"version": http_get_json(base + "/json/version"), "list": http_get_json(base + "/json/list")}


def ensure_scheme(url: str) -> str:
    """`cloud.browser-use.com` is not a URL: without a scheme the fetcher resolves nothing
    and the crawl stops at the seed. Normalize once, everywhere."""
    u = (url or "").strip()
    if not u:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "https://" + u.lstrip("/")
    return u


def _read_env_file(path: Path) -> Optional[str]:
    """Read the REDIS_URL value from a project env file without printing it."""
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


def resolve_redis_url(cfg: Dict[str, Any]) -> str:
    explicit = cfg.get("redis_url")
    if explicit:
        return str(explicit)
    env_url = os.environ.get("REDIS_URL")
    if env_url:
        return env_url
    for name in (".env", ".env.local"):
        v = _read_env_file(TOOLS_DIR / name)
        if v:
            return v
    return f"redis://{cfg.get('redis_host', '127.0.0.1')}:{int(cfg.get('redis_port', 6379))}/{int(cfg.get('redis_db', 0))}"


def parse_redis_url(url: str) -> Dict[str, Any]:
    p = urlparse(url if "://" in url else "redis://" + url)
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


def redis_probe(url: str, timeout: float = 2.0) -> Dict[str, Any]:
    """Dependency-free Redis probe that separates `not_listening` from `auth_required`.

    A running but AUTH-protected redis-server answers `-NOAUTH`; that used to be swallowed
    by a bare `ping()` exception and reported as `redis unavailable`, hiding a healthy
    server. The reply is also what tells the operator which password to supply.
    """
    info = parse_redis_url(url)
    out: Dict[str, Any] = {
        "url": url, "host": info["host"], "port": info["port"], "db": info["db"],
        "username": info["username"], "password": info["password"],
        "auth_present": bool(info["password"]), "status": "unknown", "ok": False,
        "reply": "", "hint": "",
    }

    def _reply(sock) -> str:
        try:
            return sock.recv(256).decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    try:
        import socket as _socket
        with _socket.create_connection((info["host"], info["port"]), timeout=timeout) as s:
            s.settimeout(timeout)
            if info["password"]:
                s.sendall(f"AUTH {info['password']}\r\n".encode("utf-8"))
                first = _reply(s)
                if first.startswith("-ERR") or first.startswith("-WRONGPASS"):
                    out["status"] = "auth_failed"
                    out["reply"] = first[:120]
                    out["hint"] = "redis-server is running but rejected the password; fix REDIS_URL / --redis-url"
                    return out
            s.sendall(b"PING\r\n")
            reply = _reply(s)
            out["reply"] = reply[:120]
            if reply.startswith("+PONG"):
                out["status"] = "ready"
                out["ok"] = True
            elif reply.startswith("-NOAUTH"):
                out["status"] = "auth_required"
                out["hint"] = ("redis-server IS running on this host:port but requires AUTH; supply "
                               "REDIS_URL=redis://:PASSWORD@host:port/db, REDIS_PASSWORD, or --redis-url")
            elif reply.startswith("-"):
                out["status"] = "error"
                out["hint"] = f"unexpected Redis reply: {reply[:80]}"
            else:
                out["status"] = "error"
                out["hint"] = "empty reply on the Redis port"
    except Exception as e:
        out["status"] = "not_listening"
        out["hint"] = f"no Redis server accepting connections ({type(e).__name__}); start redis-server or pass --redis-url"
    return out

# ---------- frontier (Redis + in-process fallback) ----------
class Frontier:
    """Crawl frontier.

    With a REACHABLE, AUTHENTICATED Redis the frontier is shared across worker PROCESSES,
    which is what makes queue-triggered split real. Without Redis the queue lives only in
    this process, so the supervisor must use threads instead of processes: a spawned
    worker used to reload a private snapshot, re-crawl the seed and never report back,
    which looked like `the crawler is stuck on the main target_url`.
    """
    def __init__(self, cfg: Dict[str, Any], state_dir: Path, logger: RunLogger):
        self.cfg = cfg; self.state_dir = state_dir; self.logger = logger
        self.ns = cfg["redis_namespace"]
        self.r = None
        self.shared = False
        self.redis_status = "disabled"
        self.redis_hint = ""
        self._lock = threading.Lock()
        self._queue: deque = deque()
        self._seen: Set[str] = set()
        self._done: Set[str] = set()
        self._depths: Dict[str, int] = {}
        self._claimed: Set[str] = set()
        url = resolve_redis_url(cfg)
        cfg["_redis_url_resolved"] = url
        if cfg.get("redis_enabled"):
            info = redis_probe(url, timeout=2.0)
            self.redis_status = info["status"]
            self.redis_hint = info["hint"]
            logger.log("INFO" if info["ok"] else "WARN", "redis_probe",
                       status=info["status"], host=info["host"], port=info["port"], db=info["db"],
                       auth_present=info["auth_present"], reply=info["reply"], hint=info["hint"])
            if info["ok"]:
                if redis_lib is None:
                    logger.log("WARN", "redis_client_missing",
                               note="redis-server is reachable but redis-py is not installed in this interpreter; "
                                    "using in-process frontier (no cross-process split)")
                else:
                    try:
                        self.r = redis_lib.Redis(
                            host=info["host"], port=info["port"], db=info["db"],
                            username=info["username"], password=info["password"],
                            decode_responses=True, socket_connect_timeout=3,
                            health_check_interval=30,
                        )
                        self.r.ping()
                        self.shared = True
                        logger.log("INFO", "redis_connected", namespace=self.ns, db=info["db"],
                                   split_sharing="cross-process")
                    except Exception as e:
                        self.r = None
                        logger.log("WARN", "redis_connect_failed", error=str(e))
            elif info["status"] == "auth_required":
                logger.log("WARN", "redis_running_but_unauthenticated", hint=info["hint"],
                           note="falling back to in-process threads; queue split stays within this process")
            else:
                logger.log("WARN", "redis_unavailable_fallback", status=info["status"], hint=info["hint"])
        else:
            logger.log("INFO", "redis_disabled", note="in-process frontier (no cross-process split)")
        self._load_persisted()

    def k(self, *p: str) -> str: return ":".join((self.ns, *p))

    def _load_persisted(self):
        snap = self.state_dir / "frontier_state.json"
        if snap.exists():
            try:
                d = json.loads(snap.read_text(encoding="utf-8"))
                self._seen |= set(d.get("seen", []))
                self._done |= set(d.get("done", []))
                self._depths.update({k: int(v) for k, v in (d.get("depths") or {}).items()})
                for u in d.get("queue", []):
                    if u not in self._done:
                        self._queue.append(u)
            except Exception:
                pass

    def persist(self):
        snap = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "queue": list(self._queue)[:200000],
            "seen_count": len(self._seen), "done_count": len(self._done),
            "seen": list(list(self._seen)[-200000:]),
            "done": list(list(self._done)[-200000:]),
            "depths": {k: v for k, v in list(self._depths.items())[-200000:]},
        }
        atomic_write_json(self.state_dir / "frontier_state.json", snap)
        append_jsonl(self.state_dir / "enqueued_urls.jsonl", {"ts": snap["ts"], "queue_len": len(self._queue), "seen": snap["seen_count"], "done": snap["done_count"]})

    def enqueue(self, urls: List[Tuple[str, int]], source_url: str = "") -> int:
        pairs = [(u, int(d)) for u, d in urls if u]
        if not pairs:
            return 0
        added = 0
        if self.shared:
            for u, d in pairs:
                try:
                    if self.r.sismember(self.k("done"), u):
                        continue
                    if int(self.r.sadd(self.k("seen"), u) or 0) == 0:
                        continue
                    # per-URL depth: the previous Lua batch applied the FIRST depth to every
                    # URL in the batch, corrupting the crawl depth of sibling links.
                    self.r.hset(self.k("depths"), u, str(d))
                    self.r.lpush(self.k("queue"), u)
                    added += 1
                    append_jsonl(self.state_dir / "enqueued_urls.jsonl",
                                 {"ts": datetime.now(timezone.utc).isoformat(), "url": u, "depth": d,
                                  "source_url": source_url, "via": "redis"})
                except Exception as e:
                    self.logger.log("WARN", "redis_enqueue_failed", url=u, error=str(e))
            return added
        with self._lock:
            for u, d in pairs:
                if u in self._seen or u in self._done:
                    continue
                self._seen.add(u); self._depths[u] = d; self._queue.append(u); added += 1
                append_jsonl(self.state_dir / "enqueued_urls.jsonl",
                             {"ts": datetime.now(timezone.utc).isoformat(), "url": u, "depth": d,
                              "source_url": source_url, "via": "memory"})
        return added

    def claim(self, worker_id: str, timeout_s: float) -> Optional[Tuple[str, int]]:
        if self.shared:
            try:
                item = self.r.brpop(self.k("queue"), timeout=max(1, int(timeout_s)))
                if not item:
                    return None
                url = item[1]
                if self.r.sismember(self.k("done"), url):
                    return None
                self.r.sadd(self.k("claimed"), url)
                self.r.hset(self.k("claim_owner"), url, worker_id)
                self.r.hset(self.k("claim_ts"), url, str(time.time()))
                depth = int(self.r.hget(self.k("depths"), url) or 0)
                return (url, depth)
            except Exception as e:
                self.logger.log("WARN", "redis_claim_failed", error=str(e))
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            with self._lock:
                if self._queue:
                    url = self._queue.popleft()
                    if url in self._done:
                        continue
                    self._claimed.add(url)
                    return (url, self._depths.get(url, 0))
            time.sleep(0.2)
        return None

    def complete(self, url: str, worker_id: str):
        if self.shared:
            try:
                pipe = self.r.pipeline()
                pipe.srem(self.k("claimed"), url)
                pipe.hdel(self.k("claim_owner"), url); pipe.hdel(self.k("claim_ts"), url)
                pipe.sadd(self.k("done"), url); pipe.execute()
            except Exception:
                pass
            return
        with self._lock:
            self._claimed.discard(url); self._done.add(url)

    def backlog_size(self) -> int:
        return int(self.counts().get("queue", 0))

    def counts(self) -> Dict[str, int]:
        if self.shared:
            try:
                return {
                    "queue": int(self.r.llen(self.k("queue")) or 0),
                    "seen": int(self.r.scard(self.k("seen")) or 0),
                    "done": int(self.r.scard(self.k("done")) or 0),
                    "claimed": int(self.r.scard(self.k("claimed")) or 0),
                }
            except Exception as e:
                self.logger.log("WARN", "redis_counts_failed", error=str(e))
        with self._lock:
            return {"queue": len(self._queue), "seen": len(self._seen),
                    "done": len(self._done), "claimed": len(self._claimed)}

# ---------- crawl / extraction ----------
def normalize_url(base: str, href: str) -> Optional[str]:
    try:
        u = urljoin(base, href)
        u, _ = urldefrag(u)
        p = urlparse(u)
        if p.scheme not in ("http", "https"): return None
        return u
    except Exception:
        return None


def extract_links(url: str, body: str, same_host_only: bool) -> List[str]:
    host = urlparse(url).netloc
    out: List[str] = []
    if BeautifulSoup is not None:
        try:
            soup = BeautifulSoup(body, "html.parser")
            for a in soup.find_all("a", href=True):
                nu = normalize_url(url, a.get("href", ""))
                if not nu: continue
                if same_host_only and urlparse(nu).netloc != host: continue
                out.append(nu)
        except Exception:
            pass
    else:
        for m in re.finditer(r'href=["\']([^"\'>\s]+)', body or "", re.I):
            nu = normalize_url(url, m.group(1))
            if not nu: continue
            if same_host_only and urlparse(nu).netloc != host: continue
            out.append(nu)
    # dedupe preserve order
    seen=set(); res=[]
    for u in out:
        if u in seen: continue
        seen.add(u); res.append(u)
    return res


def fetch_page(url: str, timeout: float, ua: str) -> Tuple[int, str, str]:
    headers = {"User-Agent": ua, "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"}
    try:
        if requests is not None:
            r = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
            ctype = r.headers.get("Content-Type", "")
            text = r.text if ("text" in ctype or "html" in ctype or "json" in ctype or not ctype) else ""
            return r.status_code, ctype, text[:2_000_000]
        req = Request(url, headers=headers)
        with urlopen(req, timeout=timeout) as resp:
            ctype = resp.headers.get("Content-Type", "")
            raw = resp.read(2_000_000)
            text = raw.decode("utf-8", errors="replace") if ("text" in ctype or "html" in ctype or "json" in ctype or not ctype) else ""
            return getattr(resp, "status", 200), ctype, text
    except Exception:
        return 0, "", ""


def _html_title(body: str) -> str:
    if not body:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:300] if m else ""


class CdpPageLinkReader:
    """Read a page through the live browser so JS-rendered/SPA navigation is crawlable.

    The HTTP fetcher only sees server HTML. On a client-rendered site that is a shell with
    no anchors, so link discovery returned zero and the crawl never left the seed (the
    reported `crawler sticks to the main target_url`). This opens a real tab on the shared
    debug port (same cookies/session as the browser), waits for document.readyState plus a
    router settle window, extracts anchors from the LIVE DOM, then closes the tab.
    """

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
  return JSON.stringify({url: location.href, title: document.title, ready: document.readyState,
                         links: out.slice(0, 2000), nodes: document.getElementsByTagName('*').length});
})()
"""
    STATE_JS = ("JSON.stringify({ready: document.readyState, url: location.href, "
                "nodes: document.getElementsByTagName('*').length})")

    def __init__(self, cdp_endpoint: str, wait_s: float = 15.0, settle_s: float = 1.0,
                 logger: Optional[RunLogger] = None, capture_mhtml: bool = True):
        self.base = cdp_endpoint.rstrip("/")
        self.wait_s = float(wait_s)
        self.settle_s = float(settle_s)
        self.logger = logger
        self.capture_mhtml = bool(capture_mhtml)
        self._lock = threading.Lock()
        self._ws = None
        self._tab_id = ""
        self._mid = 0

    def available(self) -> bool:
        return _ws_connect is not None and bool(http_get_json(self.base + "/json/version", 1.5))

    @staticmethod
    def _cmd(ws, mid: int, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> dict:
        ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"{method}: timeout")
            ws.settimeout(max(0.2, remaining))
            raw = ws.recv()
            if not raw:
                raise RuntimeError(f"{method}: socket closed")
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if msg.get("id") != mid:
                continue
            if "error" in msg:
                raise RuntimeError(f"{method}: {msg['error']}")
            return msg.get("result", {}) or {}

    def _ensure_tab(self):
        """Reuse one crawl tab: crawling N sub-URLs must not create N tabs."""
        if self._ws is not None:
            return self._ws
        endpoint = f"{self.base}/json/new?{quote('about:blank', safe=':/?&=#%')}"
        tab = None
        for method in ("PUT", "GET"):
            try:
                with urlopen(Request(endpoint, method=method), timeout=5.0) as resp:
                    tab = json.loads(resp.read().decode("utf-8", errors="replace"))
                break
            except Exception:
                continue
        if not tab or not tab.get("webSocketDebuggerUrl"):
            raise RuntimeError("cannot open the crawl tab")
        self._tab_id = str(tab.get("id") or "")
        ws = _ws_connect(tab["webSocketDebuggerUrl"], timeout=15.0, enable_multithread=True)
        for domain in ("Page.enable", "Runtime.enable"):
            self._mid += 1
            try:
                self._cmd(ws, self._mid, domain, {}, 8.0)
            except Exception:
                pass
        self._ws = ws
        if self.logger:
            self.logger.log("INFO", "crawl_tab_ready", target_id=self._tab_id,
                            note="one dedicated tab reused for every crawled URL (no per-URL tabs)")
        return ws

    def _reset(self) -> None:
        try:
            if self._ws is not None:
                self._ws.close()
        except Exception:
            pass
        self._ws = None
        if self._tab_id:
            try:
                urlopen(Request(f"{self.base}/json/close/{self._tab_id}", method="GET"), timeout=3.0).read()
            except Exception:
                pass
        self._tab_id = ""

    def _navigate(self, ws, url: str) -> None:
        self._mid += 1
        self._cmd(ws, self._mid, "Page.navigate", {"url": url}, 20.0)

    def read(self, url: str) -> Optional[Dict[str, Any]]:
        """Navigate the single crawl tab to `url` and capture the live object."""
        with self._lock:
            try:
                ws = self._ensure_tab()
                self._navigate(ws, url)
                state: Dict[str, Any] = {}
                deadline = time.time() + self.wait_s
                while time.time() < deadline:
                    self._mid += 1
                    try:
                        res = self._cmd(ws, self._mid, "Runtime.evaluate",
                                        {"expression": self.STATE_JS, "returnByValue": True}, 8.0)
                        raw = (res.get("result") or {}).get("value")
                        if isinstance(raw, str):
                            state = json.loads(raw)
                    except Exception:
                        state = {}
                    if state.get("ready") == "complete" and int(state.get("nodes") or 0) > 5:
                        break
                    time.sleep(0.3)
                if self.settle_s:
                    time.sleep(self.settle_s)  # let client-side routing paint its links
                self._mid += 1
                res = self._cmd(ws, self._mid, "Runtime.evaluate",
                                {"expression": self.EXTRACT_JS, "returnByValue": True}, 15.0)
                raw = (res.get("result") or {}).get("value")
                data = json.loads(raw) if isinstance(raw, str) else {}
                html_text = ""
                try:
                    self._mid += 1
                    dom = self._cmd(ws, self._mid, "Runtime.evaluate",
                                    {"expression": "document.documentElement.outerHTML",
                                     "returnByValue": True}, 20.0)
                    html_text = ((dom.get("result") or {}).get("value")) or ""
                except Exception:
                    html_text = ""
                mhtml = ""
                if self.capture_mhtml:
                    try:
                        self._mid += 1
                        snap = self._cmd(ws, self._mid, "Page.captureSnapshot", {"format": "mhtml"}, 25.0)
                        mhtml = snap.get("data") or ""
                    except Exception:
                        mhtml = ""
                return {"url": data.get("url") or url, "title": data.get("title") or "",
                        "links": data.get("links") or [], "nodes": int(data.get("nodes") or 0),
                        "ready": data.get("ready"), "status": 200, "engine": "cdp",
                        "html": html_text, "mhtml": mhtml}
            except Exception as e:
                if self.logger:
                    self.logger.log("WARN", "cdp_read_failed", url=url, error=str(e))
                self._reset()
                return None


_CDP_READER_LOCK = threading.Lock()
_CDP_READER: Dict[str, Any] = {}  # endpoint -> {"reader": CdpPageLinkReader|None, "checked": ts}
_CDP_RECHECK_S = 30.0


def _get_cdp_reader(cfg: Dict[str, Any], logger: Optional[RunLogger] = None) -> Optional[CdpPageLinkReader]:
    if str(cfg.get("crawl_engine") or "auto") == "http":
        return None
    endpoint = str(cfg.get("cdp_endpoint") or "")
    if not endpoint:
        return None
    with _CDP_READER_LOCK:
        entry = _CDP_READER.get(endpoint)
        now = time.time()
        if entry is None or (entry.get("reader") is None and now - float(entry.get("checked") or 0) > _CDP_RECHECK_S):
            reader = CdpPageLinkReader(endpoint, wait_s=float(cfg.get("cdp_page_wait_s", 15.0)),
                                       settle_s=float(cfg.get("cdp_settle_s", 1.0)), logger=logger,
                                       capture_mhtml=bool(cfg.get("crawl_capture_mhtml", True)))
            reader = reader if reader.available() else None
            entry = {"reader": reader, "checked": now}
            _CDP_READER[endpoint] = entry
            if logger is not None:
                logger.log("INFO" if reader else "WARN", "cdp_engine_status",
                           endpoint=endpoint, available=bool(reader),
                           note="live-DOM link extraction" if reader else "debug port unreachable or websocket-client missing; using HTTP fetch")
        if entry.get("reader") is not None and logger is not None:
            entry["reader"].logger = logger
        return entry.get("reader")

# ---------- preconditions / triggers ----------
def detect_preconditions(probe: Dict[str, Any], url: str) -> List[Dict[str, Any]]:
    hits = []
    endpoint_ok = bool(probe.get("version"))
    targets = probe.get("list") or []
    page_targets = [t for t in targets if isinstance(t, dict) and t.get("type") == "page"] if isinstance(targets, list) else []
    page_present = len(page_targets) > 0
    ctx = {"endpoint_reachable": endpoint_ok, "page_present": page_present, "navigation_or_response_observed": page_present}
    for p in PRECONDITION_REGISTRY:
        if ctx.get(p["expr"], False):
            hits.append({"precondition": p["name"], "objective": p["objective"], "url": url, "page_targets": len(page_targets)})
    return hits


# Trigger -> CDP tool routing. A trigger exists to INITIALISE tools, so each precondition
# names the tool that harvests/captures the object that produced it.
TRIGGER_TOOL_MAP: Dict[str, List[str]] = {
    "CDP_CONNECTED": ["cdp_34_dom_snapshot_diffing"],
    "DOM_READY": ["cdp_34_dom_snapshot_diffing", "cdp_03_axtree_navigation"],
    "NETWORK_RESPONSE": ["cdp_02_live_api_payload_harvesting"],
    "STORAGE_PRESENT": ["cdp_13_indexeddb_harvest", "cdp_12_cookie_trust_token_extraction"],
    "SHADOW_DOM_PRESENT": ["cdp_21_shadow_dom_hook"],
    "WORKER_PRESENT": ["cdp_106_isolated_worker_pool_manager"],
    "LOGIN_FORM_DETECTED": ["cdp_101_session_transition_correlator"],
    "CROSS_ORIGIN_FRAME": ["cdp_103_origin_surface_mapper"],
    "CRAWL_VISIT": ["cdp_34_dom_snapshot_diffing"],
}


def tools_for_precondition(precondition: str) -> List[str]:
    return list(TRIGGER_TOOL_MAP.get(precondition, ["cdp_34_dom_snapshot_diffing"]))


def save_page_content(dirs: Dict[str, Path], url: str, body: str, ctype: str) -> Dict[str, Any]:
    """Persist the crawled object itself, not just crawl metadata."""
    if not body:
        return {}
    ctype = ctype or ""
    if "html" in ctype or body.lstrip()[:1] == "<":
        ext = ".html"
    elif "json" in ctype:
        ext = ".json"
    else:
        ext = ".txt"
    data = body[:4_000_000]
    path = dirs["pages"] / (hashlib.sha1(url.encode()).hexdigest()[:20] + ext)
    try:
        path.write_text(data, encoding="utf-8", errors="replace")
    except Exception:
        return {}
    return {"path": str(path), "bytes": len(data),
            "sha256": hashlib.sha256(data.encode("utf-8", errors="replace")).hexdigest()[:32]}


def save_trigger(dirs: Dict[str, Path], logger: RunLogger, crawler: str, worker: str, url: str,
                 precondition: str, process_triggered: str, subject: Dict[str, Any],
                 tools: Optional[List[str]] = None, saved: Optional[Dict[str, Any]] = None) -> str:
    tid = hashlib.sha1(f"{url}|{precondition}|{time.time()}|{uuid.uuid4()}".encode()).hexdigest()[:16]
    path = dirs["triggers"] / f"trigger_{tid}.json"
    payload = {
        "trigger_id": tid, "ts": datetime.now(timezone.utc).isoformat(),
        "crawler": crawler, "worker": worker, "url": url,
        "triggering_precondition": precondition, "process_triggered": process_triggered,
        "cdp_tools_initialised": tools or tools_for_precondition(precondition),
        "tool_artifact": saved or {},
        "subject": subject,
    }
    atomic_write_json(path, payload)
    append_jsonl(dirs["triggers"] / "triggers.jsonl", {"trigger_id": tid, "url": url, "precondition": precondition, "path": str(path)})
    logger.event(crawler=crawler, worker=worker, url=url, triggering_precondition=precondition,
                 process_triggered=process_triggered, saved_to_disk=str(path), msg="trigger_saved",
                 tools=payload["cdp_tools_initialised"], tool_artifact=saved or {})
    return str(path)


# ---------- harvest engine fan-out guard ----------
# Every trigger used to Popen a harvest engine with stdout=subprocess.PIPE and never
# drain, count, or reap it. Once a child filled the 64 KiB pipe buffer it blocked in
# write() forever, still holding a CDP session, so a long run accumulated hundreds of
# hung processes orphaned to init. Children are now logged to a file and counted.
_HARVEST_LOCK = threading.Lock()
_HARVEST_PROCS: Dict[int, "subprocess.Popen"] = {}


def _reap_harvest_procs() -> None:
    """Forget finished harvest engines so the cap only counts live ones."""
    with _HARVEST_LOCK:
        for pid, p in list(_HARVEST_PROCS.items()):
            if p.poll() is not None:
                _HARVEST_PROCS.pop(pid, None)


def _harvest_slot_available(cap: int) -> bool:
    _reap_harvest_procs()
    if cap <= 0:
        return True  # 0 disables the cap
    with _HARVEST_LOCK:
        return len(_HARVEST_PROCS) < cap


def _live_harvest_count() -> int:
    _reap_harvest_procs()
    with _HARVEST_LOCK:
        return len(_HARVEST_PROCS)


def shutdown_harvest_procs() -> int:
    """Terminate harvest engines fired by this process. Returns count signalled."""
    with _HARVEST_LOCK:
        procs = list(_HARVEST_PROCS.items())
        _HARVEST_PROCS.clear()
    killed = 0
    for _pid, p in procs:
        if p.poll() is None:
            try:
                p.terminate()
                killed += 1
            except Exception:
                pass
    return killed


# ---------- trigger firing: CDP tools first, harvest engines optional ----------
_TOOL_LOCK = threading.Lock()
_TOOL_ERRORS: Dict[str, int] = {}
_TOOL_SEEN: set = set()
_TOOL_SEM: Optional[threading.BoundedSemaphore] = None


def _tool_semaphore(cfg: Dict[str, Any]) -> threading.BoundedSemaphore:
    global _TOOL_SEM
    with _TOOL_LOCK:
        if _TOOL_SEM is None:
            _TOOL_SEM = threading.BoundedSemaphore(max(1, int(cfg.get("max_concurrent_tool_runs") or 1)))
        return _TOOL_SEM


def fire_cdp_tools_for_trigger(cfg: Dict[str, Any], dirs: Dict[str, Path], logger: RunLogger,
                               cdp_endpoint: str, url: str, crawler: str, worker: str,
                               precondition: str,
                               tools: Optional[List[str]] = None) -> Dict[str, Any]:
    """Initialise the CDP tools a trigger maps to and SAVE what they capture.

    One MCP session per trigger: cdp_connect (so the tools act on the live target) then the
    mapped tools. The complete result is written under evidence/. Duplicate
    (url, precondition) pairs are skipped and a repeatedly failing tool is disabled.
    """
    wanted = list(tools or tools_for_precondition(precondition))
    out: Dict[str, Any] = {"tools": wanted, "run": {}, "processes": []}
    if not cfg.get("fire_cdp_tools_on_trigger"):
        out["run"] = {"skipped": "fire_cdp_tools_on_trigger=false"}
        return out
    key = f"{url}|{precondition}"
    limit = int(cfg.get("tool_disable_after_errors") or 3)
    with _TOOL_LOCK:
        if key in _TOOL_SEEN:
            logger.log("DEBUG", "cdp_tool_skipped", url=url, precondition=precondition, reason="duplicate")
            out["run"] = {"skipped": "duplicate_trigger_for_url"}
            return out
        _TOOL_SEEN.add(key)
        active = [t for t in wanted if _TOOL_ERRORS.get(t, 0) < limit]
    if not active:
        out["run"] = {"skipped": "all_tools_disabled", "errors": dict(_TOOL_ERRORS)}
        logger.log("WARN", "cdp_tool_skipped", url=url, precondition=precondition, reason="all_tools_disabled")
        return out
    logger.event(crawler=crawler, worker=worker, url=url, triggering_precondition=precondition,
                 process_triggered=f"cdp_tools:{','.join(active)}", saved_to_disk=str(dirs["evidence"]),
                 msg="cdp_tool_trigger", tools=active, endpoint=cdp_endpoint)
    seq: List[Dict[str, Any]] = [{"tool": "cdp_connect", "args": {"browser_url": cdp_endpoint}},
                                 {"tool": "cdp_status", "args": {}}]
    for t in active:
        seq.append({"tool": t, "args": {"browser_url": cdp_endpoint, "url": url}})
    started = time.time()
    timeout_s = float(cfg.get("tool_run_timeout_s") or 90.0)
    with _tool_semaphore(cfg):
        try:
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "mcp_call.py"), "--quiet",
                 "--sequence", json.dumps(seq), "--timeout", str(int(timeout_s))],
                capture_output=True, text=True, timeout=timeout_s + 20, cwd=str(TOOLS_DIR))
            stdout = (proc.stdout or "").strip()
            try:
                result: Any = json.loads(stdout) if stdout else {"error": (proc.stderr or "")[-2000:]}
            except Exception:
                result = {"raw": stdout[:20000], "stderr": (proc.stderr or "")[-2000:]}
        except subprocess.TimeoutExpired:
            result = {"error": "mcp_timeout"}
        except Exception as e:
            result = {"error": f"{type(e).__name__}: {e}"}
    name = f"tool_{worker}_{precondition}_{int(time.time() * 1000)}.json"
    path = dirs["evidence"] / name
    payload = {"ts": datetime.now(timezone.utc).isoformat(), "url": url, "precondition": precondition,
               "tools": active, "endpoint": cdp_endpoint,
               "duration_s": round(time.time() - started, 2), "result": result}
    atomic_write_json(path, payload)
    results = (result.get("results") or []) if isinstance(result, dict) else []
    failed = [r.get("tool") for r in results if isinstance(r, dict) and not r.get("ok")]
    with _TOOL_LOCK:
        for t in failed:
            if t in ("cdp_connect", "cdp_status"):
                continue
            _TOOL_ERRORS[t] = _TOOL_ERRORS.get(t, 0) + 1
    size = path.stat().st_size if path.exists() else 0
    logger.event(crawler=crawler, worker=worker, url=url, triggering_precondition=precondition,
                 process_triggered=f"cdp_tools:{','.join(active)}", saved_to_disk=str(path),
                 msg="cdp_tool_result", tools=active, ok=not failed, failed_tools=failed,
                 duration_s=payload["duration_s"], bytes=size)
    logger.log("INFO", "trigger_dump", trigger=precondition, file=name, path=str(path),
               bytes=size, artifact="cdp_tool_run", url=url, tools=active)
    out["run"] = {"ok": not failed, "saved": str(path), "failed_tools": failed, "bytes": size}
    out["processes"].append(f"cdp_tools({','.join(active)}) saved={name}")
    return out


def fire_harvest_engine_for_trigger(cfg: Dict[str, Any], dirs: Dict[str, Path], logger: RunLogger, cdp_endpoint: str,
                                    target_url: str, crawler: str, worker: str, precondition: str) -> List[str]:
    triggered: List[str] = []
    env = os.environ.copy(); env["CDP_BROWSER_URL"] = cdp_endpoint
    if cfg.get("harvester_on_trigger"):
        script = TOOLS_DIR / cfg["harvester_script"]
        cap = int(cfg.get("max_harvest_engines") or 0)
        if script.exists() and not _harvest_slot_available(cap):
            # Cap reached: record the intent instead of firing another process.
            logger.log("WARN", "harvest_cap_reached", worker=worker, url=target_url,
                       triggering_precondition=precondition, live_harvesters=_live_harvest_count(), cap=cap)
        elif script.exists():
            out = dirs["evidence"] / f"harvest_{worker}_{int(time.time())}"
            out.mkdir(parents=True, exist_ok=True)
            cmd = [sys.executable, str(script), "--cdp-endpoint", cdp_endpoint, "--target-url", target_url, "--output-dir", str(out)]
            try:
                # Log to a file, never an undrained pipe: a full pipe buffer deadlocks the child.
                with open(out / "harvest_stdout.log", "ab") as harvest_log:
                    p = subprocess.Popen(cmd, stdout=harvest_log, stderr=subprocess.STDOUT, cwd=str(TOOLS_DIR), env=env)
                (out / "process.json").write_text(json.dumps({"pid": p.pid, "cmd": cmd, "precondition": precondition}, indent=2), encoding="utf-8")
                with _HARVEST_LOCK:
                    _HARVEST_PROCS[p.pid] = p
                triggered.append(f"harvest_engine(pid={p.pid})")
                logger.event(crawler=crawler, worker=worker, url=target_url, triggering_precondition=precondition,
                             process_triggered=f"harvest_engine pid={p.pid}", saved_to_disk=str(out), msg="process_triggered",
                             live_harvesters=_live_harvest_count())
            except Exception as e:
                logger.log("WARN", "harvest_spawn_failed", worker=worker, url=target_url, triggering_precondition=precondition, error=str(e))
    return triggered or ["none"]


def fire_triggers(cfg: Dict[str, Any], dirs: Dict[str, Path], logger: RunLogger, cdp_endpoint: str,
                  url: str, crawler: str, worker: str, precondition: str) -> Dict[str, Any]:
    """A trigger initialises tools; the tools capture the triggering object to disk."""
    tools = tools_for_precondition(precondition)
    result = fire_cdp_tools_for_trigger(cfg, dirs, logger, cdp_endpoint, url, crawler, worker, precondition, tools)
    if cfg.get("harvester_on_trigger"):
        result["processes"] += fire_harvest_engine_for_trigger(
            cfg, dirs, logger, cdp_endpoint, url, crawler, worker, precondition)
    return result

# ---------- crawler worker ----------
STOP = threading.Event()

def crawl_worker(worker_id: str, crawler_id: str, cfg: Dict[str, Any], cdp_endpoint: str, dirs: Dict[str, Path],
                 frontier: Frontier, logger: RunLogger):
    processed = 0
    wlog = dirs["workers"] / f"{worker_id}.log.jsonl"
    logger.event(crawler=crawler_id, worker=worker_id, url="", triggering_precondition="WORKER_START",
                 process_triggered="crawl_worker_loop", saved_to_disk=str(wlog), msg="worker_start")
    while not STOP.is_set():
        item = frontier.claim(worker_id, float(cfg["worker_poll_timeout_s"]))
        if not item:
            # exhausted if nothing queued for a while; cooperative exit
            if frontier.backlog_size() == 0:
                time.sleep(1.0)
                if frontier.backlog_size() == 0:
                    break
            continue
        url, depth = item
        try:
            # precondition survey on crawl target (trigger -> fire + save)
            probe = probe_endpoint(cdp_endpoint)
            hits = detect_preconditions(probe, url)
            if not hits:
                hits = [{"precondition": "CRAWL_VISIT", "objective": "page fetch/extract/enqueue", "url": url}]
            tools_initialised: List[str] = []
            for h in hits[: int(cfg.get("max_triggers_per_page") or 3)]:
                fired = fire_triggers(cfg, dirs, logger, cdp_endpoint, url,
                                      crawler_id, worker_id, h["precondition"])
                tools_initialised = sorted(set(tools_initialised) | set(fired.get("tools") or []))
                save_trigger(dirs, logger, crawler_id, worker_id, url, h["precondition"],
                             ";".join(fired.get("processes") or []), h,
                             tools=fired.get("tools") or [], saved=fired.get("run") or {})

            # Link discovery: live DOM through the debug port when possible (JS/SPA links),
            # HTTP body otherwise. Only HTTP bodies used to be read, so client-rendered
            # sites yielded zero links and the crawl never reached subdirectories.
            engine_used = "http"
            status, ctype, body = 0, "", ""
            links: List[str] = []
            title = ""
            result = None
            reader = _get_cdp_reader(cfg, logger)
            if reader is not None:
                result = reader.read(url)
            content: Dict[str, Any] = {}
            if result:
                engine_used = "cdp"
                status = int(result.get("status") or 200)
                ctype = "text/html; live-dom"
                links = result.get("links") or []
                title = result.get("title") or ""
                body = result.get("html") or ""
            else:
                if str(cfg.get("crawl_engine") or "auto") == "cdp":
                    logger.log("WARN", "cdp_engine_unavailable", url=url,
                               hint="debug port unreachable or websocket-client missing; falling back to HTTP")
                status, ctype, body = fetch_page(url, float(cfg["request_timeout_s"]), cfg["user_agent"])
                links = extract_links(url, body, bool(cfg.get("same_host_only"))) if body else []
                title = _html_title(body)
            if bool(cfg.get("capture_content", True)):
                content = save_page_content(dirs, url, body, ctype)
                mhtml = (result or {}).get("mhtml") or ""
                if mhtml:
                    mpath = dirs["pages"] / (hashlib.sha1(url.encode()).hexdigest()[:20] + ".mhtml")
                    try:
                        mpath.write_text(mhtml[:8_000_000], encoding="utf-8")
                        content["mhtml"] = {"path": str(mpath), "bytes": min(len(mhtml), 8_000_000)}
                    except Exception:
                        pass
            trigger_name = hits[0]["precondition"] if hits else "CRAWL_VISIT"
            if content.get("path"):
                logger.log("INFO", "trigger_dump", trigger=trigger_name,
                           file=Path(content["path"]).name, path=content["path"],
                           bytes=content.get("bytes"), artifact="page_content", url=url)
            if isinstance(content.get("mhtml"), dict):
                logger.log("INFO", "trigger_dump", trigger=trigger_name,
                           file=Path(content["mhtml"]["path"]).name,
                           path=content["mhtml"]["path"], bytes=content["mhtml"].get("bytes"),
                           artifact="mhtml", url=url)
            if bool(cfg.get("same_host_only")):
                netloc = urlparse(url).netloc
                links = [lk for lk in links if urlparse(lk).netloc == netloc]
            page_path = dirs["pages"] / (hashlib.sha1(url.encode()).hexdigest()[:20] + ".json")
            # enqueue sub-urls until exhausted
            new_items = []
            if depth < int(cfg["max_depth"]):
                for lk in links:
                    new_items.append((lk, depth + 1))
            added = frontier.enqueue(new_items, source_url=url) if new_items else 0
            atomic_write_json(page_path, {"url": url, "depth": depth, "status": status, "content_type": ctype,
                                          "engine": engine_used, "title": title,
                                          "links_found": len(links), "enqueued": added,
                                          "cdp_tools_initialised": tools_initialised,
                                          "content": content,
                                          "ts": datetime.now(timezone.utc).isoformat()})
            append_jsonl(wlog, {"url": url, "status": status, "links": len(links), "enqueued": added,
                                "engine": engine_used, "content": content.get("path")})
            logger.event(crawler=crawler_id, worker=worker_id, url=url,
                         triggering_precondition=hits[0]["precondition"] if hits else "CRAWL_VISIT",
                         process_triggered=f"{engine_used}_fetch+extract+enqueue",
                         saved_to_disk=str(page_path), msg="crawl_navigation",
                         status=status, links=len(links), enqueued=added, depth=depth,
                         engine=engine_used, title=title,
                         cdp_tools=tools_initialised,
                         content_saved=content.get("path"), content_bytes=content.get("bytes"),
                         backlog=frontier.backlog_size())
        except Exception as e:
            logger.log("ERROR", "crawl_error", crawler=crawler_id, worker=worker_id, url=url, error=str(e))
        finally:
            frontier.complete(url, worker_id)
            processed += 1
            if processed % int(cfg["persist_every_n"]) == 0:
                frontier.persist()
        if int(cfg.get("max_pages_total") or 0) > 0 and processed >= int(cfg["max_pages_total"]):
            break
    frontier.persist()
    logger.event(crawler=crawler_id, worker=worker_id, url="", triggering_precondition="WORKER_DONE",
                 process_triggered="crawl_worker_exit", saved_to_disk=str(wlog), msg="worker_done", processed=processed)

# ---------- supervisor / splitter ----------
def run_supervisor(cfg: Dict[str, Any], cdp_endpoint: str, target_url: str, dirs: Dict[str, Path], logger: RunLogger):
    frontier = Frontier(cfg, dirs["queue"], logger)
    # seed
    target_url = ensure_scheme(target_url)
    frontier.enqueue([(target_url, 0)], source_url="seed")
    frontier.persist()
    logger.log("INFO", "seeded", target_url=target_url, cdp_endpoint=cdp_endpoint, counts=frontier.counts(),
               shared_frontier=frontier.shared, redis_status=frontier.redis_status,
               crawl_engine=cfg.get("crawl_engine"), ingest_links_file=cfg.get("ingest_links_file"))

    crawler_id = f"crawler-{RUN_ID}"
    worker_seq = {"n": 0}
    lock = threading.Lock()
    procs: Dict[str, Any] = {}
    threads: Dict[str, Any] = {}

    def active_workers() -> int:
        for wid, p in list(procs.items()):
            if p.poll() is not None:
                procs.pop(wid, None)
        for wid, t in list(threads.items()):
            if not t.is_alive():
                threads.pop(wid, None)
        return len(procs) + len(threads)

    def spawn_worker(reason: str, trigger_url: str = target_url, trigger_pre: str = "SPAWN"):
        with lock:
            if active_workers() >= int(cfg["max_workers"]):
                return None
            worker_seq["n"] += 1
            wid = f"worker-{worker_seq['n']}"
        if frontier.shared:
            # Redis-backed shared frontier -> real cross-process split.
            cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", "--worker-id", wid,
                   "--crawler-id", crawler_id, "--target-url", trigger_url, "--cdp-endpoint", cdp_endpoint,
                   "--run-dir", str(dirs["root"]), "--profile", cfg.get("_profile_name", "DEFAULT_GOOGLE_TETHER"),
                   "--engine", str(cfg.get("crawl_engine") or "auto")]
            if cfg.get("_redis_url_resolved"):
                cmd += ["--redis-url", str(cfg["_redis_url_resolved"])]
            try:
                out = open(dirs["workers"] / f"{wid}.stdout.log", "ab")
                p = subprocess.Popen(cmd, cwd=str(TOOLS_DIR), env=os.environ.copy(),
                                     stdout=out, stderr=subprocess.STDOUT)
                procs[wid] = p
                logger.event(crawler=crawler_id, worker=wid, url=trigger_url, triggering_precondition=trigger_pre,
                             process_triggered=f"spawn_crawler_process pid={p.pid} reason={reason}",
                             saved_to_disk=str(dirs["workers"] / f"{wid}.spawn.json"), msg="worker_spawned",
                             mode="process", shared_frontier=True)
                atomic_write_json(dirs["workers"] / f"{wid}.spawn.json",
                                  {"worker": wid, "pid": p.pid, "cmd": cmd, "reason": reason, "mode": "process"})
                return wid
            except Exception as e:
                logger.log("ERROR", "spawn_failed", worker=wid, error=str(e), url=trigger_url)
                return None
        # No shared frontier: threads share THIS in-process queue. A spawned process would
        # reload a private snapshot, re-crawl the seed and never report progress back - the
        # exact symptom of `the crawler sticks to the main target_url`.
        t = threading.Thread(target=crawl_worker,
                             args=(wid, crawler_id, cfg, cdp_endpoint, dirs, frontier, logger),
                             name=wid, daemon=True)
        threads[wid] = t
        t.start()
        logger.event(crawler=crawler_id, worker=wid, url=trigger_url, triggering_precondition=trigger_pre,
                     process_triggered=f"spawn_crawler_thread reason={reason}",
                     saved_to_disk=str(dirs["workers"] / f"{wid}.spawn.json"), msg="worker_spawned",
                     mode="thread", shared_frontier=False)
        atomic_write_json(dirs["workers"] / f"{wid}.spawn.json",
                          {"worker": wid, "reason": reason, "mode": "thread"})
        return wid

    # ---- browser-follow ingest: URLs the live browser actually discovered ----
    ingest_path = Path(str(cfg["ingest_links_file"])) if cfg.get("ingest_links_file") else None
    ingest_state: Dict[str, Any] = {"pos": 0, "seen": set()}

    def ingest_browse_links() -> int:
        if ingest_path is None:
            return 0
        try:
            if not ingest_path.exists():
                return 0
            size = ingest_path.stat().st_size
            if size < int(ingest_state["pos"]):
                ingest_state["pos"] = 0
            if size == int(ingest_state["pos"]):
                return 0
            with open(ingest_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(int(ingest_state["pos"]))
                chunk = f.read(262144)
                ingest_state["pos"] = f.tell()
        except Exception:
            return 0
        items: List[Tuple[str, int]] = []
        for line in chunk.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            u = ensure_scheme(str(obj.get("url") or ""))
            if not u or u in ingest_state["seen"]:
                continue
            ingest_state["seen"].add(u)
            items.append((u, int(obj.get("depth") or 1)))
        if not items:
            return 0
        added = frontier.enqueue(items, source_url="browser-follow")
        logger.log("INFO", "browse_links_ingested", discovered=len(items), enqueued=added, file=str(ingest_path),
                   backlog=frontier.backlog_size())
        return added

    # base workers
    for _ in range(int(cfg.get("base_workers", 1))):
        spawn_worker("base", target_url, "BASE_START")

    stop_file = Path(str(cfg["ingest_stop_file"])) if cfg.get("ingest_stop_file") else None

    # persistent browsing / precondition survey loop (tether)
    last_survey = 0.0
    last_split_check = 0.0
    last_queue_view: Dict[str, int] = {}
    last_activity = time.time()
    last_ingest = time.time()
    seen_trigger_keys: Set[str] = set()
    try:
        while not STOP.is_set():
            now = time.time()
            # URLs discovered by the followed browser become crawl work.
            ingested = ingest_browse_links()
            if ingested > 0:
                last_activity = now
                last_ingest = now

            # survey trigger preconditions on live browsing endpoint
            if now - last_survey >= float(cfg["survey_interval_s"]):
                last_survey = now
                probe = probe_endpoint(cdp_endpoint)
                hits = detect_preconditions(probe, target_url)
                for h in hits:
                    key = f"{h['precondition']}|{target_url}"
                    if key in seen_trigger_keys:
                        continue
                    seen_trigger_keys.add(key)
                    fired = fire_triggers(cfg, dirs, logger, cdp_endpoint, target_url,
                                          crawler_id, "surveyor", h["precondition"])
                    save_trigger(dirs, logger, crawler_id, "surveyor", target_url, h["precondition"],
                                 ";".join(fired.get("processes") or []), h,
                                 tools=fired.get("tools") or [], saved=fired.get("run") or {})
                    if cfg.get("max_capacity") and h["precondition"] in ("CDP_CONNECTED", "DOM_READY", "NETWORK_RESPONSE", "LOGIN_FORM_DETECTED", "CRAWL_VISIT", "STORAGE_PRESENT"):
                        spawn_worker("trigger_spawn", target_url, h["precondition"])

            # queue-triggered scale-out + drain keep-alive
            if now - last_split_check >= float(cfg["split_check_interval_s"]):
                last_split_check = now
                counts = frontier.counts()
                backlog = int(counts.get("queue", 0))
                active = active_workers()
                split_trigger = int(cfg["split_trigger_backlog"])
                if backlog > 0 and active == 0:
                    # A worker that exits must not strand a non-empty queue.
                    spawn_worker(f"queue_drain backlog={backlog}", target_url, "QUEUE_DRAIN")
                    last_activity = now
                if backlog >= split_trigger and active < int(cfg["max_workers"]):
                    before = active
                    spawn_worker(f"split_backlog>={split_trigger} backlog={backlog}", target_url, "QUEUE_BACKLOG_SPLIT")
                    logger.log("INFO", "split_triggered", backlog=backlog, trigger=split_trigger,
                               workers_before=before, workers_after=active_workers(),
                               max_workers=cfg["max_workers"], shared_frontier=frontier.shared,
                               note="cross-process split" if frontier.shared else "in-process split (no shared Redis)")
                if last_queue_view.get("queue") != backlog and backlog > 0:
                    logger.log("DEBUG", "queue_trigger_view", backlog=backlog, split_trigger=split_trigger,
                               active_workers=active, **counts)
                last_queue_view = dict(counts)
                logger.log("DEBUG", "tether_status", backlog=backlog, active_workers=active,
                           shared_frontier=frontier.shared, **counts)
                frontier.persist()
                if backlog > 0 or int(counts.get("claimed", 0)) > 0 or active > 0:
                    last_activity = now
                quiet_s = float(cfg.get("quiet_exit_s", 6.0))
                if ingest_path is not None:
                    # A live browser-follow feed means the crawl must outlive the seed
                    # frontier: it exits only when the session ends (stop marker) or the
                    # feed has been silent for ingest_idle_exit_s.
                    if stop_file is not None and stop_file.exists():
                        logger.log("INFO", "ingest_stop_marker_seen", stop_file=str(stop_file), **counts)
                        break
                    if (now - last_ingest) >= float(cfg.get("ingest_idle_exit_s", 1800.0)):
                        logger.log("INFO", "ingest_idle_exit", idle_s=round(now - last_ingest, 1), **counts)
                        break
                elif backlog == 0 and active == 0 and int(counts.get("seen", 0)) > 0 and (now - last_activity) >= quiet_s:
                    logger.log("INFO", "frontier_exhausted", quiet_s=quiet_s, **counts)
                    break
            time.sleep(0.5)
    finally:
        STOP.set()
        fired = shutdown_harvest_procs()
        if fired:
            logger.log("INFO", "harvest_procs_terminated", count=fired)
        for wid, p in procs.items():
            if p.poll() is None:
                try: p.terminate()
                except Exception: pass
        frontier.persist()
        manifest = {
            "run_id": RUN_ID, "target_url": target_url, "cdp_endpoint": cdp_endpoint,
            "output_dir": str(dirs["root"]), "counts": frontier.counts(),
            "workers_spawned": int(worker_seq["n"]), "workers_mode": "process" if frontier.shared else "thread",
            "split_trigger_backlog": cfg["split_trigger_backlog"], "redis_namespace": cfg["redis_namespace"],
            "redis_status": frontier.redis_status, "shared_frontier": frontier.shared,
            "redis_hint": frontier.redis_hint, "crawl_engine": cfg.get("crawl_engine"),
            "ingest_links_file": str(ingest_path) if ingest_path else None,
            "ended": datetime.now(timezone.utc).isoformat(),
        }
        atomic_write_json(dirs["root"] / "run_manifest.json", manifest)
        logger.log("INFO", "run_complete", **manifest)

# ---------- worker entry ----------
def run_worker_mode(cfg: Dict[str, Any], cdp_endpoint: str, target_url: str, run_dir: Path, worker_id: str, crawler_id: str):
    dirs = _ensure_dirs(run_dir)
    dirs["root"] = run_dir
    logger = RunLogger(run_dir / "logs" / f"{worker_id}.log",
                       verbose=bool(cfg.get("logging", {}).get("verbose", True)),
                       mirror_path=cfg.get("crawl_events_file"))
    frontier = Frontier(cfg, dirs["queue"], logger)
    try:
        crawl_worker(worker_id, crawler_id, cfg, cdp_endpoint, dirs, frontier, logger)
    finally:
        # Don't leave fired harvest engines behind when this worker exits.
        shutdown_harvest_procs()
        logger.close()

# ---------- principles manifest ----------
def write_principles_manifest(path: Path, cfg: Dict[str, Any]):
    manifest = {
        "target_url_agnostic": True,
        "default_target_url": "https://www.google.com/",
        "implemented_principles_combined": [
            "debug_port_tether: single CDP endpoint attach/probe (/json/version,/json/list), ws resolution, durable manifests (stacked_cdp_browser, cdp_port_tether_max)",
            "precondition_triggered_harvest: survey browser/CDP state, evaluate predicates, auto-invoke cdp_01-cdp_118, cooldown/max, trigger+evidence+state+invocation logs (cdp_deterministic_harvest_engine, cdp_browser_workflow_engine)",
            "redis_coordinated_frontier: LPUSH/RPOP/BRPOP queue + seen/done/depths/claimed, Lua atomic claim/enqueue, heartbeat/claim recovery concepts, in-process fallback (Forever_crawler_tool_02, harness session/redis)",
            "split_scaling: split after split_trigger_backlog (100) using Redis workers/shared frontier up to max_workers (modeled on Split_Trigger/crawler_split)",
            "persistent_browsing_and_disk: append-only/persisted queue state, trigger subjects, page/evidence artifacts, logs for all navigation/crawl",
            "headless_forever_crawler_workers: spawned per trigger/backlog, crawl+extract+enqueue until exhausted, preconfigured fire-on-trigger tool/process dispatch",
            "cdp_tool_plane_and_analyzers: fleet harness (raw CDP 90-tool typed routing, when built), dom_bounty_mcp, cdp_101-cdp_118 isolated-world/origin/secret/session analyzers",
            "observability: real-time verbose structured logs to terminal and disk with crawler/worker, url, triggering_precondition, process_triggered, saved_to_disk",
        ],
        "precondition_registry": PRECONDITION_REGISTRY,
        "config": cfg,
    }
    atomic_write_json(path, manifest)

# ---------- main ----------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CDP Forever Tether Crawler (target_url agnostic, Redis-split, precondition-triggered)")
    ap.add_argument("--target-url", default=CONFIGURATION_KEY["target_url"], help="Target URL (default: https://www.google.com/)")
    ap.add_argument("--cdp-endpoint", default=CONFIGURATION_KEY["cdp_endpoint"], help="Debugging-ported CDP endpoint, e.g. http://127.0.0.1:9222")
    ap.add_argument("--output-dir", default=CONFIGURATION_KEY["output_dir"], help="Designated output directory root")
    ap.add_argument("--profile", default="DEFAULT_GOOGLE_TETHER", choices=list(ALTERNATIVE_CONFIGURATIONS.keys()))
    ap.add_argument("--max-workers", type=int, default=None)
    ap.add_argument("--max-harvest-engines", type=int, default=None,
                    help="Hard cap on concurrently live harvest engine processes (0 = uncapped)")
    ap.add_argument("--split-trigger", type=int, default=None, help="Backlog size to trigger split (default 100)")
    ap.add_argument("--engine", choices=["auto", "cdp", "http"], default=None,
                    help="Link discovery engine: cdp reads the live DOM through the debug port (JS/SPA), http reads server HTML")
    ap.add_argument("--ingest-links-file", default=None,
                    help="JSONL feed of URLs discovered by browser-follow; new URLs are enqueued and crawled")
    ap.add_argument("--ingest-stop-file", default=None,
                    help="Marker file whose appearance ends an ingest-fed crawl")
    ap.add_argument("--crawl-events-file", default=None,
                    help="Shared append-only event feed (tailed live into the browser log tab)")
    ap.add_argument("--redis-url", default=None,
                    help="redis://[:PASSWORD@]host:port/db (default: REDIS_URL env / project .env)")
    ap.add_argument("--no-redis", action="store_true")
    ap.add_argument("--no-fire", action="store_true", help="Do not fire harvest engines/tool intents on triggers (survey only)")
    ap.add_argument("--demo", action="store_true", help="Non-destructive probe + principles/phase inventory only")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--worker-id", default="worker-1")
    ap.add_argument("--crawler-id", default=f"crawler-{RUN_ID}")
    ap.add_argument("--run-dir", default=None)
    args = ap.parse_args(argv)

    cfg = dict(ALTERNATIVE_CONFIGURATIONS.get(args.profile, CONFIGURATION_KEY))
    cfg["_profile_name"] = args.profile
    cfg["target_url"] = ensure_scheme(args.target_url)
    cfg["cdp_endpoint"] = args.cdp_endpoint
    cfg["output_dir"] = args.output_dir
    if args.max_workers is not None: cfg["max_workers"] = args.max_workers
    if args.max_harvest_engines is not None: cfg["max_harvest_engines"] = args.max_harvest_engines
    if args.split_trigger is not None: cfg["split_trigger_backlog"] = args.split_trigger
    if args.engine: cfg["crawl_engine"] = args.engine
    if args.ingest_links_file: cfg["ingest_links_file"] = args.ingest_links_file
    if args.ingest_stop_file: cfg["ingest_stop_file"] = args.ingest_stop_file
    if args.crawl_events_file: cfg["crawl_events_file"] = args.crawl_events_file
    if args.redis_url: cfg["redis_url"] = args.redis_url
    if args.no_redis: cfg["redis_enabled"] = False
    if args.no_fire:
        cfg["fire_cdp_tools_on_trigger"] = False
        cfg["harvester_on_trigger"] = False

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = Path(args.run_dir) if args.run_dir else (Path(cfg["output_dir"]) / f"{cfg['run_subdir_prefix']}_{ts}")
    dirs = _ensure_dirs(root); dirs["root"] = root
    logger = RunLogger(root / "logs" / "tether.log", verbose=bool(cfg.get("logging", {}).get("verbose", True)),
                       mirror_path=cfg.get("crawl_events_file"))
    write_principles_manifest(root / "principles_manifest.json", cfg)

    logger.log("INFO", "start", target_url=cfg["target_url"], cdp_endpoint=cfg["cdp_endpoint"], profile=args.profile,
               split_trigger_backlog=cfg["split_trigger_backlog"], max_workers=cfg["max_workers"], output_dir=str(root),
               crawl_engine=cfg.get("crawl_engine"), ingest_links_file=cfg.get("ingest_links_file"),
               redis_probe=redis_probe(resolve_redis_url(cfg))["status"])

    if args.demo:
        probe = probe_endpoint(cfg["cdp_endpoint"])
        rinfo = redis_probe(resolve_redis_url(cfg))
        summary = {"demo": True, "probe": probe, "principles_manifest": str(root / "principles_manifest.json"),
                   "output_dir": str(root), "log": str(root / "logs" / "tether.log"),
                   "redis": {k: rinfo[k] for k in ("status", "ok", "host", "port", "db", "auth_present", "hint")},
                   "config": {k: cfg[k] for k in ("target_url","cdp_endpoint","split_trigger_backlog","max_workers","redis_enabled","redis_namespace","crawl_engine","ingest_links_file")}}
        atomic_write_json(root / "demo_probe.json", summary)
        print(json.dumps(summary, indent=2, default=str))
        logger.log("INFO", "demo_complete", saved_to_disk=str(root / "demo_probe.json"))
        logger.close()
        print(f"[done] outputs saved: {root} (log: {root/'logs'/'tether.log'}, principles: {root/'principles_manifest.json'})", flush=True)
        return 0

    if args.worker:
        run_worker_mode(cfg, cfg["cdp_endpoint"], cfg["target_url"], root, args.worker_id, args.crawler_id)
        return 0

    def _sig(*_a): STOP.set()
    try:
        signal.signal(signal.SIGINT, _sig); signal.signal(signal.SIGTERM, _sig)
    except Exception:
        pass

    run_supervisor(cfg, cfg["cdp_endpoint"], cfg["target_url"], dirs, logger)
    logger.log("INFO", "outputs_saved", run_dir=str(root), log=str(root / "logs" / "tether.log"),
               manifest=str(root / "run_manifest.json"), principles=str(root / "principles_manifest.json"))
    logger.close()
    print(f"[done] outputs saved: run_dir={root} log={root/'logs'/'tether.log'} manifest={root/'run_manifest.json'}", flush=True)
    return 0

# 5. DEMO / EMBEDDED BENCHMARK (commented alternative runs)
# Non-destructive demo (probe + inventory, no crawl):
#   python3 felipe_arroyo/cdp_tools/cdp_forever_tether_crawler.py --demo --target-url https://www.google.com/ --cdp-endpoint http://127.0.0.1:9222
# Live tether+crawl (requires debuggable Chrome on port, Redis optional/fallback):
#   python3 felipe_arroyo/cdp_tools/cdp_forever_tether_crawler.py --target-url https://www.google.com/ --cdp-endpoint http://127.0.0.1:9222 --profile MAX_CAPACITY_CRAWL
# Passive survey only:
#   python3 felipe_arroyo/cdp_tools/cdp_forever_tether_crawler.py --target-url https://www.google.com/ --cdp-endpoint http://127.0.0.1:9222 --profile PASSIVE_SURVEY

if __name__ == "__main__":
    raise SystemExit(main())
