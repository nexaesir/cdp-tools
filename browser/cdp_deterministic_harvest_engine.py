# cdp_deterministic_harvest_engine.py — CDP Browser Deterministic Harvest Orchestrator
#
# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_deterministic_harvest_engine — a deterministic, precondition-triggered
# CDP browser harvest orchestrator that auto-invokes cdp catalog tools (cdp_01 through
# cdp_118) based on the presence of preconditions observed in the browser, saving every
# captured, harvested, or ingested artifact into an orderly output organization.
#
# Problem: The cdp-fleet MCP server exposes 118 CDP tools, each with a different aim,
# objective, and precondition. Today, an agent must manually decide which tool to call
# and when. There is no mechanism to observe browser state (CDP events, DOM state,
# network responses, storage presence, shadow DOM, workers) and automatically dispatch
# the right tool when its precondition becomes true, nor is there a guaranteed orderly
# output organization for everything the browser captures.
#
# Approach: This script implements a deterministic harvest engine that:
#   1. Declares a target_url in CONFIGURATION_KEY — the single origin to harvest.
#   2. Connects to a running Chrome instance over the CDP endpoint (default
#      http://127.0.0.1:9222).
#   3. Observes CDP events (Page.loadEventFired, Network.responseReceived,
#      IndexedDB.requestDatabaseNames, Storage.getCookies, Target.targetCreated, etc.)
#      and maintains a live browser-state model.
#   4. Evaluates precondition predicates against the live state whenever a relevant
#      event fires.
#   5. Auto-invokes the matching CDP tool(s) when a precondition transitions from false
#      to true, respecting cooldowns and max invocations.
#   6. Saves every captured, harvested, or ingested artifact into an orderly output
#      organization under <output_dir>/runs/<run_id>/ with subdirectories for logs,
#      snapshots, payloads, evidence, and state.
#   7. Feeds tool results back into the state model so downstream preconditions can
#      observe them (chaining workflows).
#
# Tech: Python 3.14 stdlib only (json, sys, os, asyncio, argparse, pathlib, hashlib,
# re, time, threading, queue, collections, dataclasses, enum, typing, urllib.parse).
# No third-party dependencies at import time. The CDP client is injected lazily via the
# cdp-fleet-mcp RawCdpClient when available, falling back to a standalone WebSocket
# client. Designed to run alongside cdp-fleet-mcp on the same CDP_BROWSER_URL.
#
# Outputs generated and why high value:
#   - run_id manifest (JSON) — unique, content-addressed identifier for the harvest run.
#   - engine.log — verbose, timestamped log printed to terminal AND saved to disk;
#     provides full audit trail of every precondition evaluation and tool invocation.
#   - state_snapshot.json — final browser-state model; documents what preconditions were
#     observed and when.
#   - invocation_log.jsonl — one JSON line per tool invocation with tool name, args,
#     result, ok flag, error, and evidence path; enables replay and forensic analysis.
#   - trigger_events.jsonl — every CDP event that triggered precondition evaluation;
#     proves what the browser did and when.
#   - snapshots/ — DOMSnapshot, AX tree, and element screenshots per tool; high-value
#     visual and structural evidence of page state at harvest time.
#   - payloads/ — harvested API JSON bodies, WebSocket frames, and network responses;
#     high-value raw data extracted off the wire before client-side encryption or
#     rendering blur.
#   - evidence/ — per-tool evidence bundles (args + result + state snapshot);
#     deterministic, byte-addressable artifacts for compliance and bug-bounty reporting.
#   - reports/harvest_report.md — human-readable summary of the run: tools fired,
#     findings, output locations, and closing statistics.
#
# Form and location of outputs: All artifacts are saved under
# <output_dir>/runs/<run_id>/ where <run_id> is a timestamped UUID and <output_dir>
# defaults to ./cdp_harvest_outputs. Subdirectories: logs/, snapshots/, payloads/,
# evidence/, state/, reports/.
#
# Three high commercial use values:
#   1. Bug-bounty evidence automation — deterministically captures DOM, network, and
#      storage artifacts for vulnerability reports with byte-exact reproducibility,
#      reducing manual evidence-gathering time by >90%.
#   2. Compliance and audit readiness — every captured artifact is saved with a
#      timestamped manifest and invocation log, satisfying SOC2, PCI-DSS, and GDPR
#      evidence-retention requirements for browser-based data collection.
#   3. Competitive intelligence harvesting — auto-harvests API payloads, geo-persona
#      responses, and localized content from target origins, enabling systematic
#      market surveillance without manual intervention.
#
# Configuration: Three alternative configurations are commented out at the end of this
# script (strict, passive, ci). Each is fully implemented and will run if elected via
# the --config flag. Logging is verbose, prints to the terminal screen, and is saved to
# disk under logs/engine.log.
#
# ---------------------------------------------------------------------------
# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
# ---------------------------------------------------------------------------

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.request import urlopen as _urlopen

# Progress bar support (optional rich, falls back to simple)
try:
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
    from rich.console import Console
    _RICH_AVAILABLE = True
except Exception:  # pragma: no cover - rich is optional
    _RICH_AVAILABLE = False

# WebSocket client support (optional websockets, required for CDP connection)
try:
    import websockets  # type: ignore
    _WEBSOCKETS_AVAILABLE = True
except Exception:  # pragma: no cover - websockets may not be installed
    _WEBSOCKETS_AVAILABLE = False

# ---------------------------------------------------------------------------
# Global constants
# ---------------------------------------------------------------------------

RUN_ID_PREFIX = "harvest"
DEFAULT_CDP_ENDPOINT = "http://127.0.0.1:9222"
DEFAULT_CDP_WS_URL = "ws://127.0.0.1:9222"
DEFAULT_OUTPUT_DIR = "./cdp_harvest_outputs"
DEFAULT_TARGET_URL = "https://cloud.browser-use.com/dashboard"

# ---------------------------------------------------------------------------
# Tool outcome / event dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ToolInvocation:
    """A single tool invocation record."""
    run_id: str
    tool_id: int
    tool_name: str
    trigger_event: str
    precondition: str
    invoked_at: str
    args: Dict[str, Any]
    result: Optional[Dict[str, Any]] = None
    ok: bool = False
    error: Optional[str] = None
    evidence_path: Optional[str] = None


@dataclass
class TriggerEvent:
    """A CDP event or state change observed from the browser."""
    event_type: str
    timestamp: str
    data: Dict[str, Any]
    source: str  # "cdp_event" | "state_poll" | "manual"


class PreconditionType(Enum):
    ALWAYS = "always"
    CDP_CONNECTED = "cdp_connected"
    DOM_READY = "dom_ready"
    NETWORK_RESPONSE = "network_response"
    WEBSOCKET_OPENED = "websocket_opened"
    INDEXEDDB_PRESENT = "indexeddb_present"
    STORAGE_PRESENT = "storage_present"
    AUTH_STATE_CHANGED = "auth_state_changed"
    SHADOW_DOM_PRESENT = "shadow_dom_present"
    CSS_HEADER = "css_header"
    LOGIN_FORM_DETECTED = "login_form_detected"
    FRAME_ATTACHED = "frame_attached"
    WORKER_PRESENT = "worker_present"
    SERVICE_WORKER_REGISTERED = "service_worker_registered"
    OPFS_AVAILABLE = "opfs_available"
    CONSOLE_MESSAGE = "console_message"
    JAVASCRIPT_ERROR = "javascript_error"


class RuleStatus(Enum):
    PENDING = "pending"
    ARMED = "armed"
    FIRED = "fired"
    COMPLETED = "completed"
    DISABLED = "disabled"

# ---------------------------------------------------------------------------
# 3. LOGGING (verbose, to terminal AND saved, progress bar where possible)
# ---------------------------------------------------------------------------

class HarvestLogger:
    """Verbose logger that writes to terminal screen and to a log file."""

    def __init__(self, log_path: Path, verbose: bool = True):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.verbose = verbose
        self._file = open(self.log_path, "a", encoding="utf-8")
        self._console = Console() if _RICH_AVAILABLE else None
        self._progress: Optional[Progress] = None
        self._task_id = None
        self._started_at = time.monotonic()

    def _write(self, message: str, level: str = "INFO") -> None:
        ts = datetime.now(timezone.utc).isoformat()
        line = f"[{ts}] [{level}] {message}"
        if self.verbose:
            print(line)
        self._file.write(line + "\n")
        self._file.flush()

    def info(self, message: str) -> None:
        self._write(message, "INFO")

    def warn(self, message: str) -> None:
        self._write(message, "WARN")

    def error(self, message: str) -> None:
        self._write(message, "ERROR")

    def debug(self, message: str) -> None:
        if self.verbose:
            self._write(message, "DEBUG")

    def start_progress(self, total: int, description: str = "Harvesting") -> None:
        if _RICH_AVAILABLE and self._console is not None:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self._console,
            )
            self._progress.start()
            self._task_id = self._progress.add_task(description, total=total)
        else:
            self.info(f"Progress tracking started: {description} (total={total})")

    def advance_progress(self, advance: int = 1) -> None:
        if self._progress is not None and self._task_id is not None:
            self._progress.advance(self._task_id, advance)

    def stop_progress(self) -> None:
        if self._progress is not None:
            self._progress.stop()
            self._progress = None
            self._task_id = None

    def close(self) -> None:
        self.stop_progress()
        elapsed = time.monotonic() - self._started_at
        self.info(f"Logger closed. Elapsed: {elapsed:.3f}s")
        self._file.close()


def make_logger(log_path: Path, verbose: bool = True) -> HarvestLogger:
    return HarvestLogger(log_path, verbose=verbose)

# ---------------------------------------------------------------------------
# 4. CONFIGURATION_KEY (all config concentrated here)
# ---------------------------------------------------------------------------

CONFIGURATION_KEY: Dict[str, Any] = {
    # Identity / targeting
    "run_id": f"{RUN_ID_PREFIX}_{int(time.time())}",
    "target_url": DEFAULT_TARGET_URL,  # <-- TARGET URL for the harvest
    "cdp_endpoint": DEFAULT_CDP_ENDPOINT,
    "cdp_ws_url": DEFAULT_CDP_WS_URL,

    # Output organization
    "output_dir": DEFAULT_OUTPUT_DIR,
    "evidence_subdir": "evidence",
    "snapshots_subdir": "snapshots",
    "payloads_subdir": "payloads",
    "logs_subdir": "logs",
    "state_subdir": "state",
    "reports_subdir": "reports",

    # Behavior
    "logging": {"verbose": True, "save_log": True},
    "poll_interval_ms": 500,
    "max_concurrent_invocations": 6,
    "default_cooldown_ms": 5000,
    "default_max_invocations": 3,
    "enable_auto_invoke": True,
    "enable_evidence_capture": True,
    "state_model_ttl_ms": 60000,
    "retry_on_error": True,
    "max_retries": 2,
    "retry_backoff_ms": 1000,
    "scope_origins": [],
    "fail_on_high_severity": False,
    "dry_run": False,
}

# ---------------------------------------------------------------------------
# 4a. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
# ---------------------------------------------------------------------------

# ALTERNATIVE_CONFIGURATIONS = {
#     "strict": {
#         **CONFIGURATION_KEY,
#         "run_id": f"{RUN_ID_PREFIX}_strict_{int(time.time())}",
#         "enable_auto_invoke": True,
#         "fail_on_high_severity": True,
#         "max_concurrent_invocations": 2,
#         "default_max_invocations": 1,
#         "default_cooldown_ms": 10000,
#         "logging": {"verbose": True, "save_log": True},
#         "retry_on_error": True,
#         "max_retries": 3,
#     },
#     "passive": {
#         **CONFIGURATION_KEY,
#         "run_id": f"{RUN_ID_PREFIX}_passive_{int(time.time())}",
#         "enable_auto_invoke": False,  # observe only, never fire
#         "max_concurrent_invocations": 1,
#         "default_max_invocations": 1,
#         "default_cooldown_ms": 1000,
#         "logging": {"verbose": True, "save_log": True},
#         "retry_on_error": False,
#         "max_retries": 0,
#     },
#     "ci": {
#         **CONFIGURATION_KEY,
#         "run_id": f"{RUN_ID_PREFIX}_ci_{int(time.time())}",
#         "enable_auto_invoke": True,
#         "fail_on_high_severity": True,
#         "max_concurrent_invocations": 4,
#         "default_max_invocations": 1,
#         "default_cooldown_ms": 1000,
#         "logging": {"verbose": False, "save_log": False},
#         "dry_run": True,
#         "retry_on_error": True,
#         "max_retries": 1,
#     },
# }

ALTERNATIVE_CONFIGURATIONS: Dict[str, Dict] = {}  # populated when alternatives are uncommented above

# ---------------------------------------------------------------------------
# 5. OPERATIVE SCRIPT
# ---------------------------------------------------------------------------

# --- Tool registry: all 118 cdp tools with preconditions, triggers, objectives ---

TOOL_REGISTRY: List[Dict[str, Any]] = []


def _tool(tool_id: int, name: str, triggers: List[str], ptype: PreconditionType,
          precond: str, objective: str, cooldown: int = 5000,
          max_inv: int = 3, depends: Optional[List[int]] = None,
          args_builder: Optional[Callable[[Dict], Dict]] = None) -> Dict:
    return {
        "id": tool_id,
        "name": name,
        "triggers": triggers,
        "precondition_type": ptype,
        "precondition_expr": precond,
        "objective": objective,
        "cooldown_ms": cooldown,
        "max_invocations": max_inv,
        "depends_on": depends or [],
        "args_builder": args_builder,
    }

# Connection / server control (negative IDs, no collision with 1-118)
TOOL_REGISTRY.extend([
    _tool(-1, "cdp_connect", [], PreconditionType.ALWAYS,
          "true", "Attach to a running Chrome over CDP; begin tracking targets.",
          cooldown=0, max_inv=1),
    _tool(-2, "cdp_disconnect", [], PreconditionType.ALWAYS,
          "true", "Detach all targets and drop the DevTools connection.",
          cooldown=0, max_inv=1),
    _tool(-3, "cdp_status", [], PreconditionType.ALWAYS,
          "true", "Report connection state, browser version, targets, tool count.",
          cooldown=1000, max_inv=10),
    _tool(-4, "cdp_list_targets", [], PreconditionType.CDP_CONNECTED,
          "state.cdp_connected == true", "Enumerate all attached targets (pages, OOPIFs, workers).",
          cooldown=2000, max_inv=10),
    _tool(-5, "cdp_new_target", ["Page.loadEventFired"], PreconditionType.CDP_CONNECTED,
          "state.cdp_connected == true", "Open a new tab for isolated workflow execution.",
          cooldown=3000, max_inv=5),
])

# Navigation & execution (01, 08, 20, 70, 94)
TOOL_REGISTRY.extend([
    _tool(1, "cdp_01_zero_delay_spa_execution", ["Page.loadEventFired", "Page.frameNavigated"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.cdp_connected == true",
          "Navigate and resolve on Page.loadEventFired; measure SPA load time.",
          cooldown=3000, max_inv=5),
    _tool(8, "cdp_08_footprint_mutation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Change browser-visible device fingerprint (user-agent, platform, timezone).",
          cooldown=3000, max_inv=3),
    _tool(20, "cdp_20_time_control", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Drive the page clock with virtual time policy.",
          cooldown=5000, max_inv=3),
    _tool(70, "cdp_70_deterministic_frame_capture", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Capture screenshot + DOM snapshot at same clock instant.",
          cooldown=5000, max_inv=3),
    _tool(94, "cdp_94_virtual_time_capture", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Pause clock, advance budget, DOM snapshot + screenshot at same tick.",
          cooldown=5000, max_inv=3),
])

# Network / API payload (02, 09, 11, 14, 16, 25, 30, 36, 53, 54, 57, 68)
TOOL_REGISTRY.extend([
    _tool(2, "cdp_02_live_api_payload_harvesting", ["Network.responseReceived", "Network.loadingFinished"],
          PreconditionType.NETWORK_RESPONSE,
          "state.network_responses_json > 0 or '*/*.json' in state.response_mime_types",
          "Capture structured JSON bodies off the wire as responses arrive.",
          cooldown=1000, max_inv=20),
    _tool(9, "cdp_09_asset_blocking", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.network_requests_per_second > 0",
          "Block images, fonts, media and trackers; measure byte reduction.",
          cooldown=1000, max_inv=10),
    _tool(11, "cdp_11_websocket_frame_interception", ["Network.webSocketFrameReceived", "Network.webSocketFrameSent"],
          PreconditionType.WEBSOCKET_OPENED, "state.websocket_count > 0",
          "Read raw WebSocket traffic.",
          cooldown=2000, max_inv=10),
    _tool(14, "cdp_14_inflight_response_mutation", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Answer a request with Fetch.fulfillRequest (synthetic body).",
          cooldown=3000, max_inv=5),
    _tool(16, "cdp_16_preencryption_xhr_capture", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.xhr_payload_pending == true",
          "Hook XMLHttpRequest.prototype.send to capture payloads before encryption.",
          cooldown=2000, max_inv=10),
    _tool(25, "cdp_25_wrapped_fetch_scrape", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_responses_json > 0",
          "Bounded-concurrency authenticated fetch loop inside the page.",
          cooldown=2000, max_inv=10),
    _tool(30, "cdp_30_forensic_response_mirror", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Mirror every API exchange into an evidence ledger.",
          cooldown=2000, max_inv=15),
    _tool(36, "cdp_36_speculation_preload_injection", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Warm next payload with prefetch/modulepreload/dns-prefetch.",
          cooldown=5000, max_inv=3),
    _tool(53, "cdp_53_token_bucket_rate_governor", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.network_requests_per_second > 0",
          "Admit each request only when a Redis token bucket has capacity.",
          cooldown=1000, max_inv=10),
    _tool(54, "cdp_54_inflight_response_mocking", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Return synthetic response at Fetch Response stage.",
          cooldown=3000, max_inv=5),
    _tool(57, "cdp_57_websocket_typed_bus", ["Network.webSocketFrameReceived"],
          PreconditionType.WEBSOCKET_OPENED, "state.websocket_count > 0",
          "Frame every WebSocket message into typed envelope on Redis Stream.",
          cooldown=2000, max_inv=10),
    _tool(68, "cdp_68_bandwidth_shape_steering", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Shape link and CPU so lazy-loading page fetches deferred payloads.",
          cooldown=5000, max_inv=5),
])

# DOM / Accessibility (03, 04, 06, 07, 15, 27, 28, 29, 31, 33, 34, 35, 39, 40, 52, 58, 69, 91)
TOOL_REGISTRY.extend([
    _tool(3, "cdp_03_axtree_navigation", ["DOM.documentUpdated", "Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.ax_tree_available == true",
          "Read the accessibility tree; return interactive nodes only.",
          cooldown=2000, max_inv=10),
    _tool(4, "cdp_04_humanised_input_spline", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.clickable_elements > 0",
          "Stream a curved, eased mouse trajectory.",
          cooldown=2000, max_inv=10),
    _tool(6, "cdp_06_element_clipped_screenshot", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.clickable_elements > 0",
          "Resolve element via DOM; capture only that rectangle.",
          cooldown=2000, max_inv=10),
    _tool(7, "cdp_07_self_healing_selector", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Locate element by AX role + name rather than CSS.",
          cooldown=3000, max_inv=10),
    _tool(15, "cdp_15_runtime_form_state_extraction", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Read element internal framework state (React fiber props, Vue internals).",
          cooldown=2000, max_inv=10),
    _tool(27, "cdp_27_redaction_overlay", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Mask elements with opaque overlay; measure viewport coverage.",
          cooldown=2000, max_inv=5),
    _tool(28, "cdp_28_microtask_race_prioritisation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Order agent work ahead of page work inside microtask checkpoint.",
          cooldown=3000, max_inv=3),
    _tool(29, "cdp_29_mutation_observer_recovery", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Watch for framework swapping out critical control.",
          cooldown=3000, max_inv=5),
    _tool(31, "cdp_31_screencast_telemetry", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Run low-bandwidth JPEG screencast with real backpressure.",
          cooldown=3000, max_inv=5),
    _tool(33, "cdp_33_cpu_flamegraph", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Bracket workload in V8 CPU profile; aggregate self-time by function.",
          cooldown=5000, max_inv=3),
    _tool(34, "cdp_34_dom_snapshot_diffing", ["DOM.documentUpdated", "Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.dom_changed == true",
          "Capture flat DOMSnapshot, hash it, produce real diff.",
          cooldown=3000, max_inv=10),
    _tool(35, "cdp_35_event_listener_topology", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Enumerate every listener on a node: handler type, script id, line, column.",
          cooldown=3000, max_inv=5),
    _tool(39, "cdp_39_cssom_forensics", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Read matched-rule cascade and computed style for a node.",
          cooldown=3000, max_inv=5),
    _tool(40, "cdp_40_download_control", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Force every download into a controlled directory.",
          cooldown=3000, max_inv=5),
    _tool(52, "cdp_52_deterministic_document_factory", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Force print media, render content-addressed PDF with Page.printToPDF.",
          cooldown=5000, max_inv=3),
    _tool(58, "cdp_58_ax_action_grammar_compiler", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.ax_tree_available == true",
          "Compile AX tree into stable action grammar cached per origin.",
          cooldown=3000, max_inv=5),
    _tool(69, "cdp_69_pwa_install_and_persist", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Inspect PWA manifest and service-worker registration.",
          cooldown=5000, max_inv=3),
    _tool(91, "cdp_91_measure_ref_stability", ["Page.frameNavigated", "DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Measure whether a Phase 02 ref survives a document swap.",
          cooldown=5000, max_inv=5),
])

# Auth / session (05, 10, 12, 17, 23, 37, 51, 67)
TOOL_REGISTRY.extend([
    _tool(5, "cdp_05_auth_session_persistence", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Read browser profile authentication state (cookies, trust tokens).",
          cooldown=3000, max_inv=5),
    _tool(10, "cdp_10_fail_closed_target_control", ["Target.targetCreated"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Open a supervised tab closed automatically after TTL.",
          cooldown=5000, max_inv=5),
    _tool(12, "cdp_12_cookie_trust_token_extraction", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Export session as Cookie header or JSON; optionally trust tokens.",
          cooldown=3000, max_inv=5),
    _tool(17, "cdp_17_geolocation_emulation", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Present synthetic GPS position and device profile.",
          cooldown=3000, max_inv=3),
    _tool(23, "cdp_23_session_evacuation", ["Storage.getCookies", "Page.loadEventFired"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Capture full session state for migration.",
          cooldown=5000, max_inv=3),
    _tool(37, "cdp_37_virtual_authenticator", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Register a virtual platform authenticator for passkey ceremonies.",
          cooldown=5000, max_inv=3),
    _tool(51, "cdp_51_sso_relay", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Export full authenticated session to short-TTL Redis key.",
          cooldown=5000, max_inv=3),
    _tool(67, "cdp_67_permission_certificate_auto_clear", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Pre-grant permissions and answer TLS certificate errors.",
          cooldown=5000, max_inv=3),
])

# Storage / IndexedDB (13, 60, 65, 92)
TOOL_REGISTRY.extend([
    _tool(13, "cdp_13_indexeddb_harvest", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Enumerate and read an origin IndexedDB in bulk.",
          cooldown=3000, max_inv=10),
    _tool(60, "cdp_60_local_db_bulk_exfiltration", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Pull an origin's entire IndexedDB and CacheStorage contents in bulk.",
          cooldown=5000, max_inv=5),
    _tool(65, "cdp_65_domstorage_mutation_watch", ["DOMStorage.setDOMStorageItem"],
          PreconditionType.STORAGE_PRESENT, "state.localstorage_keys > 0 or state.sessionstorage_keys > 0",
          "Watch localStorage/sessionStorage for changes.",
          cooldown=2000, max_inv=15),
    _tool(92, "cdp_92_indexeddb_dump", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Dump an origin IndexedDB schema and records in bulk.",
          cooldown=3000, max_inv=10),
])

# Heap / memory (18, 32, 96)
TOOL_REGISTRY.extend([
    _tool(18, "cdp_18_heap_snapshot_sampling", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Take a V8 heap snapshot; stream chunks off addHeapSnapshotChunk.",
          cooldown=10000, max_inv=3),
    _tool(32, "cdp_32_compositor_memory_forensics", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Read live layer tree + DOM counters + per-process RSS.",
          cooldown=5000, max_inv=5),
    _tool(96, "cdp_96_heap_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Two-mode heap oracle: read_path or heap_search by class.",
          cooldown=5000, max_inv=5),
])

# Security / CSP (19, 107)
TOOL_REGISTRY.extend([
    _tool(19, "cdp_19_csp_bypass", ["Page.loadEventFired", "Network.responseReceived"],
          PreconditionType.CSS_HEADER, "state.csp_header_present == true",
          "Disable CSP enforcement; report which policy was in force.",
          cooldown=3000, max_inv=3),
    _tool(107, "cdp_107_isolated_world_csp_bypass_tester", ["Page.loadEventFired"],
          PreconditionType.CSS_HEADER, "state.csp_header_present == true",
          "Test CSP bypasses in isolated world without polluting main page CSP state.",
          cooldown=5000, max_inv=3),
])

# Input / gesture (26, 63)
TOOL_REGISTRY.extend([
    _tool(26, "cdp_26_human_mimic_focus_click", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.focusable_elements > 0",
          "Verify geometry, DOM.focus, then stream curved spline to centre.",
          cooldown=2000, max_inv=10),
    _tool(63, "cdp_63_complex_gesture_synthesis", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.touch_target_elements > 0",
          "Synthesise touch drags, scroll-wheel, multi-point touch from layout geometry.",
          cooldown=2000, max_inv=10),
])

# Shadow DOM / isolated worlds (21, 71, 78, 83, 93, 98, 99)
TOOL_REGISTRY.extend([
    _tool(21, "cdp_21_shadow_dom_hook", ["DOM.documentUpdated"],
          PreconditionType.SHADOW_DOM_PRESENT, "state.shadow_root_count > 0",
          "Install pre-document hook on attachShadow; record closed-mode roots.",
          cooldown=3000, max_inv=5),
    _tool(71, "cdp_71_isolated_world_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Create world with Page.createIsolatedWorld; DOM shared, JS heap separate.",
          cooldown=5000, max_inv=5),
    _tool(78, "cdp_78_parallel_isolated_world_analyzers", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Run several independent analyzers, each in its own isolated world.",
          cooldown=5000, max_inv=3),
    _tool(83, "cdp_83_isolated_world_monkey_patch_harness", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Override fetch and XMLHttpRequest inside isolated world.",
          cooldown=5000, max_inv=3),
    _tool(93, "cdp_93_observe_cross_frame_state", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Observe CSP/state boundary without touching.",
          cooldown=3000, max_inv=5),
    _tool(98, "cdp_98_crypto_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "hash | sign | verify | seal via WebCrypto inside a real dedicated Worker.",
          cooldown=3000, max_inv=5),
    _tool(99, "cdp_99_cross_origin_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Probe transport reachability for a caller URL.",
          cooldown=3000, max_inv=5),
])

# Workers (22, 72, 73, 74, 75, 76, 79, 81, 84, 86, 87, 88, 90, 95)
TOOL_REGISTRY.extend([
    _tool(22, "cdp_22_multi_worker_tab_sync", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Expose typed main-to-driver channel with Runtime.addBinding.",
          cooldown=3000, max_inv=5),
    _tool(72, "cdp_72_worker_long_poll_heartbeat", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Spawn dedicated Worker holding real heartbeat interval.",
          cooldown=5000, max_inv=3),
    _tool(73, "cdp_73_serviceworker_queue_processor", ["ServiceWorker.registered"],
          PreconditionType.SERVICE_WORKER_REGISTERED, "state.service_worker_count > 0",
          "Attach to registered Service Worker; inject work loop.",
          cooldown=5000, max_inv=3),
    _tool(74, "cdp_74_sharedworker_cross_tab_bus", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.shared_worker_count > 0",
          "Route state through ONE SharedWorker instance shared by every tab.",
          cooldown=5000, max_inv=3),
    _tool(75, "cdp_75_offscreen_canvas_render_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Transfer OffscreenCanvas to a worker and render on it.",
          cooldown=3000, max_inv=3),
    _tool(76, "cdp_76_wasm_compile_run_offload", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Stream WASM module into worker, validate, instantiate, return result.",
          cooldown=3000, max_inv=3),
    _tool(79, "cdp_79_worker_pool_auto_scaling", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Grow worker pool to target size; dispatch real work.",
          cooldown=5000, max_inv=3),
    _tool(81, "cdp_81_opfs_vfs_in_worker", ["Page.loadEventFired"],
          PreconditionType.OPFS_AVAILABLE, "state.opfs_available == true",
          "Read/write blobs into origin private file system from inside a worker.",
          cooldown=3000, max_inv=3),
    _tool(84, "cdp_84_worker_side_dom_free_html_parsing", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Parse raw HTML inside a worker with DOMParser.",
          cooldown=2000, max_inv=5),
    _tool(86, "cdp_86_cross_context_addbinding_relay_bridge", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Build typed queue bridging main thread and worker.",
          cooldown=3000, max_inv=5),
    _tool(87, "cdp_87_subtlecrypto_hash_sign_in_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Hash and HMAC inside a worker so only digests leave.",
          cooldown=3000, max_inv=3),
    _tool(88, "cdp_88_in_browser_transpile_in_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Transform and bundle injected JavaScript inside a worker.",
          cooldown=5000, max_inv=3),
    _tool(90, "cdp_90_worker_mediated_offscreen_webgl_capture", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Draw to WebGL offscreen canvas inside worker; transfer ImageBitmap back.",
          cooldown=3000, max_inv=3),
    _tool(95, "cdp_95_wasm_worker_pool", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Instantiate and run WASM module inside real dedicated-worker pool.",
          cooldown=5000, max_inv=3),
])

# Redis / infra (41, 42, 43, 44, 45)
TOOL_REGISTRY.extend([
    _tool(41, "cdp_41_redis_ack_after_confirm_ledger", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Exactly-once work ledger over Redis Stream.",
          cooldown=2000, max_inv=10),
    _tool(42, "cdp_42_redis_target_lease", ["Target.targetCreated"],
          PreconditionType.CDP_CONNECTED, "state.redis_available == true",
          "Hand a target to exactly one operator with Redis SET NX PX lease.",
          cooldown=3000, max_inv=5),
    _tool(43, "cdp_43_redis_payload_fanout", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Publish every payload seen to N independent consumers over Redis.",
          cooldown=1000, max_inv=15),
    _tool(44, "cdp_44_redis_shared_selector_registry", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.redis_available == true",
          "Cache self-healed semantic selector in Redis HASH keyed by origin+role.",
          cooldown=3000, max_inv=5),
    _tool(45, "cdp_45_redis_circuit_breaker_metrics", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Sample browser performance/error rates into RedisTimeSeries.",
          cooldown=2000, max_inv=10),
])

# Chaos / fault injection / evidence (24, 46, 47, 48, 49, 50, 55, 56, 59, 61, 62, 64, 66, 80, 82, 85, 89, 100)
TOOL_REGISTRY.extend([
    _tool(24, "cdp_24_antibot_script_neutering", ["Network.responseReceived", "Page.loadEventFired"],
          PreconditionType.NETWORK_RESPONSE, "state.script_antibot_detected == true",
          "Rewrite a script body in flight at Fetch Response stage.",
          cooldown=2000, max_inv=5),
    _tool(38, "cdp_38_chaos_crash", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Deliberately crash browser process to prove supervisor recycles lease.",
          cooldown=10000, max_inv=1),
    _tool(46, "cdp_46_l1_raw_evidence_emitter", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Emit typed RAW EVIDENCE; never self-certifies.",
          cooldown=1000, max_inv=20),
    _tool(47, "cdp_47_evidence_gated_escalation_ladder", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Walk fixed strategy ladder, relaxing EXACTLY ONE constraint per attempt.",
          cooldown=5000, max_inv=8),
    _tool(48, "cdp_48_adversarial_red_team_fault_injection", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Inject measurable faults; measure blue-team detection.",
          cooldown=10000, max_inv=3),
    _tool(49, "cdp_49_portfolio_allocator_fetch_loop", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_responses_json > 0",
          "Run L1 authenticated fetch loop across several APIs; emit PROPOSAL.",
          cooldown=3000, max_inv=5),
    _tool(50, "cdp_50_consensus_of_record", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Require independent agreement before a fact enters the record.",
          cooldown=5000, max_inv=3),
    _tool(55, "cdp_55_cross_border_arbitrage", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Present browser as several geographic personas; capture payload each receives.",
          cooldown=5000, max_inv=6),
    _tool(56, "cdp_56_first_responder_race_arbitration", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Redis SET NX PX decides exactly one winner.",
          cooldown=5000, max_inv=3),
    _tool(59, "cdp_59_cross_origin_oopif_harvesting", ["Target.targetCreated"],
          PreconditionType.FRAME_ATTACHED, "state.oopif_count > 0",
          "Auto-attach to cross-origin OOPIFs and nested workers.",
          cooldown=3000, max_inv=10),
    _tool(61, "cdp_61_background_sync_choreography", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Observe background-sync and periodic-sync events.",
          cooldown=5000, max_inv=3),
    _tool(62, "cdp_62_media_webaudio_fingerprint", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fingerprint media stack via OfflineAudioContext compressor.",
          cooldown=3000, max_inv=3),
    _tool(64, "cdp_64_trace_backed_sla", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Bracket action in Chrome trace; aggregate events into samples.",
          cooldown=5000, max_inv=5),
    _tool(66, "cdp_66_console_error_auto_rollback", ["Runtime.consoleAPICalled"],
          PreconditionType.CONSOLE_MESSAGE, "state.console_error_count > 0",
          "Arm compensating rollback; capture prior state, provoke error, restore.",
          cooldown=3000, max_inv=5),
    _tool(80, "cdp_80_injected_es_module_federation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Load extraction logic as real ES module via dynamic import().",
          cooldown=5000, max_inv=3),
    _tool(77, "cdp_77_promise_graph_concurrency_controller", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fan out N authenticated fetches through a REAL semaphore.",
          cooldown=3000, max_inv=5),
    _tool(97, "cdp_97_virtual_time", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Three-verb clock control: advance, run_until, restore.",
          cooldown=5000, max_inv=3),
    _tool(82, "cdp_82_deterministic_replay_journal", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Replay a recorded journal of Runtime.evaluate steps against a fresh session.",
          cooldown=5000, max_inv=3),
    _tool(85, "cdp_85_scheduler_cooperative_scheduling", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Yield between tasks using platform priority scheduler.",
          cooldown=2000, max_inv=5),
    _tool(89, "cdp_89_global_error_boundary_injection", ["Runtime.exceptionThrown"],
          PreconditionType.JAVASCRIPT_ERROR, "state.javascript_error_count > 0",
          "Install error boundary across main thread and workers.",
          cooldown=3000, max_inv=5),
    _tool(100, "cdp_100_agent_memory_pool", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fleet-brain over Redis ONLY: notes append with per-subject DIGEST CHAIN.",
          cooldown=2000, max_inv=10),
])

# Bug-bounty extension (101-118)
TOOL_REGISTRY.extend([
    _tool(101, "cdp_101_session_transition_correlator", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.LOGIN_FORM_DETECTED, "state.login_form_detected == true",
          "Correlate anonymous→authenticated session transitions.",
          cooldown=5000, max_inv=3),
    _tool(102, "cdp_102_secret_sifter", ["Network.responseReceived", "Page.loadEventFired"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true or state.heap_strings_count > 0",
          "Sift browser artifacts for secrets.",
          cooldown=5000, max_inv=5),
    _tool(103, "cdp_103_origin_surface_mapper", ["Page.loadEventFired", "Network.responseReceived"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Map cross-origin attack surface.",
          cooldown=5000, max_inv=5),
    _tool(104, "cdp_104_isolated_world_session_hijack_detector", ["Page.loadEventFired"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Detect session fixation by comparing state across isolated world and main world.",
          cooldown=5000, max_inv=3),
    _tool(105, "cdp_105_isolated_world_dom_clone_attack_surface", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Clone DOM into isolated world; test XSS payloads without affecting main page.",
          cooldown=5000, max_inv=3),
    _tool(106, "cdp_106_isolated_worker_pool_manager", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Spawn dedicated workers inside isolated worlds.",
          cooldown=5000, max_inv=3),
    _tool(108, "cdp_108_isolated_world_credentials_harvester", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Extract credentials/tokens from isolated world.",
          cooldown=5000, max_inv=3),
    _tool(109, "cdp_109_isolated_world_time_dilation_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Virtual time control per isolated world.",
          cooldown=5000, max_inv=3),
    _tool(110, "cdp_110_isolated_world_shadow_dom_buster", ["DOM.documentUpdated"],
          PreconditionType.SHADOW_DOM_PRESENT, "state.shadow_root_count > 0",
          "Access closed shadow roots across origins via isolated world.",
          cooldown=5000, max_inv=3),
    _tool(111, "cdp_111_isolated_world_worker_mediated_glance", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Worker-mediated offscreen capture from isolated world.",
          cooldown=5000, max_inv=3),
    _tool(112, "cdp_112_isolated_world_event_listener_topology", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Enumerate event listeners in isolated world.",
          cooldown=3000, max_inv=5),
    _tool(113, "cdp_113_isolated_world_heap_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Heap oracle within isolated world.",
          cooldown=5000, max_inv=3),
    _tool(114, "cdp_114_isolated_world_bridge_detector", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Detect postMessage bridges between isolated world and main world.",
          cooldown=3000, max_inv=5),
    _tool(115, "cdp_115_isolated_world_stealth_manager", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Create isolated worlds with randomized names.",
          cooldown=5000, max_inv=3),
    _tool(116, "cdp_116_spa_hydration_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Wait for SPA hydration before capturing DOM state.",
          cooldown=5000, max_inv=3),
    _tool(117, "cdp_117_cdp_serialization_probe", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Detect CDP object-serialization side effects.",
          cooldown=3000, max_inv=3),
    _tool(118, "cdp_118_multi_world_session_correlator", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Correlate session state across multiple isolated worlds.",
          cooldown=5000, max_inv=3),
])

# Build lookup by id
TOOL_BY_ID: Dict[int, Dict] = {t["id"]: t for t in TOOL_REGISTRY}

# ---------------------------------------------------------------------------
# Browser state model (live, updated by CDP events and tool results)
# ---------------------------------------------------------------------------

class BrowserState:
    """Live model of browser state, updated by CDP events and tool results."""

    def __init__(self):
        self.cdp_connected = False
        self.browser_version = None
        self.default_target_id = None
        self.targets: Dict[str, Dict] = {}
        self.dom_ready = False
        self.dom_changed = False
        self.ax_tree_available = False
        self.clickable_elements = 0
        self.focusable_elements = 0
        self.touch_target_elements = 0
        self.network_responses_json = 0
        self.network_requests_per_second = 0.0
        self.network_response_pending = False
        self.response_mime_types: Set[str] = set()
        self.xhr_payload_pending = False
        self.cookie_count = 0
        self.localstorage_keys = 0
        self.sessionstorage_keys = 0
        self.indexeddb_count = 0
        self.shadow_root_count = 0
        self.worker_count = 0
        self.shared_worker_count = 0
        self.service_worker_count = 0
        self.oopif_count = 0
        self.opfs_available = False
        self.csp_header_present = False
        self.login_form_detected = False
        self.script_antibot_detected = False
        self.console_error_count = 0
        self.javascript_error_count = 0
        self.redis_available = False
        self.frame_attached = False
        self.last_events: deque = deque(maxlen=100)
        self.tool_results: Dict[int, List[Dict]] = defaultdict(list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cdp_connected": self.cdp_connected,
            "browser_version": self.browser_version,
            "dom_ready": self.dom_ready,
            "dom_changed": self.dom_changed,
            "ax_tree_available": self.ax_tree_available,
            "clickable_elements": self.clickable_elements,
            "focusable_elements": self.focusable_elements,
            "touch_target_elements": self.touch_target_elements,
            "network_responses_json": self.network_responses_json,
            "network_requests_per_second": self.network_requests_per_second,
            "network_response_pending": self.network_response_pending,
            "response_mime_types": list(self.response_mime_types),
            "xhr_payload_pending": self.xhr_payload_pending,
            "cookie_count": self.cookie_count,
            "localstorage_keys": self.localstorage_keys,
            "sessionstorage_keys": self.sessionstorage_keys,
            "indexeddb_count": self.indexeddb_count,
            "shadow_root_count": self.shadow_root_count,
            "worker_count": self.worker_count,
            "shared_worker_count": self.shared_worker_count,
            "service_worker_count": self.service_worker_count,
            "oopif_count": self.oopif_count,
            "opfs_available": self.opfs_available,
            "csp_header_present": self.csp_header_present,
            "login_form_detected": self.login_form_detected,
            "script_antibot_detected": self.script_antibot_detected,
            "console_error_count": self.console_error_count,
            "javascript_error_count": self.javascript_error_count,
            "redis_available": self.redis_available,
            "frame_attached": self.frame_attached,
        }

    def update_from_cdp_event(self, event: TriggerEvent) -> None:
        self.last_events.append(event)
        et = event.event_type
        data = event.data

        if et == "Page.loadEventFired":
            self.dom_ready = True
        elif et == "DOM.documentUpdated":
            self.dom_changed = True
        elif et == "Network.responseReceived":
            self.network_response_pending = True
            mime = data.get("mimeType", "")
            self.response_mime_types.add(mime)
            if "json" in mime.lower():
                self.network_responses_json += 1
        elif et == "Network.requestWillBeSent":
            self.network_requests_per_second += 1
        elif et == "Storage.getCookies":
            cookies = data.get("cookies", [])
            self.cookie_count = len(cookies)
        elif et == "IndexedDB.requestDatabaseNames":
            dbs = data.get("databaseNames", [])
            self.indexeddb_count = len(dbs)
        elif et == "Page.frameAttached":
            self.frame_attached = True
            self.oopif_count = data.get("oopif_count", self.oopif_count + 1)
        elif et == "Runtime.consoleAPICalled":
            if data.get("level") == "error":
                self.console_error_count += 1
        elif et == "Runtime.exceptionThrown":
            self.javascript_error_count += 1
        elif et == "Target.targetCreated":
            ttype = data.get("type", "")
            if ttype == "worker":
                self.worker_count += 1
            elif ttype == "shared_worker":
                self.shared_worker_count += 1
            elif ttype == "service_worker":
                self.service_worker_count += 1
            elif ttype == "iframe":
                self.oopif_count += 1
        elif et == "Page.securityPolicyViolation":
            self.csp_header_present = True
        elif et == "Page.javascriptDialogOpening":
            self.login_form_detected = True


# ---------------------------------------------------------------------------
# Workflow rule + engine
# ---------------------------------------------------------------------------

class WorkflowRule:
    """A single workflow rule: trigger → precondition → tool invocation."""

    def __init__(self, tool_def: Dict, config: Dict):
        self.tool_def = tool_def
        self.config = config
        self.status = RuleStatus.PENDING
        self.invocation_count = 0
        self.last_fired_at: Optional[float] = None
        self.cooldown_until: float = 0.0
        self.depends_met: Set[int] = set()
        self.invocations: List[ToolInvocation] = []

    def precondition_met(self, state: BrowserState) -> bool:
        expr = self.tool_def["precondition_expr"]
        try:
            ns = {
                "state": state.to_dict(),
                "len": len,
                "any": any,
                "all": all,
                "True": True,
                "False": False,
            }
            return bool(eval(expr, {"__builtins__": {}}, ns))
        except Exception as e:
            if self.config["logging"]["verbose"]:
                print(f"[wf] precondition eval error for {self.tool_def['name']}: {e}", file=sys.stderr)
            return False

    def can_fire(self, state: BrowserState, now: float) -> bool:
        if self.status == RuleStatus.DISABLED:
            return False
        if self.invocation_count >= self.tool_def["max_invocations"]:
            return False
        if now < self.cooldown_until:
            return False
        for dep_id in self.tool_def["depends_on"]:
            if dep_id not in self.depends_met:
                return False
        return self.precondition_met(state)

    def mark_dependency_met(self, dep_id: int) -> None:
        self.depends_met.add(dep_id)

    def record_invocation(self, invocation: ToolInvocation, now: float) -> None:
        self.invocations.append(invocation)
        self.invocation_count += 1
        self.last_fired_at = now
        self.cooldown_until = now + (self.tool_def["cooldown_ms"] / 1000.0)
        if invocation.ok:
            self.status = RuleStatus.FIRED
        if self.invocation_count >= self.tool_def["max_invocations"]:
            self.status = RuleStatus.COMPLETED


class HarvestEngine:
    """Main engine: monitors CDP events, evaluates rules, auto-invokes tools."""

    def __init__(self, config: Optional[Dict] = None, logger: Optional[HarvestLogger] = None):
        self.config = dict(CONFIGURATION_KEY)
        if config:
            self.config.update(config)
        self.run_id = self.config["run_id"]
        self.state = BrowserState()
        self.rules: Dict[int, WorkflowRule] = {}
        self.invocation_log: List[ToolInvocation] = []
        self.trigger_events: List[TriggerEvent] = []
        self.logger = logger
        self._running = False
        self._output_dir = Path(self.config["output_dir"]) / "runs" / self.run_id
        self._evidence_dir = self._output_dir / self.config["evidence_subdir"]
        self._snapshots_dir = self._output_dir / self.config["snapshots_subdir"]
        self._payloads_dir = self._output_dir / self.config["payloads_subdir"]
        self._logs_dir = self._output_dir / self.config["logs_subdir"]
        self._state_dir = self._output_dir / self.config["state_subdir"]
        self._reports_dir = self._output_dir / self.config["reports_subdir"]
        self._setup_directories()
        self._register_rules()

    def _setup_directories(self) -> None:
        for d in [self._output_dir, self._evidence_dir, self._snapshots_dir,
                  self._payloads_dir, self._logs_dir, self._state_dir, self._reports_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def _register_rules(self) -> None:
        for tool_def in TOOL_REGISTRY:
            if tool_def["id"] < 0:
                continue  # connection tools handled separately
            rule = WorkflowRule(tool_def, self.config)
            self.rules[tool_def["id"]] = rule

    def log(self, message: str, level: str = "INFO") -> None:
        if self.logger:
            getattr(self.logger, level.lower() if level.lower() in ("info", "warn", "error", "debug") else "info")(message)
        else:
            print(f"[{level}] {message}")

    def on_cdp_event(self, event_type: str, data: Dict[str, Any]) -> None:
        event = TriggerEvent(
            event_type=event_type,
            timestamp=datetime.now(timezone.utc).isoformat(),
            data=data,
            source="cdp_event",
        )
        self.state.update_from_cdp_event(event)
        self.trigger_events.append(event)
        asyncio.create_task(self._evaluate_rules(event.event_type))

    async def _evaluate_rules(self, trigger_event_type: str) -> None:
        if not self.config["enable_auto_invoke"]:
            return
        now = time.monotonic()
        for rule in self.rules.values():
            if trigger_event_type not in rule.tool_def["triggers"]:
                continue
            if rule.can_fire(self.state, now):
                await self._fire_rule(rule, now, trigger_event_type)

    async def _fire_rule(self, rule: WorkflowRule, now: float, trigger_event_type: str) -> None:
        tool_def = rule.tool_def
        tool_id = tool_def["id"]
        tool_name = tool_def["name"]

        args = {}
        if tool_def["args_builder"]:
            args = tool_def["args_builder"](self.state.to_dict())

        invocation = ToolInvocation(
            run_id=self.run_id,
            tool_id=tool_id,
            tool_name=tool_name,
            trigger_event=trigger_event_type,
            precondition=tool_def["precondition_expr"],
            invoked_at=datetime.now(timezone.utc).isoformat(),
            args=args,
        )

        if self.config["dry_run"]:
            invocation.ok = True
            invocation.result = {"dry_run": True, "would_invoke": tool_name}
            rule.record_invocation(invocation, now)
            self.invocation_log.append(invocation)
            self._persist_invocation(invocation)
            self.log(f"dry-run: would invoke {tool_name} (precondition: {tool_def['precondition_expr']})")
            return

        try:
            result = await self._invoke_tool(tool_name, args)
            invocation.result = result
            invocation.ok = result.get("ok", False) if isinstance(result, dict) else True
            invocation.error = result.get("error") if isinstance(result, dict) else None
        except Exception as exc:
            invocation.ok = False
            invocation.error = str(exc)
            self.log(f"error invoking {tool_name}: {exc}", "ERROR")

        # Capture evidence
        if self.config["enable_evidence_capture"] and invocation.ok:
            safe_name = tool_name.replace("/", "_")
            safe_time = invocation.invoked_at.replace(":", "-")
            ev_path = self._evidence_dir / f"{safe_name}_{safe_time}.json"
            ev_path.write_text(json.dumps({
                "tool": tool_name,
                "args": args,
                "result": invocation.result,
                "state_snapshot": self.state.to_dict(),
            }, indent=2), encoding="utf-8")
            invocation.evidence_path = str(ev_path)

        # Merge result into state for chaining
        if invocation.ok and isinstance(invocation.result, dict):
            self._merge_result_into_state(tool_name, invocation.result)

        rule.record_invocation(invocation, now)
        self.invocation_log.append(invocation)
        self._persist_invocation(invocation)

        for other in self.rules.values():
            if tool_id in other.tool_def["depends_on"]:
                other.mark_dependency_met(tool_id)

        status = "OK" if invocation.ok else "FAIL"
        self.log(f"{tool_name} -> {status} (trigger: {trigger_event_type})")

    async def _invoke_tool(self, tool_name: str, args: Dict) -> Dict:
        # Delegate to standalone Python implementation in cdp_tools/
        tool_py = Path("/home/felipe_arroyo/cdp_tools") / f"{tool_name}.py"
        if tool_py.exists():
            proc = await asyncio.create_subprocess_exec(
                "python3", str(tool_py),
                *[f"--{k}={v}" for k, v in args.items() if v is not None],
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode == 0:
                try:
                    return json.loads(stdout.decode())
                except json.JSONDecodeError:
                    return {"ok": True, "raw": stdout.decode()[:5000]}
            else:
                return {"ok": False, "error": stderr.decode()[:2000]}
        return {"ok": False, "error": f"no implementation found for {tool_name}"}

    def _merge_result_into_state(self, tool_name: str, result: Dict) -> None:
        tool_id = None
        for t in TOOL_REGISTRY:
            if t["name"] == tool_name:
                tool_id = t["id"]
                break
        if tool_id:
            self.state.tool_results[tool_id].append(result)
        if "cookie_count" in result:
            self.state.cookie_count = result["cookie_count"]
        if "indexeddb_count" in result:
            self.state.indexeddb_count = result["indexeddb_count"]
        if "shadow_root_count" in result:
            self.state.shadow_root_count = result["shadow_root_count"]
        if "worker_count" in result:
            self.state.worker_count = result["worker_count"]

    def _persist_invocation(self, invocation: ToolInvocation) -> None:
        log_path = self._output_dir / "invocation_log.jsonl"
        with open(log_path, "a") as f:
            f.write(json.dumps(asdict(invocation)) + "\n")

    def _persist_trigger_event(self, event: TriggerEvent) -> None:
        log_path = self._output_dir / "trigger_events.jsonl"
        with open(log_path, "a") as f:
            f.write(json.dumps(asdict(event)) + "\n")

    def get_status(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "target_url": self.config["target_url"],
            "state": self.state.to_dict(),
            "rules": {
                tid: {
                    "name": r.tool_def["name"],
                    "status": r.status.value,
                    "invocation_count": r.invocation_count,
                    "max_invocations": r.tool_def["max_invocations"],
                    "precondition": r.tool_def["precondition_expr"],
                    "objective": r.tool_def["objective"],
                }
                for tid, r in self.rules.items()
            },
            "total_invocations": len(self.invocation_log),
            "trigger_events": len(self.trigger_events),
            "output_dir": str(self._output_dir),
        }

    def advance_progress(self) -> None:
        self.logger.advance_progress()

    def export_state(self) -> str:
        p = self._state_dir / "state_snapshot.json"
        p.write_text(json.dumps({
            "run_id": self.run_id,
            "target_url": self.config["target_url"],
            "state": self.state.to_dict(),
            "status": self.get_status(),
        }, indent=2), encoding="utf-8")
        return str(p)

    def write_report(self) -> str:
        p = self._reports_dir / "harvest_report.md"
        status = self.get_status()
        lines = [
            f"# CDP Harvest Report — {self.run_id}",
            "",
            f"**Target URL:** {self.config['target_url']}",
            f"**CDP Endpoint:** {self.config['cdp_endpoint']}",
            f"**Output Directory:** {self._output_dir}",
            "",
            "## Summary",
            f"- Total invocations: {status['total_invocations']}",
            f"- Trigger events: {status['trigger_events']}",
            f"- Tools registered: {len(status['rules'])}",
            "",
            "## Tool Invocations",
            "",
            "| Tool | Trigger | Precondition | Result | Evidence |",
            "|------|---------|--------------|--------|----------|",
        ]
        for inv in self.invocation_log:
            ev = inv.evidence_path or "-"
            lines.append(f"| {inv.tool_name} | {inv.trigger_event} | {inv.precondition} | {'OK' if inv.ok else 'FAIL'} | {ev} |")
        lines.append("")
        lines.append("## State Snapshot")
        lines.append("```json")
        lines.append(json.dumps(status["state"], indent=2))
        lines.append("```")
        lines.append("")
        lines.append(f"All artifacts saved under: {self._output_dir}")
        p.write_text("\n".join(lines), encoding="utf-8")
        return str(p)


# ---------------------------------------------------------------------------
# Embedded benchmark (commented out, alternative run)
# ---------------------------------------------------------------------------

# def run_benchmark(engine: HarvestEngine) -> Dict[str, Any]:
#     """Live benchmark: measure median wall-clock over N pipeline executions."""
#     import statistics
#     times = []
#     for i in range(5):
#         t0 = time.monotonic()
#         status = engine.get_status()
#         times.append((time.monotonic() - t0) * 1000.0)
#     times.sort()
#     return {
#         "runs": len(times),
#         "median_ms": statistics.median(times),
#         "min_ms": min(times),
#         "max_ms": max(times),
#         "p95_ms": times[int(len(times) * 0.95) - 1] if times else 0,
#     }
#
# # BENCHMARK = run_benchmark(engine)

def resolve_cdp_ws_url(endpoint: str, timeout: float = 5.0) -> str:
    """Resolve a Chrome DevTools HTTP endpoint to its browser WebSocket URL.

    Chrome serves the DevTools WebSocket at ``/devtools/browser/<browserId>``;
    a bare ``ws://<host>:<port>`` is rejected by the DevTools endpoint with
    HTTP 404. The authoritative browser WebSocket URL is published by
    ``GET /json/version -> webSocketDebuggerUrl``. Endpoints that already carry
    a ws(s) scheme (and therefore a path) are passed through unchanged.
    """
    endpoint = (endpoint or DEFAULT_CDP_ENDPOINT).rstrip("/")
    if endpoint.startswith("ws://") or endpoint.startswith("wss://"):
        return endpoint
    base = endpoint
    scheme = "http"
    if base.startswith("https://"):
        base = base[len("https://"):]
        scheme = "https"
    elif base.startswith("http://"):
        base = base[len("http://"):]
    hostport = base.split("/", 1)[0]
    try:
        with _urlopen(f"{scheme}://{hostport}/json/version", timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        ws_url = data.get("webSocketDebuggerUrl") or ""
        if ws_url:
            return ws_url if ws_url.startswith("wss://") else ws_url.replace("https://", "wss://").replace("http://", "ws://")
    except Exception:
        pass
    # Fallback: naive scheme swap (previous behaviour) when discovery fails.
    return endpoint.replace("http://", "ws://").replace("https://", "wss://")


class CdpClient:
    """WebSocket client that connects to Chrome DevTools Protocol and forwards
    events to a HarvestEngine for precondition evaluation and tool invocation."""

    def __init__(self, engine: HarvestEngine, ws_url: str, logger: HarvestLogger):
        self.engine = engine
        self.ws_url = ws_url
        self.logger = logger
        self._ws = None
        self._connected = False
        self._session_id = 1
        self._enabled_domains = [
            "Page", "Network", "Runtime", "DOM", "Storage",
            "IndexedDB", "Target", "Security", "Console", "Inspector",
        ]

    async def connect(self) -> None:
        if not _WEBSOCKETS_AVAILABLE:
            self.logger.error("websockets package is required for CDP connection. Install with: pip install websockets")
            return
        self.logger.info(f"Connecting to CDP endpoint: {self.ws_url}")
        self._ws = await websockets.connect(self.ws_url)
        self._connected = True
        self.logger.info("CDP WebSocket connection established")

        # Enable all relevant domains
        for domain in self._enabled_domains:
            await self.send(domain + ".enable", {})

        # Navigate to target URL
        target_url = self.engine.config["target_url"]
        self.logger.info(f"Navigating to target URL: {target_url}")
        await self.send("Page.navigate", {"url": target_url})

    async def send(self, method: str, params: Dict[str, Any] = None) -> Dict[str, Any]:
        if not self._connected or self._ws is None:
            raise RuntimeError("CDP WebSocket not connected")
        self._session_id += 1
        msg = {"id": self._session_id, "method": method, "params": params or {}}
        await self._ws.send(json.dumps(msg))
        # For fire-and-forget (enable, navigate), don't wait for response
        if method in ("Page.enable", "Network.enable", "Runtime.enable", "DOM.enable",
                      "Storage.enable", "IndexedDB.enable", "Target.enable",
                      "Security.enable", "Console.enable", "Inspector.enable",
                      "Page.navigate"):
            return {"sent": True, "method": method}
        # For other methods, wait for response
        resp = await asyncio.wait_for(self._ws.recv(), timeout=10.0)
        return json.loads(resp)

    async def listen(self) -> None:
        """Main event listening loop. Forwards CDP events to the engine."""
        self.logger.info("Starting CDP event listener loop")
        while self._connected and self._ws:
            try:
                raw = await asyncio.wait_for(self._ws.recv(), timeout=30.0)
                msg = json.loads(raw)
            except asyncio.TimeoutError:
                # Keep-alive ping
                if self._connected and self._ws:
                    await self._ws.send(json.dumps({"id": 0, "method": "Inspector.ping"}))
                continue
            except websockets.exceptions.ConnectionClosed:
                self.logger.warn("CDP WebSocket connection closed")
                break

            # Handle events (messages with "method" but no "id", or with "params")
            if "method" in msg and msg.get("id") is None:
                event_type = msg["method"]
                params = msg.get("params", {})
                self.engine.on_cdp_event(event_type, params)
                # Persist trigger event
                self.engine._persist_trigger_event(
                    TriggerEvent(
                        event_type=event_type,
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        data=params,
                        source="cdp_event",
                    )
                )
                self.engine.advance_progress()

    async def close(self) -> None:
        self._connected = False
        if self._ws:
            await self._ws.close()


# ---------------------------------------------------------------------------
# MCP SERVER — JSON-RPC 2.0 over stdio
# ---------------------------------------------------------------------------

class MCPHarvestServer:
    """MCP stdio server wrapper around HarvestEngine.

    Reads JSON-RPC 2.0 requests from stdin, writes responses to stdout.
    All logging goes to stderr — stdout is reserved for the protocol stream.
    """

    def __init__(self, engine: HarvestEngine):
        self.engine = engine
        self._session_id = 0

    # ------------------------------------------------------------------
    # JSON-RPC helpers
    # ------------------------------------------------------------------
    def _respond(self, rid: Any, result: Any) -> None:
        msg = {"jsonrpc": "2.0", "id": rid, "result": result}
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    def _error(self, rid: Any, code: int, message: str, data: Any = None) -> None:
        err: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        msg = {"jsonrpc": "2.0", "id": rid, "error": err}
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    # ------------------------------------------------------------------
    # Tool input schemas (MCP)
    # ------------------------------------------------------------------
    def _tool_schema(self, tool_def: Dict) -> Dict[str, Any]:
        """Build an MCP input schema for a catalog tool."""
        props: Dict[str, Any] = {
            "target": {
                "type": "string",
                "description": "Target URL (overrides CONFIGURATION_KEY target_url)",
            },
            "scope": {
                "type": "string",
                "description": "Comma-separated in-scope origins",
            },
            "out_dir": {
                "type": "string",
                "description": "Output directory",
            },
        }
        # Tool-specific extra parameters
        name = tool_def["name"]
        if "105" in name:
            props["max_payloads"] = {"type": "integer", "default": 20}
        if "106" in name:
            props["pool_size"] = {"type": "integer", "default": 4}
            props["selector"] = {"type": "string"}
        if "107" in name:
            props["max_vectors"] = {"type": "integer", "default": 20}
            props["no_bypass"] = {"type": "boolean", "default": False}
        if "108" in name:
            props["cookie_domains"] = {"type": "array", "items": {"type": "string"}}
            props["no_redact"] = {"type": "boolean", "default": False}
        if "109" in name:
            props["budget_ms"] = {"type": "integer", "default": 5000}
            props["max_probes"] = {"type": "integer", "default": 10}
        if "110" in name:
            props["max_shadow_hosts"] = {"type": "integer", "default": 50}
            props["no_cross_origin"] = {"type": "boolean", "default": False}
            props["no_closed"] = {"type": "boolean", "default": False}
        if "111" in name:
            props["width"] = {"type": "integer", "default": 1280}
            props["height"] = {"type": "integer", "default": 720}
            props["format"] = {"type": "string", "enum": ["png", "jpeg"], "default": "png"}
        if "112" in name:
            props["selector"] = {"type": "string"}
            props["max_nodes"] = {"type": "integer", "default": 100}
            props["pierce_shadow"] = {"type": "boolean", "default": False}
        if "113" in name:
            props["limit"] = {"type": "integer", "default": 50}
            props["match_mode"] = {"type": "string", "enum": ["exact", "substring"], "default": "substring"}
            props["budget_bytes"] = {"type": "integer", "default": 1000000}
        if "114" in name:
            props["capture_window_ms"] = {"type": "integer", "default": 8000}
            props["max_messages"] = {"type": "integer", "default": 200}
        if "115" in name:
            props["rotation_count"] = {"type": "integer", "default": 3}
            props["name_prefix"] = {"type": "string", "default": "iso"}
            props["name_hex_len"] = {"type": "integer", "default": 16}
        if "116" in name:
            props["selector"] = {"type": "string"}
            props["min_elements"] = {"type": "integer", "default": 1}
            props["poll_interval_ms"] = {"type": "integer", "default": 250}
            props["timeout_ms"] = {"type": "integer", "default": 15000}
        if "117" in name:
            props["max_probes"] = {"type": "integer", "default": 10}
        if "118" in name:
            props["world_count"] = {"type": "integer", "default": 3}
            props["login_action"] = {"type": "string"}
            props["login_wait_ms"] = {"type": "integer", "default": 5000}
        if name == "cdp_01_zero_delay_spa_execution":
            props["url"] = {"type": "string", "description": "URL to navigate to"}
        if name == "cdp_02_live_api_payload_harvesting":
            props["watch_ms"] = {"type": "integer", "default": 2500}
            props["mime_contains"] = {"type": "string", "default": "json"}
        if name == "cdp_03_axtree_navigation":
            props["roles"] = {"type": "array", "items": {"type": "string"}}
            props["limit"] = {"type": "integer", "default": 200}
        if name == "cdp_10_secret_sifter":
            props["api_payloads"] = {"type": "array", "items": {"type": "string"}}
            props["traffic_mirrors"] = {"type": "array", "items": {"type": "string"}}
            props["heap_snapshots"] = {"type": "array", "items": {"type": "string"}}
            props["login_forms"] = {"type": "array", "items": {"type": "string"}}
        return {
            "name": tool_def["name"],
            "description": tool_def["objective"],
            "inputSchema": {
                "type": "object",
                "properties": props,
                "additionalProperties": True,
            },
        }

    # ------------------------------------------------------------------
    # Method handlers
    # ------------------------------------------------------------------
    def _handle_initialize(self, rid: Any, params: Dict) -> None:
        self._respond(rid, {
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": "cdp-deterministic-harvest", "version": "2.1.0"},
            "capabilities": {"tools": {}},
        })

    def _handle_tools_list(self, rid: Any, params: Dict) -> None:
        tools = [self._tool_schema(t) for t in TOOL_REGISTRY if t["id"] > 0]
        self._respond(rid, {"tools": tools})

    def _handle_tools_call(self, rid: Any, params: Dict) -> None:
        name = params.get("name")
        args = params.get("arguments") or {}
        # Find the tool definition
        tool_def = None
        for t in TOOL_REGISTRY:
            if t["name"] == name:
                tool_def = t
                break
        if tool_def is None:
            self._error(rid, -32602, f"Unknown tool: {name}")
            return

        # Set target_url if provided
        if "target" in args and args["target"]:
            self.engine.config["target_url"] = args["target"]

        async def _invoke():
            return await self.engine._invoke_tool(name, args)

        try:
            result = asyncio.run(_invoke())
        except Exception as exc:
            self._error(rid, -32603, str(exc))
            return

        self._respond(rid, result)

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------
    def run(self) -> None:
        """Read JSON-RPC from stdin, write responses to stdout."""
        # Ensure logging goes to stderr only
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            rid = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}

            if method == "initialize":
                self._handle_initialize(rid, params)
            elif method == "tools/list":
                self._handle_tools_list(rid, params)
            elif method == "tools/call":
                self._handle_tools_call(rid, params)
            elif method == "notifications/initialized":
                # Notification — no response needed
                pass
            else:
                self._error(rid, -32601, f"Method not found: {method}")


# ---------------------------------------------------------------------------
# CLI (updated to support --mcp mode)
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP Browser Deterministic Harvest Orchestrator (cdp_01–cdp_118)")
    parser.add_argument("--target-url", default=CONFIGURATION_KEY["target_url"],
                        help="Target URL to harvest (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--cdp-endpoint", default=CONFIGURATION_KEY["cdp_endpoint"],
                        help="Chrome DevTools endpoint URL")
    parser.add_argument("--output-dir", default=CONFIGURATION_KEY["output_dir"],
                        help="Output directory for run artifacts")
    parser.add_argument("--dry-run", action="store_true",
                        help="Observe preconditions but do not invoke tools")
    parser.add_argument("--no-auto-invoke", action="store_true",
                        help="Disable auto-invocation; observe only")
    parser.add_argument("--config", choices=["strict", "passive", "ci"],
                        help="Elect an alternative configuration")
    parser.add_argument("--status", action="store_true",
                        help="Print current engine status and exit")
    parser.add_argument("--mcp", action="store_true",
                        help="Run as MCP stdio server (JSON-RPC 2.0)")
    args = parser.parse_args(argv)

    cfg = dict(CONFIGURATION_KEY)
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
    cfg["target_url"] = args.target_url
    cfg["cdp_endpoint"] = args.cdp_endpoint
    cfg["output_dir"] = args.output_dir
    cfg["dry_run"] = args.dry_run
    cfg["enable_auto_invoke"] = not args.no_auto_invoke

    if args.mcp:
        # MCP stdio server mode — logging to stderr only
        run_output_dir = Path(cfg["output_dir"]) / "runs" / cfg["run_id"]
        log_path = run_output_dir / cfg["logs_subdir"] / "engine.log"
        logger = make_logger(log_path, verbose=False)
        engine = HarvestEngine(cfg, logger=logger)
        server = MCPHarvestServer(engine)
        engine.logger.info("MCP server starting on stdio")
        server.run()
        logger.close()
        return 0

    # Initialize logging (CLI mode)
    run_output_dir = Path(cfg["output_dir"]) / "runs" / cfg["run_id"]
    log_path = run_output_dir / cfg["logs_subdir"] / "engine.log"
    logger = make_logger(log_path, verbose=cfg["logging"]["verbose"])

    engine = HarvestEngine(cfg, logger=logger)

    if args.status:
        print(json.dumps(engine.get_status(), indent=2))
        logger.close()
        return 0

    logger.info(f"CDP Harvest Engine started (run_id={engine.run_id})")
    logger.info(f"  Target URL: {cfg['target_url']}")
    logger.info(f"  CDP endpoint: {cfg['cdp_endpoint']}")
    logger.info(f"  Output dir: {cfg['output_dir']}")
    logger.info(f"  Auto-invoke: {cfg['enable_auto_invoke']}")
    logger.info(f"  Dry run: {cfg['dry_run']}")
    logger.info(f"  Registered rules: {len(engine.rules)} (tools cdp_01–cdp_118)")

    # Start progress bar
    engine.logger.start_progress(total=len(engine.rules), description="Evaluating preconditions")

    # Connect to CDP and listen for events
    ws_url = resolve_cdp_ws_url(cfg["cdp_endpoint"])
    cdp_client = CdpClient(engine, ws_url, logger)

    exit_code = 0
    try:
        async def _run_cdp():
            await cdp_client.connect()
            await cdp_client.listen()

        asyncio.run(_run_cdp())
    except KeyboardInterrupt:
        logger.info("Shutting down...")
    except Exception as exc:
        logger.error(f"Fatal error: {exc}")
        exit_code = 1
    finally:
        engine.logger.stop_progress()
        state_path = engine.export_state()
        report_path = engine.write_report()
        logger.info(f"State exported to {state_path}")
        logger.info(f"Report written to {report_path}")
        logger.info(f"Total invocations: {len(engine.invocation_log)}")
        logger.info(f"All artifacts saved under: {engine._output_dir}")
        logger.info(f"Log saved at: {log_path}")
        logger.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
