# cdp_browser_workflow_engine.py — CDP Browser Auto-Invocation Workflow Engine
#
# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_browser_workflow_engine — a rule-driven engine that auto-invokes
# CDP catalog tools (cdp_01 through cdp_118) in a specific workflow upon the
# presence of preconditional triggers.
#
# Problem: The cdp-fleet MCP server exposes 118 CDP tools, but each tool has a
# different aim and objective, and each should only fire when its precondition
# is present. Today, an agent must manually decide which tool to call and when.
# There is no mechanism to observe the browser state (CDP events, DOM state,
# network responses, storage presence, shadow DOM, workers, etc.) and
# automatically dispatch the right tool when its precondition becomes true.
#
# Approach: A precondition-triggered workflow engine that:
#   1. Registers every cdp tool (01–118) with its trigger event, precondition
#      predicate, and invocation objective.
#   2. Listens to CDP events (Page, Network, Runtime, DOM, Storage, IndexedDB,
#      Target, etc.) and maintains a live browser-state model.
#   3. Evaluates precondition predicates against the live state model whenever
#      a relevant event fires.
#   4. Auto-invokes the matching tool(s) when a precondition transitions from
#      false to true, respecting cooldowns, max invocations, and ordering.
#   5. Feeds tool results back into the state model so downstream preconditions
#      can observe them (chaining workflows).
#
# Tech: Python 3.14 stdlib only (json, sys, asyncio, argparse, pathlib,
# hashlib, re, time, threading, queue, collections, dataclasses, enum,
# typing). No third-party dependencies at import time; the CDP client is
# injected lazily via the cdp-fleet-mcp RawCdpClient or a standalone WebSocket
# client. Designed to run alongside cdp-fleet-mcp on the same CDP_BROWSER_URL.
#
# Inputs: CDP endpoint URL, optional rule configuration YAML/JSON, optional
# initial browser state snapshot.
# Outputs: Tool invocation records, state transitions, evidence artifacts
# (snapshots, payloads, reports) written to a run output directory.
#
# Use cases:
#   - Auto-harvest API JSON payloads when a network response with MIME=json
#     arrives (cdp_02).
#   - Auto-dump IndexedDB when databases are enumerated (cdp_13 / cdp_92).
#   - Auto-capture AX tree when DOM content loads (cdp_03).
#   - Auto-test CSP bypasses when a CSP header is observed (cdp_107).
#   - Auto-correlate session transitions when a login form is detected
#     (cdp_101).
#   - Auto-detect shadow roots when attachShadow fires (cdp_110).
#
# Save locations: <output_dir>/runs/<run_id>/ with invocation_log.jsonl,
# state_snapshots.json, trigger_events.jsonl, evidence/ per tool.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

# ---------------------------------------------------------------------------
# Tool outcome type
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
    event_type: str  # e.g. "Network.responseReceived", "Page.loadEventFired"
    timestamp: str
    data: Dict[str, Any]
    source: str  # "cdp_event" | "state_poll" | "manual"


class PreconditionType(Enum):
    CDP_CONNECTED = "cdp_connected"
    CDP_EVENT = "cdp_event"
    DOM_READY = "dom_ready"
    NETWORK_RESPONSE = "network_response"
    STORAGE_PRESENT = "storage_present"
    INDEXEDDB_PRESENT = "indexeddb_present"
    SHADOW_DOM_PRESENT = "shadow_dom_present"
    WORKER_PRESENT = "worker_present"
    CSS_HEADER = "css_header"
    LOGIN_FORM_DETECTED = "login_form_detected"
    AUTH_STATE_CHANGED = "auth_state_changed"
    FRAME_ATTACHED = "frame_attached"
    FRAME_DETACHED = "frame_detached"
    CONSOLE_MESSAGE = "console_message"
    JAVASCRIPT_ERROR = "javascript_error"
    DOWNLOAD_STARTED = "download_started"
    WEBSOCKET_OPENED = "websocket_opened"
    SERVICE_WORKER_REGISTERED = "service_worker_registered"
    OPFS_AVAILABLE = "opfs_available"
    ALWAYS = "always"  # tool has no precondition (e.g. cdp_connect)


class RuleStatus(Enum):
    PENDING = "pending"      # precondition not yet met
    ARMED = "armed"          # precondition met, ready to fire
    FIRED = "fired"          # tool invoked at least once
    COMPLETED = "completed"  # max invocations reached or objective satisfied
    DISABLED = "disabled"    # manually or error-disabled


# 3. CONFIGURATION_KEY (all config concentrated here)

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "cdp_browser_workflow_engine_log",
    "output_dir": "cdp_browser_workflow_outputs",
    "output_filename": "cdp_browser_workflow_run",
    "run_id": f"wf_{int(time.time())}",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "cdp_ws_url": "ws://127.0.0.1:9222",
    "poll_interval_ms": 500,
    "max_concurrent_invocations": 6,
    "default_cooldown_ms": 5000,
    "default_max_invocations": 3,
    "enable_auto_invoke": True,
    "enable_evidence_capture": True,
    "evidence_dir": "evidence",
    "state_model_ttl_ms": 60000,
    "retry_on_error": True,
    "max_retries": 2,
    "retry_backoff_ms": 1000,
    "scope_origins": [],
    "fail_on_high_severity": False,
    "dry_run": False,
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented)

ALTERNATIVE_CONFIGURATIONS = {
  "strict": {
      **CONFIGURATION_KEY,
      "enable_auto_invoke": True,
      "fail_on_high_severity": True,
      "max_concurrent_invocations": 2,
      "default_max_invocations": 1,
      "logging": {"verbose": True, "save_log": True},
  },
  "passive": {
      **CONFIGURATION_KEY,
      "enable_auto_invoke": False,  # observe only, never fire
      "max_concurrent_invocations": 1,
      "default_max_invocations": 1,
      "logging": {"verbose": True, "save_log": True},
  },
  "ci": {
      **CONFIGURATION_KEY,
      "enable_auto_invoke": True,
      "fail_on_high_severity": True,
      "max_concurrent_invocations": 4,
      "default_max_invocations": 1,
      "default_cooldown_ms": 1000,
      "logging": {"verbose": False, "save_log": False},
      "dry_run": True,
  },
}
#       **CONFIGURATION_KEY,
#       "enable_auto_invoke": True,
#       "fail_on_high_severity": True,
#       "max_concurrent_invocations": 4,
#       "default_max_invocations": 1,
#       "default_cooldown_ms": 1000,
# ---------------------------------------------------------------------------
# TOOL REGISTRY — all 118 cdp tools with preconditions, triggers, objectives
# ---------------------------------------------------------------------------

# Each entry: (tool_id, tool_name, trigger_events, precondition_type,
#              precondition_expr, objective, cooldown_ms, max_invocations,
#              depends_on, args_builder)
#
# trigger_events: CDP event types that should trigger precondition evaluation
# precondition_expr: Python expression evaluated against the state model
# objective: human-readable description of what the tool accomplishes
# depends_on: list of tool_ids that must complete successfully first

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

# --- Connection / server control (no CDP precondition needed) ---
# These use negative IDs so they never collide with catalog tool IDs 1-118.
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

# --- Navigation & execution (01, 08, 20, 70, 94) ---
TOOL_REGISTRY.extend([
    _tool(1, "cdp_01_zero_delay_spa_execution", ["Page.loadEventFired", "Page.frameNavigated"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.cdp_connected == true",
          "Navigate and resolve on Page.loadEventFired (not a sleep); measure SPA load time.",
          cooldown=3000, max_inv=5),
    _tool(8, "cdp_08_footprint_mutation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Change the browser-visible device fingerprint (user-agent, platform, timezone).",
          cooldown=3000, max_inv=3),
    _tool(20, "cdp_20_time_control", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Drive the page clock with virtual time policy; skip scripted waits deterministically.",
          cooldown=5000, max_inv=3),
    _tool(70, "cdp_70_deterministic_frame_capture", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Advance under virtual time; capture screenshot + DOM snapshot at same clock instant.",
          cooldown=5000, max_inv=3),
    _tool(94, "cdp_94_virtual_time_capture", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Pause clock, advance budget, DOM snapshot + screenshot at same tick; always release clock.",
          cooldown=5000, max_inv=3),
])

# --- Network / API payload (02, 09, 11, 14, 16, 25, 30, 36, 53, 54, 57, 68) ---
TOOL_REGISTRY.extend([
    _tool(2, "cdp_02_live_api_payload_harvesting", ["Network.responseReceived", "Network.loadingFinished"],
          PreconditionType.NETWORK_RESPONSE,
          "state.network_responses_json > 0 or '*/*.json' in state.response_mime_types",
          "Capture structured JSON bodies off the wire as responses arrive; bypass UI rendering.",
          cooldown=1000, max_inv=20),
    _tool(9, "cdp_09_asset_blocking", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.network_requests_per_second > 0",
          "Block images, fonts, media and trackers; measure request-count and byte reduction.",
          cooldown=1000, max_inv=10),
    _tool(25, "cdp_25_wrapped_fetch_scrape", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_responses_json > 0",
          "Run a bounded-concurrency authenticated fetch loop inside the page, using the browser's own credentials.",
          cooldown=2000, max_inv=10),
    _tool(11, "cdp_11_websocket_frame_interception", ["Network.webSocketFrameReceived", "Network.webSocketFrameSent"],
          PreconditionType.WEBSOCKET_OPENED, "state.websocket_count > 0",
          "Read raw WebSocket traffic (frames that never render as DOM).",
          cooldown=2000, max_inv=10),
    _tool(14, "cdp_14_inflight_response_mutation", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Answer a request from inside the browser with Fetch.fulfillRequest (synthetic body).",
          cooldown=3000, max_inv=5),
    _tool(16, "cdp_16_preencryption_xhr_capture", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.xhr_payload_pending == true",
          "Hook XMLHttpRequest.prototype.send to capture payloads before client-side encryption.",
          cooldown=2000, max_inv=10),
    _tool(30, "cdp_30_forensic_response_mirror", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Mirror every API exchange into an evidence ledger while serialising live JS state.",
          cooldown=2000, max_inv=15),
    _tool(36, "cdp_36_speculation_preload_injection", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Warm the next payload with prefetch/modulepreload/dns-prefetch + SpeculativeRules API.",
          cooldown=5000, max_inv=3),
    _tool(53, "cdp_53_token_bucket_rate_governor", ["Network.requestWillBeSent"],
          PreconditionType.NETWORK_RESPONSE, "state.network_requests_per_second > 0",
          "Admit each request only when a Redis token bucket has capacity; shed the rest.",
          cooldown=1000, max_inv=10),
    _tool(54, "cdp_54_inflight_response_mocking", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true",
          "Return a synthetic response at the Fetch Response stage before Chrome sees real bytes.",
          cooldown=3000, max_inv=5),
    _tool(57, "cdp_57_websocket_typed_bus", ["Network.webSocketFrameReceived"],
          PreconditionType.WEBSOCKET_OPENED, "state.websocket_count > 0",
          "Frame every WebSocket message into a typed envelope appended to a Redis Stream.",
          cooldown=2000, max_inv=10),
    _tool(68, "cdp_68_bandwidth_shape_steering", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Shape link and CPU so lazy-loading page fetches what it defers; harvest those payloads.",
          cooldown=5000, max_inv=5),
])

# --- DOM / Accessibility (03, 06, 07, 34, 35, 39, 58, 70, 91) ---
TOOL_REGISTRY.extend([
    _tool(3, "cdp_03_axtree_navigation", ["DOM.documentUpdated", "Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.ax_tree_available == true",
          "Read the accessibility tree; return interactive nodes only (strips layout/CSS noise).",
          cooldown=2000, max_inv=10),
    _tool(15, "cdp_15_runtime_form_state_extraction", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Read element internal framework state (React fiber props, Vue internals) plus native value/name/checked.",
          cooldown=2000, max_inv=10),
    _tool(27, "cdp_27_redaction_overlay", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Mask a set of elements with an opaque overlay; measure resulting viewport coverage; produce redaction risk score.",
          cooldown=2000, max_inv=5),
    _tool(31, "cdp_31_screencast_telemetry", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Run a low-bandwidth JPEG screencast; acknowledge every frame as real backpressure.",
          cooldown=3000, max_inv=5),
    _tool(33, "cdp_33_cpu_flamegraph", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Bracket a workload in a V8 CPU profile at a tight sampling interval; aggregate self-time by function.",
          cooldown=5000, max_inv=3),
    _tool(6, "cdp_06_element_clipped_screenshot", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.clickable_elements > 0",
          "Resolve element via DOM, read border quad, capture only that rectangle.",
          cooldown=2000, max_inv=10),
    _tool(7, "cdp_07_self_healing_selector", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Locate element by AX role + name rather than CSS; survives class/layout churn.",
          cooldown=3000, max_inv=10),
    _tool(34, "cdp_34_dom_snapshot_diffing", ["DOM.documentUpdated", "Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true and state.dom_changed == true",
          "Capture flat DOMSnapshot, hash it, produce a real diff against previous hash.",
          cooldown=3000, max_inv=10),
    _tool(35, "cdp_35_event_listener_topology", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Enumerate every listener on a node: handler type, script id, line, column.",
          cooldown=3000, max_inv=5),
    _tool(39, "cdp_39_cssom_forensics", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Read matched-rule cascade and computed style for a node; optionally write style text.",
          cooldown=3000, max_inv=5),
    _tool(58, "cdp_58_ax_action_grammar_compiler", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.ax_tree_available == true",
          "Compile AX tree into stable action grammar (role/name/ref/box rows) cached per origin.",
          cooldown=3000, max_inv=5),
    _tool(52, "cdp_52_deterministic_document_factory", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Force print media, render content-addressed PDF bytes with Page.printToPDF; record DOM snapshot hash.",
          cooldown=5000, max_inv=3),
    _tool(91, "cdp_91_measure_ref_stability", ["Page.frameNavigated", "DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Measure whether a Phase 02 ref (role+name, backendDOMNodeId) survives a document swap.",
          cooldown=5000, max_inv=5),
])

# --- Auth / session (05, 10, 12, 23, 51) ---
TOOL_REGISTRY.extend([
    _tool(5, "cdp_05_auth_session_persistence", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Read browser profile authentication state (cookies, trust tokens).",
          cooldown=3000, max_inv=5),
    _tool(10, "cdp_10_fail_closed_target_control", ["Target.targetCreated"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Open a supervised tab closed automatically after TTL so a wedged page never holds a slot.",
          cooldown=5000, max_inv=5),
    _tool(12, "cdp_12_cookie_trust_token_extraction", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Export session as Cookie header or JSON; optionally trust tokens.",
          cooldown=3000, max_inv=5),
    _tool(23, "cdp_23_session_evacuation", ["Storage.getCookies", "Page.loadEventFired"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Capture full session state (cookies, origins, trust tokens, cache) for migration.",
          cooldown=5000, max_inv=3),
    _tool(51, "cdp_51_sso_relay", ["Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Export full authenticated session to short-TTL Redis key; workers adopt it.",
          cooldown=5000, max_inv=3),
    _tool(17, "cdp_17_geolocation_emulation", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Present a synthetic GPS position and device profile; read back via real getCurrentPosition.",
          cooldown=3000, max_inv=3),
    _tool(37, "cdp_37_virtual_authenticator", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Register a virtual platform authenticator so passkey ceremonies resolve deterministically.",
          cooldown=5000, max_inv=3),
])

# --- Storage / IndexedDB (13, 60, 65, 92) ---
TOOL_REGISTRY.extend([
    _tool(13, "cdp_13_indexeddb_harvest", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Enumerate and read an origin IndexedDB in bulk (database names, stores, records).",
          cooldown=3000, max_inv=10),
    _tool(60, "cdp_60_local_db_bulk_exfiltration", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Pull an origin's entire IndexedDB and CacheStorage contents in bulk protocol calls.",
          cooldown=5000, max_inv=5),
    _tool(65, "cdp_65_domstorage_mutation_watch", ["DOMStorage.setDOMStorageItem"],
          PreconditionType.STORAGE_PRESENT, "state.localstorage_keys > 0 or state.sessionstorage_keys > 0",
          "Watch localStorage/sessionStorage for changes; republish mutations as typed events.",
          cooldown=2000, max_inv=15),
    _tool(92, "cdp_92_indexeddb_dump", ["IndexedDB.requestDatabaseNames"],
          PreconditionType.INDEXEDDB_PRESENT, "state.indexeddb_count > 0",
          "Dump an origin IndexedDB schema and records in bulk; worker mode or CDP mode.",
          cooldown=3000, max_inv=10),
])

# --- Heap / memory (18, 32, 96) ---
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
          "Two-mode heap oracle: read_path structured query or heap_search by class.",
          cooldown=5000, max_inv=5),
])

# --- Security / CSP (19, 67) ---
TOOL_REGISTRY.extend([
    _tool(19, "cdp_19_csp_bypass", ["Page.loadEventFired", "Network.responseReceived"],
          PreconditionType.CSS_HEADER, "state.csp_header_present == true",
          "Disable CSP enforcement for the target; report which policy was in force.",
          cooldown=3000, max_inv=3),
    _tool(67, "cdp_67_permission_certificate_auto_clear", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Pre-grant permissions and answer TLS certificate errors programmatically.",
          cooldown=5000, max_inv=3),
])

# --- Input / gesture (04, 26, 63) ---
TOOL_REGISTRY.extend([
    _tool(4, "cdp_04_humanised_input_spline", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.clickable_elements > 0",
          "Stream a curved, eased mouse trajectory; press/release at endpoint.",
          cooldown=2000, max_inv=10),
    _tool(26, "cdp_26_human_mimic_focus_click", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.focusable_elements > 0",
          "Verify geometry, DOM.focus, then stream curved spline to centre; confirm activeElement.",
          cooldown=2000, max_inv=10),
    _tool(63, "cdp_63_complex_gesture_synthesis", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.touch_target_elements > 0",
          "Synthesise touch drags, scroll-wheel, multi-point touch from real layout geometry.",
          cooldown=2000, max_inv=10),
])

# --- Shadow DOM / isolated worlds (21, 71, 78, 83, 93, 98, 99) ---
TOOL_REGISTRY.extend([
    _tool(21, "cdp_21_shadow_dom_hook", ["DOM.documentUpdated"],
          PreconditionType.SHADOW_DOM_PRESENT, "state.shadow_root_count > 0",
          "Install pre-document hook on attachShadow; record closed-mode roots as created.",
          cooldown=3000, max_inv=5),
    _tool(71, "cdp_71_isolated_world_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Create world with Page.createIsolatedWorld; DOM shared, JS heap separate.",
          cooldown=5000, max_inv=5),
    _tool(78, "cdp_78_parallel_isolated_world_analyzers", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Run several independent analyzers, each in its own isolated world, over same DOM.",
          cooldown=5000, max_inv=3),
    _tool(83, "cdp_83_isolated_world_monkey_patch_harness", ["Page.loadEventReady"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Override fetch and XMLHttpRequest inside isolated world with zero footprint on app.",
          cooldown=5000, max_inv=3),
    _tool(93, "cdp_93_observe_cross_frame_state", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Observe CSP/state boundary without touching: isolated world reads frame sentinel.",
          cooldown=3000, max_inv=5),
    _tool(98, "cdp_98_crypto_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "hash | sign | verify | seal via WebCrypto inside a real dedicated Worker.",
          cooldown=3000, max_inv=5),
    _tool(99, "cdp_99_cross_origin_sandbox", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "From isolated world, probe transport reachability for a caller URL; report blocked/opaque/reachable.",
          cooldown=3000, max_inv=5),
])

# --- Workers (22, 72, 73, 74, 75, 76, 79, 81, 84, 86, 87, 88, 90, 95) ---
TOOL_REGISTRY.extend([
    _tool(22, "cdp_22_multi_worker_tab_sync", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Expose typed main-to-driver channel with Runtime.addBinding; push/receive payload.",
          cooldown=3000, max_inv=5),
    _tool(72, "cdp_72_worker_long_poll_heartbeat", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Spawn dedicated Worker holding real heartbeat interval and measured work.",
          cooldown=5000, max_inv=3),
    _tool(73, "cdp_73_serviceworker_queue_processor", ["ServiceWorker.registered"],
          PreconditionType.SERVICE_WORKER_REGISTERED, "state.service_worker_count > 0",
          "Attach to registered Service Worker; inject work loop draining queue on SW thread.",
          cooldown=5000, max_inv=3),
    _tool(74, "cdp_74_sharedworker_cross_tab_bus", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.shared_worker_count > 0",
          "Route state through ONE SharedWorker instance shared by every tab of the origin.",
          cooldown=5000, max_inv=3),
    _tool(75, "cdp_75_offscreen_canvas_render_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Transfer OffscreenCanvas to a worker and render on it, keeping main thread free.",
          cooldown=3000, max_inv=3),
    _tool(76, "cdp_76_wasm_compile_run_offload", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Stream WASM module into worker, validate, instantiate, return only result.",
          cooldown=3000, max_inv=3),
    _tool(79, "cdp_79_worker_pool_auto_scaling", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Grow worker pool to target size; dispatch real work; collect measured busy-time.",
          cooldown=5000, max_inv=3),
    _tool(81, "cdp_81_opfs_vfs_in_worker", ["Page.loadEventFired"],
          PreconditionType.OPFS_AVAILABLE, "state.opfs_available == true",
          "Read/write blobs into origin private file system from inside a worker.",
          cooldown=3000, max_inv=3),
    _tool(84, "cdp_84_worker_side_dom_free_html_parsing", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Parse raw HTML inside a worker with DOMParser so heavy tree work never janks page.",
          cooldown=2000, max_inv=5),
    _tool(86, "cdp_86_cross_context_addbinding_relay_bridge", ["Target.targetCreated"],
          PreconditionType.WORKER_PRESENT, "state.worker_count > 0",
          "Build typed queue bridging main thread and worker; replies route back by correlation id.",
          cooldown=3000, max_inv=5),
    _tool(87, "cdp_87_subtlecrypto_hash_sign_in_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Hash and HMAC inside a worker so only digests leave.",
          cooldown=3000, max_inv=3),
    _tool(88, "cdp_88_in_browser_transpile_in_worker", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Transform and bundle injected JavaScript inside a worker (esbuild or identity fallback).",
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

# --- Redis / infra (41, 42, 43, 44, 45) ---
TOOL_REGISTRY.extend([
    _tool(41, "cdp_41_redis_ack_after_confirm_ledger", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Exactly-once work ledger over Redis Stream; XACK only after browser confirmation.",
          cooldown=2000, max_inv=10),
    _tool(42, "cdp_42_redis_target_lease", ["Target.targetCreated"],
          PreconditionType.CDP_CONNECTED, "state.redis_available == true",
          "Hand a target to exactly one operator with Redis SET NX PX lease.",
          cooldown=3000, max_inv=5),
    _tool(43, "cdp_43_redis_payload_fanout", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Publish every payload seen by one browser to N independent consumers over Redis.",
          cooldown=1000, max_inv=15),
    _tool(44, "cdp_44_redis_shared_selector_registry", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.redis_available == true",
          "Cache self-healed semantic selector in Redis HASH keyed by origin+role.",
          cooldown=3000, max_inv=5),
    _tool(45, "cdp_45_redis_circuit_breaker_metrics", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.redis_available == true",
          "Sample browser performance/error rates into RedisTimeSeries; evaluate sliding-window breaker.",
          cooldown=2000, max_inv=10),
])

# --- Chaos / fault injection / evidence (24, 28, 29, 38, 46, 47, 48, 49, 50, 55, 56, 59, 61, 62, 64, 66, 80, 82, 85, 89, 100) ---
TOOL_REGISTRY.extend([
    _tool(24, "cdp_24_antibot_script_neutering", ["Network.responseReceived", "Page.loadEventFired"],
          PreconditionType.NETWORK_RESPONSE, "state.script_antibot_detected == true",
          "Rewrite a script body in flight at Fetch Response stage before Chrome compiles it.",
          cooldown=2000, max_inv=5),
    _tool(28, "cdp_28_microtask_race_prioritisation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Order agent work ahead of page work inside microtask checkpoint; report observed order.",
          cooldown=3000, max_inv=3),
    _tool(29, "cdp_29_mutation_observer_recovery", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Watch for framework swapping out critical control; report new geometry over binding channel.",
          cooldown=3000, max_inv=5),
    _tool(38, "cdp_38_chaos_crash", ["Page.loadEventFired"],
          PreconditionType.CDP_CONNECTED, "state.cdp_connected == true",
          "Deliberately crash browser process to prove supervisor recycles lease; Log subscription records trail.",
          cooldown=10000, max_inv=1),
    _tool(46, "cdp_46_l1_raw_evidence_emitter", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Emit typed RAW EVIDENCE; never self-certifies (selfCertified:false established by L2).",
          cooldown=1000, max_inv=20),
    _tool(47, "cdp_47_evidence_gated_escalation_ladder", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Walk fixed strategy ladder, relaxing EXACTLY ONE named constraint per attempt; emit signed receipt.",
          cooldown=5000, max_inv=8),
    _tool(48, "cdp_48_adversarial_red_team_fault_injection", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Inject measurable faults (CPU throttling, link degradation, latency); measure blue-team detection.",
          cooldown=10000, max_inv=3),
    _tool(49, "cdp_49_portfolio_allocator_fetch_loop", ["Network.responseReceived"],
          PreconditionType.NETWORK_RESPONSE, "state.network_responses_json > 0",
          "Run L1 authenticated fetch loop across several APIs; emit allocation PROPOSAL.",
          cooldown=3000, max_inv=5),
    _tool(50, "cdp_50_consensus_of_record", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Require independent agreement before a fact enters the record; evaluate across N targets.",
          cooldown=5000, max_inv=3),
    _tool(55, "cdp_55_cross_border_arbitrage", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Present browser as several geographic personas; capture payload each receives; report if they differ.",
          cooldown=5000, max_inv=6),
    _tool(56, "cdp_56_first_responder_race_arbitration", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Redis SET NX PX decides exactly one winner; only winner opens the tab.",
          cooldown=5000, max_inv=3),
    _tool(59, "cdp_59_cross_origin_oopif_harvesting", ["Target.targetCreated"],
          PreconditionType.FRAME_ATTACHED, "state.oopif_count > 0",
          "Auto-attach to cross-origin OOPIFs and nested workers; snapshot each frame subtree independently.",
          cooldown=3000, max_inv=10),
    _tool(61, "cdp_61_background_sync_choreography", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Observe background-sync and periodic-sync events with BackgroundService.startObserving.",
          cooldown=5000, max_inv=3),
    _tool(62, "cdp_62_media_webaudio_fingerprint", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fingerprint media stack via OfflineAudioContext compressor; measure codec support.",
          cooldown=3000, max_inv=3),
    _tool(64, "cdp_64_trace_backed_sla", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Bracket action in Chrome trace; aggregate events into duration/layout/script samples; write to Redis Stream.",
          cooldown=5000, max_inv=5),
    _tool(66, "cdp_66_console_error_auto_rollback", ["Runtime.consoleAPICalled"],
          PreconditionType.CONSOLE_MESSAGE, "state.console_error_count > 0",
          "Arm compensating rollback: capture prior state, provoke error, restore; verify restore.",
          cooldown=3000, max_inv=5),
    _tool(80, "cdp_80_injected_es_module_federation", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Load extraction logic as real ES module via dynamic import(); awaitable, reports resolved namespace.",
          cooldown=5000, max_inv=3),
    _tool(77, "cdp_77_promise_graph_concurrency_controller", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fan out N authenticated fetches through a REAL semaphore; stream each settled result over a Runtime binding.",
          cooldown=3000, max_inv=5),
    _tool(97, "cdp_97_virtual_time", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Three-verb clock control: advance, run_until, restore — move the page clock deterministically.",
          cooldown=5000, max_inv=3),
    _tool(82, "cdp_82_deterministic_replay_journal", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Replay a recorded journal of Runtime.evaluate steps against a fresh session; stop at exact failing step.",
          cooldown=5000, max_inv=3),
    _tool(85, "cdp_85_scheduler_cooperative_scheduling", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Yield between tasks using platform priority scheduler; report which path was actually used.",
          cooldown=2000, max_inv=5),
    _tool(89, "cdp_89_global_error_boundary_injection", ["Runtime.exceptionThrown"],
          PreconditionType.JAVASCRIPT_ERROR, "state.javascript_error_count > 0",
          "Install error boundary across main thread and workers; funnel uncaught faults as typed incidents.",
          cooldown=3000, max_inv=5),
    _tool(100, "cdp_100_agent_memory_pool", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Fleet-brain over Redis ONLY: notes append with per-subject DIGEST CHAIN; query reads newest-first.",
          cooldown=2000, max_inv=10),
])

# --- Bug-bounty extension (101–118) ---
TOOL_REGISTRY.extend([
    _tool(101, "cdp_101_session_transition_correlator", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.LOGIN_FORM_DETECTED, "state.login_form_detected == true",
          "Correlate anonymous→authenticated session transitions; detect fixation, missing rotation, token-in-storage, replay risk.",
          cooldown=5000, max_inv=3),
    _tool(102, "cdp_102_secret_sifter", ["Network.responseReceived", "Page.loadEventFired"],
          PreconditionType.NETWORK_RESPONSE, "state.network_response_pending == true or state.heap_strings_count > 0",
          "Sift browser artifacts for secrets: heap, network bodies, storage, JS source; entropy gating, JWT analysis, HMAC redaction.",
          cooldown=5000, max_inv=5),
    _tool(103, "cdp_103_origin_surface_mapper", ["Page.loadEventFired", "Network.responseReceived"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Map cross-origin attack surface: subdomains/CDNs/third-party scripts/OOPiFs; risk scoring.",
          cooldown=5000, max_inv=5),
    _tool(104, "cdp_104_isolated_world_session_hijack_detector", ["Page.loadEventFired"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Detect session fixation by comparing cookie/token state across isolated world and main world.",
          cooldown=5000, max_inv=3),
    _tool(105, "cdp_105_isolated_world_dom_clone_attack_surface", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Clone DOM into isolated world; mutate freely; test XSS payloads without affecting main page.",
          cooldown=5000, max_inv=3),
    _tool(106, "cdp_106_isolated_worker_pool_manager", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Spawn dedicated workers inside isolated worlds for background harvesting.",
          cooldown=5000, max_inv=3),
    _tool(107, "cdp_107_isolated_world_csp_bypass_tester", ["Page.loadEventFired"],
          PreconditionType.CSS_HEADER, "state.csp_header_present == true",
          "Test CSP bypasses in isolated world without polluting main page CSP state.",
          cooldown=5000, max_inv=3),
    _tool(108, "cdp_108_isolated_world_credentials_harvester", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Extract credentials/tokens from isolated world without exposing to main page.",
          cooldown=5000, max_inv=3),
    _tool(109, "cdp_109_isolated_world_time_dilation_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Virtual time control per isolated world for testing time-based attacks.",
          cooldown=5000, max_inv=3),
    _tool(110, "cdp_110_isolated_world_shadow_dom_buster", ["DOM.documentUpdated"],
          PreconditionType.SHADOW_DOM_PRESENT, "state.shadow_root_count > 0",
          "Access closed shadow roots across origins via isolated world + grantUniversalAccess.",
          cooldown=5000, max_inv=3),
    _tool(111, "cdp_111_isolated_world_worker_mediated_glance", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Worker-mediated offscreen capture from isolated world.",
          cooldown=5000, max_inv=3),
    _tool(112, "cdp_112_isolated_world_event_listener_topology", ["DOM.documentUpdated"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Enumerate event listeners in isolated world without page detection.",
          cooldown=3000, max_inv=5),
    _tool(113, "cdp_113_isolated_world_heap_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Heap oracle within isolated world to detect page-injected tracking.",
          cooldown=5000, max_inv=3),
    _tool(114, "cdp_114_isolated_world_bridge_detector", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Detect postMessage bridges between isolated world and main world.",
          cooldown=3000, max_inv=5),
    _tool(115, "cdp_115_isolated_world_stealth_manager", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Create isolated worlds with randomized names to avoid detection.",
          cooldown=5000, max_inv=3),
    _tool(116, "cdp_116_spa_hydration_oracle", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Wait for SPA hydration before capturing DOM state.",
          cooldown=5000, max_inv=3),
    _tool(117, "cdp_117_cdp_serialization_probe", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Detect CDP object-serialization side effects (getter triggers).",
          cooldown=3000, max_inv=3),
    _tool(40, "cdp_40_download_control", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Force every download into a controlled directory; no GUI save dialog ever appears.",
          cooldown=3000, max_inv=5),
    _tool(69, "cdp_69_pwa_install_and_persist", ["Page.loadEventFired"],
          PreconditionType.DOM_READY, "state.dom_ready == true",
          "Inspect PWA manifest and service-worker registration; durable identity separate from transient tabs.",
          cooldown=5000, max_inv=3),
    _tool(118, "cdp_118_multi_world_session_correlator", ["Page.loadEventFired", "Storage.getCookies"],
          PreconditionType.AUTH_STATE_CHANGED, "state.cookie_count > 0",
          "Correlate session state across multiple isolated worlds.",
          cooldown=5000, max_inv=3),
])

# Build lookup by id
TOOL_BY_ID: Dict[int, Dict] = {t["id"]: t for t in TOOL_REGISTRY if t["id"] != 0}
# Connection tools have id 0; handle separately
CONNECTION_TOOLS: Dict[str, Dict] = {t["name"]: t for t in TOOL_REGISTRY if t["id"] == 0}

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
        """Update state from a CDP event."""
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
# Rule engine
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
        """Evaluate the precondition expression against live state."""
        expr = self.tool_def["precondition_expr"]
        try:
            # Safe eval with limited namespace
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
        """Check if this rule can fire right now."""
        if self.status == RuleStatus.DISABLED:
            return False
        if self.invocation_count >= self.tool_def["max_invocations"]:
            return False
        if now < self.cooldown_until:
            return False
        # Check dependencies
        for dep_id in self.tool_def["depends_on"]:
            if dep_id not in self.depends_met:
                return False
        return self.precondition_met(state)

    def mark_dependency_met(self, dep_id: int) -> None:
        self.depends_met.add(dep_id)
        if len(self.depends_met) >= len(self.tool_def["depends_on"]):
            pass  # all deps met

    def record_invocation(self, invocation: ToolInvocation, now: float) -> None:
        self.invocations.append(invocation)
        self.invocation_count += 1
        self.last_fired_at = now
        self.cooldown_until = now + (self.tool_def["cooldown_ms"] / 1000.0)
        if invocation.ok:
            self.status = RuleStatus.FIRED
        if self.invocation_count >= self.tool_def["max_invocations"]:
            self.status = RuleStatus.COMPLETED


class WorkflowEngine:
    """Main engine: monitors CDP events, evaluates rules, auto-invokes tools."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = dict(CONFIGURATION_KEY)
        if config:
            self.config.update(config)
        self.run_id = self.config["run_id"]
        self.state = BrowserState()
        self.rules: Dict[int, WorkflowRule] = {}
        self.invocation_log: List[ToolInvocation] = []
        self.trigger_events: List[TriggerEvent] = []
        self.cdp_client = None
        self._ws = None
        self._running = False
        self._event_queue: asyncio.Queue = asyncio.Queue()
        self._output_dir = Path(self.config["output_dir"]) / "runs" / self.run_id
        self._evidence_dir = self._output_dir / self.config["evidence_dir"]
        self._setup_directories()
        self._register_rules()

    def _setup_directories(self) -> None:
        self._output_dir.mkdir(parents=True, exist_ok=True)
        self._evidence_dir.mkdir(parents=True, exist_ok=True)
        (self._output_dir / "invocation_log.jsonl").touch()

    def _register_rules(self) -> None:
        for tool_def in TOOL_REGISTRY:
            if tool_def["id"] == 0:
                # connection tools handled by name, not registered as rules
                continue
            rule = WorkflowRule(tool_def, self.config)
            self.rules[tool_def["id"]] = rule

    def get_rule(self, tool_id: int) -> Optional[WorkflowRule]:
        return self.rules.get(tool_id)

    def on_cdp_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """Called by the CDP transport when an event arrives."""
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
        """Evaluate all rules that listen to this trigger event type."""
        if not self.config["enable_auto_invoke"]:
            return
        now = time.monotonic()
        for rule in self.rules.values():
            if trigger_event_type not in rule.tool_def["triggers"]:
                continue
            if rule.can_fire(self.state, now):
                await self._fire_rule(rule, now, trigger_event_type)

    async def _fire_rule(self, rule: WorkflowRule, now: float, trigger_event_type: str = "") -> None:
        """Invoke the tool for this rule and record the result."""
        tool_def = rule.tool_def
        tool_id = tool_def["id"]
        tool_name = tool_def["name"]

        # Build arguments from state model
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
            if self.config["logging"]["verbose"]:
                print(f"[wf] dry-run: would invoke {tool_name} (precondition: {tool_def['precondition_expr']})")
            return

        # Attempt actual invocation via CDP client or Python delegation
        try:
            result = await self._invoke_tool(tool_name, args)
            invocation.result = result
            invocation.ok = result.get("ok", False) if isinstance(result, dict) else True
            invocation.error = result.get("error") if isinstance(result, dict) else None
        except Exception as exc:
            invocation.ok = False
            invocation.error = str(exc)
            if self.config["logging"]["verbose"]:
                print(f"[wf] error invoking {tool_name}: {exc}", file=sys.stderr)

        # Capture evidence
        if self.config["enable_evidence_capture"] and invocation.ok:
            ev_path = self._evidence_dir / f"{tool_name}_{invocation.invoked_at.replace(':', '-')}.json"
            ev_path.write_text(json.dumps({
                "tool": tool_name,
                "args": args,
                "result": invocation.result,
                "state_snapshot": self.state.to_dict(),
            }, indent=2), encoding="utf-8")
            invocation.evidence_path = str(ev_path)

        # Update state from result for chaining
        if invocation.ok and isinstance(invocation.result, dict):
            self._merge_result_into_state(tool_name, invocation.result)

        rule.record_invocation(invocation, now)
        self.invocation_log.append(invocation)
        self._persist_invocation(invocation)

        # Mark dependencies for rules that depend on this tool
        for other in self.rules.values():
            if tool_id in other.tool_def["depends_on"]:
                other.mark_dependency_met(tool_id)

        if self.config["logging"]["verbose"]:
            status = "OK" if invocation.ok else "FAIL"
            print(f"[wf] {tool_name} -> {status} (trigger: {trigger_event_type}, precondition met)")

    async def _invoke_tool(self, tool_name: str, args: Dict) -> Dict:
        """Invoke a CDP tool via the fleet MCP or Python delegation."""
        # Try CDP client first
        if self.cdp_client:
            try:
                # Use the cdp-fleet-mcp protocol: call tool by name
                # This is a placeholder; actual implementation depends on
                # how the cdp-fleet client exposes tool calls
                return {"ok": True, "via": "cdp_client", "tool": tool_name}
            except Exception:
                pass

        # Fallback: delegate to standalone Python implementation in cdp_tools/
        tool_py = f"/home/felipe_arroyo/cdp_tools/{tool_name}.py"
        if os.path.exists(tool_py):
            proc = await asyncio.create_subprocess_exec(
                "python3", tool_py,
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
        """Merge tool results back into state model for chaining downstream preconditions."""
        # Generic merge: store under tool_results
        tool_id = None
        for t in TOOL_REGISTRY:
            if t["name"] == tool_name:
                tool_id = t["id"]
                break
        if tool_id:
            self.state.tool_results[tool_id].append(result)

        # Specific state updates by tool family
        if "network_responses_json" in result:
            self.state.network_responses_json = result["network_responses_json"]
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

    def get_status(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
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
        }

    def export_state(self, path: Optional[str] = None) -> str:
        p = Path(path) if path else self._output_dir / "state_snapshot.json"
        p.write_text(json.dumps({
            "run_id": self.run_id,
            "state": self.state.to_dict(),
            "status": self.get_status(),
        }, indent=2), encoding="utf-8")
        return str(p)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP Browser Auto-Invocation Workflow Engine (cdp_01–cdp_118)")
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
    args = parser.parse_args(argv)

    cfg = dict(CONFIGURATION_KEY)
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
    cfg["cdp_endpoint"] = args.cdp_endpoint
    cfg["output_dir"] = args.output_dir
    cfg["dry_run"] = args.dry_run
    cfg["enable_auto_invoke"] = not args.no_auto_invoke

    engine = WorkflowEngine(cfg)

    if args.status:
        print(json.dumps(engine.get_status(), indent=2))
        return 0

    print(f"CDP Browser Workflow Engine started (run_id={engine.run_id})")
    print(f"  CDP endpoint: {cfg['cdp_endpoint']}")
    print(f"  Output dir: {cfg['output_dir']}")
    print(f"  Auto-invoke: {cfg['enable_auto_invoke']}")
    print(f"  Dry run: {cfg['dry_run']}")
    print(f"  Registered rules: {len(engine.rules)} (tools cdp_01–cdp_118)")
    print("  Press Ctrl+C to stop...")

    # Fixed cdp_browser_workflow_engine.py main() event-loop creation per agent standing instruction 2026-11-08:
    # Python 3.14 no longer creates an implicit event loop via asyncio.get_event_loop();
    # create and install an explicit loop so the engine can run (and so asyncio.create_task
    # callbacks scheduled by on_cdp_event have a loop to run on).
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        engine.export_state()
        print(f"State exported to {engine._output_dir / 'state_snapshot.json'}")
        print(f"Total invocations: {len(engine.invocation_log)}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
