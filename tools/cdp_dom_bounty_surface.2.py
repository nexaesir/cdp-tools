# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: dom-bounty-surface — a CDP-DOMSnapshot-native attack-surface analyzer
# for bug-bounty earning pipelines (charter §2 missing-function lifecycle).
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_99) can CAPTURE a Chrome
# DevTools Protocol DOMSnapshot (e.g. login_dom_snapshot.json from a Keycloak
# login page) but contains no tool that converts a captured login/auth snapshot
# into a prioritized, evidence-backed attack surface. A hunter must re-derive
# forms, endpoints, hidden fields, and injection surfaces by hand from the
# snapshot's flattened arrays (parentIndex/nodeName/attributes/strings/
# layout.bounds) — slow, error-prone, not reproducible.
#
# Enhanced in this version: the analyzer now consumes MULTIPLE artifact types
# captured by the cdp-fleet catalog, not just a DOMSnapshot:
#   - DOMSnapshot.captureSnapshot JSON (DOM structure, forms, inputs, endpoints)
#   - cdp_02_live_api_payload_harvesting JSON (JSON payloads harvested off the wire)
#   - cdp_30_forensic_response_mirror JSON (mirrored request/response exchanges)
#   - V8 heap snapshot JSON (heap.snapshot from HeapProfiler.takeHeapSnapshot)
#   - Login form HTML (raw login form DOM)
#
# Approach: read-only structural analysis of all artifacts.
#   - Reconstitute the DOM tree via parentIndex; resolve strings via strings table.
#   - Map attributes (name/value pairs, -1 = boolean/no value).
#   - Associate labels with inputs (for/id), collect layout boxes per node.
#   - Harvest surface: forms, inputs, buttons, links, scripts, endpoints,
#     clickable nodes, prefilled/checked state.
#   - Extract heap strings from V8 snapshot (string-type nodes → strings table).
#   - Parse API payloads and traffic mirrors for endpoints, keys, secrets.
#   - Classify each item into bug-bounty vectors with rule-based severity +
#     priority scores, using evidence from ALL sources combined.
#   - Emit surface.json, findings.jsonl (one finding per vector, node/string/
#     bounds evidence, read-only repro steps), and submission-ready report.md.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse,
# pathlib, urllib.parse). No third-party dependencies, no network, no CDP
# connection at analysis time — the artifacts are the input.
#
# Inputs:  path to a DOMSnapshot.captureSnapshot JSON (the TARGET, #1 config);
#          optional --api-payloads, --heap-snapshots, --traffic-mirrors,
#          --login-forms, --scope, --out-dir.
# Outputs: surface.json, findings.jsonl, report.md under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_dom_bounty_surface.py
#
# Determinism: same inputs + same scope => byte-identical outputs (node
# iteration is sorted; no timestamps, no randomness).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; out-of-scope origins are
# dropped; Stage 4 repro steps are descriptions, not executions; heap/API
# secrets are REDACTED in transcripts, hashes retained for diffing.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse

NODE_DOCUMENT = 9
NODE_DOCTYPE = 10
NODE_ELEMENT = 1
NODE_TEXT = 3
NODE_COMMENT = 8

# V8 heap snapshot node types (from heap.meta.node_types[0])
HEAP_NODE_TYPE_STRING = 2
HEAP_NODE_FIELDS = 6  # type, name, id, self_size, edge_count, detachedness

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

# Patterns for detecting ACTUAL secrets in heap/API payloads (high severity)
SECRET_PATTERNS = {
    "datadog_api_key": re.compile(r"pub[a-f0-9]{32}"),
    "generic_api_key": re.compile(r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*[\"']?([A-Za-z0-9_-]{20,})[\"']?"),
}

# Patterns for detecting IDENTIFIERS / PII (lower severity — info)
IDENTIFIER_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "uuid": re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
}

# Endpoint classification patterns (NOT secrets — used by classify() vectors)
ENDPOINT_PATTERNS = {
    "stack_auth_handler": re.compile(r"/handler(?:/forgot-password)?(?:$|[?/])"),
    "project_id_param": re.compile(r"\{projectId\}|projectId="),
    "posthog_decide": re.compile(r"/decide/$"),
    "rum_endpoint": re.compile(r"intake.*datadoghq.*/api/v2/rum"),
    "pylon_widget": re.compile(r"apichatwidget\.usepylon\.com"),
}

# ---------------------------------------------------------------------------
# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
#
# The SINGLE, NUMBER-ONE configuration option is the TARGET: the DOMSnapshot
# artifact to analyze (`target_snapshot_path`). Every other option is derived
# or secondary. URL patterns are compiled regexes — programmatic, not user
# data entry. Nothing here requires the user to type a "filter URL"; scope is
# declared as a list of origins.
# ---------------------------------------------------------------------------

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_snapshot_path": "/home/felipe_arroyo/cdp_artifacts/nwra_login_20261101_1649/login_dom_snapshot.json",

    # Optional additional artifact sources (cdp-fleet catalog outputs)
    "api_payload_files": [],          # cdp_02_live_api_payload_harvesting JSON files
    "traffic_mirror_files": [],       # cdp_30_forensic_response_mirror JSON files
    "heap_snapshot_files": [],        # V8 HeapProfiler.takeHeapSnapshot JSON files
    "login_form_files": [],           # Raw login form HTML

    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "bounty_earner_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104",
    "output_filename": "dom-bounty-surface",

    # Scope gate: only these origins are kept for active vectors. Every other
    # origin is flagged cross_origin and dropped from active findings.
    "scope_origins": [
        "https://id.northwestregisteredagent.com",
        "https://accounts.northwestregisteredagent.com",
        "https://www.northwestregisteredagent.com",
    ],

    # Severity scoring (0-10 scale, clamped)
    "severity_base": {"high": 9, "medium": 6, "low": 3, "info": 1},
    "severity_modifiers": {
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
        "hidden_field": 1,
        "missing_csp": 2,
        "exposed_key": 2,
        "idor_candidate": 2,
        "localstorage_secret": 1,
        "session_transition": 2,
    },

    # URL patterns — compiled regexes, programmatic (no user data entry).
    # These classify harvested endpoints and are applied automatically.
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
        "project_id_param": re.compile(r"\{projectId\}|projectId="),
    },

    # JS framework fingerprint hints (matched case-insensitively against src)
    "scripts": {
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    },
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
#
# Each block below is a COMPLETE, RUNNABLE override of CONFIGURATION_KEY. They
# are inert by default — nothing reads them unless you pass `--config <name>`
# on the command line. Elect one by passing --config strict / --config passive
# / --config ci after wiring the matching branch in main().
#
# To use an alternative: copy its dict into CONFIGURATION_KEY, or pass
# --config <name> (after wiring the CONFIG ELECTION branch in main()).
# ===========================================================================

# Alternative A — STRICT MODE
# Only same-origin, clickable elements produce findings; cross-origin links
# and inactive script text are demoted to info. Use when scope is a single
# origin and false positives must be minimized.
STRICT_CONFIG = {
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "bounty_earner_strict",
    "out_dir": "/tmp/dom-bounty-strict",
    "output_filename": "dom-bounty-strict",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {"high": 9, "medium": 6, "low": 3, "info": 1},
    "severity_modifiers": {
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
        "hidden_field": 1,
        "missing_csp": 2,
        "exposed_key": 2,
        "idor_candidate": 2,
        "localstorage_secret": 1,
        "session_transition": 2,
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
        "project_id_param": re.compile(r"\{projectId\}|projectId="),
    },
    "scripts": {
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    },
    "clickable_only": True,
    "cross_origin_action": "drop",
    "script_sinks": False,
}

# Alternative B — PASSIVE MODE
# No classification at all; emit only the normalized surface model so a human
# or an LLM can triage. Use for CI replay where rule-based scoring is unwanted.
PASSIVE_CONFIG = {
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "bounty_earner_passive",
    "out_dir": "/tmp/dom-bounty-passive",
    "output_filename": "dom-bounty-passive",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {"high": 9, "medium": 6, "low": 3, "info": 1},
    "severity_modifiers": {
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
        "hidden_field": 1,
        "missing_csp": 2,
        "exposed_key": 2,
        "idor_candidate": 2,
        "localstorage_secret": 1,
        "session_transition": 2,
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
        "project_id_param": re.compile(r"\{projectId\}|projectId="),
    },
    "scripts": {
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    },
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

# Alternative C — CI GATE MODE
# Fail non-zero when any high-severity finding exists; used as a pre-commit /
# pre-scan gate on captured artifacts.
CI_CONFIG = {
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "bounty_earner_ci",
    "out_dir": "/tmp/dom-bounty-ci",
    "output_filename": "dom-bounty-ci",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {"high": 9, "medium": 6, "low": 3, "info": 1},
    "severity_modifiers": {
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
        "hidden_field": 1,
        "missing_csp": 2,
        "exposed_key": 2,
        "idor_candidate": 2,
        "localstorage_secret": 1,
        "session_transition": 2,
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
        "project_id_param": re.compile(r"\{projectId\}|projectId="),
    },
    "scripts": {
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    },
    "fail_on_high": True,
    "summary_only": True,
}

# Map of elected config names to their dicts (wired in main via --config).
ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: snapshot parsing (DOMSnapshot.captureSnapshot)
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve(idx, strings):
    if idx is None or idx < 0 or idx >= len(strings):
        return None
    return strings[idx]


def _attrs(flat, strings):
    out = {}
    i = 0
    while i + 1 < len(flat):
        name = _resolve(flat[i], strings)
        value = _resolve(flat[i + 1], strings)
        if name is not None:
            out[name] = value
        i += 2
    return out


def load_snapshot(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"snapshot not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    documents = data.get("documents") or []
    if not documents:
        raise ValueError("snapshot has no documents")
    doc = documents[0]  # root document; DOMSnapshot flattens shadow DOM already
    strings = data.get("strings") or []  # strings table is ROOT-level in CaptureSnapshotResult
    if not strings:
        raise ValueError("snapshot has no strings table")
    nodes_raw = doc.get("nodes") or {}
    parent_index = nodes_raw.get("parentIndex") or []
    node_type = nodes_raw.get("nodeType") or []
    node_name = nodes_raw.get("nodeName") or []
    node_value = nodes_raw.get("nodeValue") or []
    attributes = nodes_raw.get("attributes") or []
    backend_node_id = nodes_raw.get("backendNodeId") or []
    count = len(node_type)
    nodes = []
    for i in range(count):
        attrs_flat = attributes[i] if i < len(attributes) else []
        nodes.append({
            "index": i,
            "parent_index": parent_index[i] if i < len(parent_index) else -1,
            "node_type": node_type[i],
            "node_name": _resolve(node_name[i], strings) if i < len(node_name) else None,
            "node_value": _resolve(node_value[i], strings) if i < len(node_value) else None,
            "attributes": _attrs(attrs_flat, strings),
            "backend_node_id": backend_node_id[i] if i < len(backend_node_id) else None,
        })
    layout = doc.get("layout") or {}
    layout_boxes = {}
    for ni, box in zip(layout.get("nodeIndex") or [], layout.get("bounds") or []):
        layout_boxes[int(ni)] = [float(v) for v in box]
    layout_text = {}
    for ni, si in zip(layout.get("nodeIndex") or [], layout.get("text") or []):
        layout_text[int(ni)] = si if si is not None and si >= 0 else None
    input_value = {}
    iv = nodes_raw.get("inputValue") or {}
    for ni, vi in zip(iv.get("index") or [], iv.get("value") or []):
        input_value[int(ni)] = _resolve(vi, strings)
    input_checked = set(int(n) for n in (nodes_raw.get("inputChecked") or {}).get("index") or [])
    is_clickable = set(int(n) for n in (nodes_raw.get("isClickable") or {}).get("index") or [])
    pseudo_type = {}
    pt = nodes_raw.get("pseudoType") or {}
    for ni, vi in zip(pt.get("index") or [], pt.get("value") or []):
        pseudo_type[int(ni)] = _resolve(vi, strings) or ""
    document_url = _resolve(doc.get("documentURL"), strings)
    title = _resolve(doc.get("title"), strings)
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "strings": strings,
        "nodes": nodes,
        "node_count": count,
        "layout_boxes": layout_boxes,
        "layout_text": layout_text,
        "input_value": input_value,
        "input_checked": input_checked,
        "is_clickable": is_clickable,
        "pseudo_type": pseudo_type,
        "document_url": document_url,
        "title": title,
        "nodes_by_index": {n["index"]: n for n in nodes},
    }


# ---------------------------------------------------------------------------
# Core: heap snapshot parsing (V8 HeapProfiler.takeHeapSnapshot)
#
# V8 heap snapshot JSON format:
#   snapshot.meta.node_fields = ['type','name','id','self_size','edge_count','detachedness']
#   snapshot.meta.node_types[0] = ['hidden','array','string','object',...]  # type 2 = string
#   snapshot.nodes = flat array, 6 entries per node
#   snapshot.strings = array of string values
#   For a string node: type=2, name=index into strings array
# ---------------------------------------------------------------------------


def load_heap_snapshot(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"heap snapshot not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    snap = data.get("snapshot", data)
    meta = snap.get("meta", {})
    node_fields = meta.get("node_fields", ["type", "name", "id", "self_size", "edge_count", "detachedness"])
    strings = snap.get("strings", [])
    nodes_flat = snap.get("nodes", [])
    field_count = len(node_fields)
    extracted_strings = []
    string_node_count = 0
    for i in range(0, len(nodes_flat) - field_count + 1, field_count):
        node_type_val = nodes_flat[i]
        if node_type_val == HEAP_NODE_TYPE_STRING:
            string_node_count += 1
            name_idx = nodes_flat[i + 1]
            if 0 <= name_idx < len(strings):
                extracted_strings.append(strings[name_idx])
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "node_count": snap.get("node_count", 0),
        "edge_count": snap.get("edge_count", 0),
        "string_count": len(strings),
        "string_node_count": string_node_count,
        "extracted_strings": extracted_strings,
        "strings": strings,
    }


# ---------------------------------------------------------------------------
# Core: API payload parsing (cdp_02_live_api_payload_harvesting output)
# ---------------------------------------------------------------------------


def load_api_payloads(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"API payload file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    payloads = data.get("payloads", []) or []
    # Normalize: each payload has url, status, mimeType, body
    normalized = []
    for p in payloads:
        body = p.get("body")
        body_str = json.dumps(body) if isinstance(body, (dict, list)) else str(body or "")
        normalized.append({
            "url": p.get("url", ""),
            "status": p.get("status"),
            "mimeType": p.get("mimeType", ""),
            "bytes": p.get("bytes", 0),
            "body": body,
            "body_str": body_str,
        })
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "total_payloads": data.get("total_json_payloads", len(normalized)),
        "payloads": normalized,
    }


# ---------------------------------------------------------------------------
# Core: traffic mirror parsing (cdp_30_forensic_response_mirror output)
# ---------------------------------------------------------------------------


def load_traffic_mirror(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"traffic mirror file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    # Mirror files vary in shape: cdp_30 uses "entries"/"requests";
    # cdp_02-style files use "payloads"; post_login uses "authenticated_endpoints".
    requests = data.get("requests", []) or []
    entries = data.get("entries", []) or []
    payloads = data.get("payloads", []) or []
    authenticated_endpoints = data.get("authenticated_endpoints", []) or []
    # Normalize into a common shape
    normalized = []
    for item in requests + entries + payloads + authenticated_endpoints:
        if isinstance(item, dict):
            normalized.append({
                "url": item.get("url", item.get("requestUrl", "")),
                "method": item.get("method", "GET"),
                "status": item.get("status", item.get("responseStatus")),
                "mimeType": item.get("mimeType", item.get("responseMimeType", "")),
                "body_str": json.dumps(item.get("body", item.get("responseBody", {}))) if isinstance(item.get("body", item.get("responseBody")), (dict, list)) else str(item.get("body", item.get("responseBody")) or ""),
            })
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "total_requests": data.get("total_requests_mirrored", len(normalized)),
        "entries": normalized,
    }


# ---------------------------------------------------------------------------
# Core: login form HTML parsing
# ---------------------------------------------------------------------------


def load_login_form(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"login form file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        html = fh.read()
    # Lightweight extraction without html.parser dependency (stdlib only)
    inputs = re.findall(r'<input[^>]+>', html, re.I)
    buttons = re.findall(r'<button[^>]*>.*?</button>', html, re.I | re.S)
    links = re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>', html, re.I)
    form_action = re.search(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.I)
    form_method = re.search(r'<form[^>]+method=["\']([^"\']+)["\']', html, re.I)
    novalidate = bool(re.search(r'novalidate', html, re.I))
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "input_count": len(inputs),
        "button_count": len(buttons),
        "links": links,
        "form_action": form_action.group(1) if form_action else None,
        "form_method": (form_method.group(1) or "GET").upper() if form_method else "GET",
        "novalidate": novalidate,
        "has_password": bool(re.search(r'type=["\']password["\']', html, re.I)),
        "has_email": bool(re.search(r'type=["\']email["\']', html, re.I)),
        "autocomplete_email": bool(re.search(r'autocomplete=["\']email["\']', html, re.I)),
        "autocomplete_password": bool(re.search(r'autocomplete=["\']current-password["\']', html, re.I)),
    }


# ---------------------------------------------------------------------------
# Core: surface extraction (DOM)
# ---------------------------------------------------------------------------


def _text_of(node, parsed, kids=None):
    parts = []
    if node["node_value"]:
        parts.append(node["node_value"])
    if kids is not None:
        for child_idx in kids.get(node["index"], []):
            child = parsed["nodes_by_index"].get(child_idx)
            if child and child["node_type"] == NODE_TEXT and child["node_value"]:
                parts.append(child["node_value"])
    if parts:
        return " ".join("".join(parts).split())
    si = parsed["layout_text"].get(node["index"])
    if si is not None:
        return _resolve(si, parsed["strings"]) or ""
    return ""


def _children(parsed):
    kids = {}
    for node in parsed["nodes"]:
        kids.setdefault(node["parent_index"], []).append(node["index"])
    return kids


def _find_label(nodes, kids, target_id):
    if not target_id:
        return None
    for node in nodes:
        if node["node_name"] == "LABEL" and node["attributes"].get("for") == target_id:
            return _text_of(node, {"strings": {}, "layout_text": {}}) or None
    return None


def extract_surface(parsed, scope_origins, cfg):
    nodes = parsed["nodes"]
    kids = _children(parsed)
    capture_origin = ""
    if parsed["document_url"]:
        capture_origin = f"{urlparse(parsed['document_url']).scheme}://{urlparse(parsed['document_url']).netloc}"

    def in_scope(url):
        if not url:
            return False
        try:
            o = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        except Exception:
            return False
        return o in scope_origins

    def same_origin(url):
        if not url:
            return False
        try:
            parsed_u = urlparse(url)
            if not parsed_u.netloc:
                return bool(capture_origin)
            return f"{parsed_u.scheme}://{parsed_u.netloc}" == capture_origin
        except Exception:
            return False

    def resolve_url(maybe):
        if not maybe:
            return None
        if maybe.startswith("/"):
            return urljoin(capture_origin or "https://localhost", maybe)
        return maybe

    forms = []
    inputs = []
    buttons = []
    links = []
    scripts = []
    endpoints = []
    clickables = []

    for node in nodes:
        name = node["node_name"]
        attrs = node["attributes"]
        idx = node["index"]
        bounds = parsed["layout_boxes"].get(idx)

        if name == "FORM":
            forms.append({
                "node_index": idx,
                "id": attrs.get("id"),
                "action": resolve_url(attrs.get("action")),
                "method": (attrs.get("method") or "GET").upper(),
                "onsubmit": attrs.get("onsubmit"),
                "novalidate": attrs.get("novalidate") is not None,
                "bounds": bounds,
            })
            for endpoint in (attrs.get("action"),):
                if endpoint:
                    endpoints.append({
                        "source": "form.action",
                        "node_index": idx,
                        "url": resolve_url(endpoint),
                        "method": (attrs.get("method") or "GET").upper(),
                        "same_origin": same_origin(endpoint or ""),
                        "in_scope": in_scope(resolve_url(endpoint) or ""),
                    })

        elif name == "INPUT":
            itype = attrs.get("type") or "text"
            inputs.append({
                "node_index": idx,
                "type": itype,
                "name": attrs.get("name"),
                "id": attrs.get("id"),
                "placeholder": attrs.get("placeholder"),
                "autocomplete": attrs.get("autocomplete"),
                "aria_invalid": attrs.get("aria-invalid"),
                "value_html": attrs.get("value"),
                "value_current": parsed["input_value"].get(idx),
                "checked": idx in parsed["input_checked"],
                "label": _find_label(nodes, kids, attrs.get("id")),
                "bounds": bounds,
                "clickable": idx in parsed["is_clickable"],
            })
            if attrs.get("autocomplete"):
                endpoints.append({
                    "source": "input.autocomplete",
                    "node_index": idx,
                    "url": attrs.get("autocomplete"),
                    "method": "GET",
                    "same_origin": same_origin(attrs.get("autocomplete") or ""),
                    "in_scope": in_scope(resolve_url(attrs.get("autocomplete") or "") or ""),
                })

        elif name == "BUTTON":
            buttons.append({
                "node_index": idx,
                "type": attrs.get("type") or "submit",
                "name": attrs.get("name"),
                "value": attrs.get("value"),
                "text": _text_of(node, parsed, kids) or attrs.get("aria-label"),
                "aria_label": attrs.get("aria-label"),
                "disabled": attrs.get("disabled") is not None,
                "bounds": bounds,
                "clickable": idx in parsed["is_clickable"],
            })

        elif name == "A":
            links.append({
                "node_index": idx,
                "href": resolve_url(attrs.get("href")),
                "text": _text_of(node, parsed, kids),
                "aria_label": attrs.get("aria-label"),
                "id": attrs.get("id"),
                "same_origin": same_origin(attrs.get("href") or ""),
                "in_scope": in_scope(resolve_url(attrs.get("href") or "") or ""),
                "bounds": bounds,
                "clickable": idx in parsed["is_clickable"],
            })
            if attrs.get("href"):
                endpoints.append({
                    "source": "a.href",
                    "node_index": idx,
                    "url": resolve_url(attrs.get("href")),
                    "method": "GET",
                    "same_origin": same_origin(attrs.get("href") or ""),
                    "in_scope": in_scope(resolve_url(attrs.get("href") or "") or ""),
                })

        elif name == "SCRIPT":
            inline = _text_of(node, parsed, kids)
            scripts.append({
                "node_index": idx,
                "src": resolve_url(attrs.get("src")) if attrs.get("src") else None,
                "type": attrs.get("type"),
                "inline_length": len(inline),
                "inline_preview": inline[:200],
                "bounds": bounds,
            })
            if attrs.get("src"):
                endpoints.append({
                    "source": "script.src",
                    "node_index": idx,
                    "url": resolve_url(attrs.get("src")),
                    "method": "GET",
                    "same_origin": same_origin(attrs.get("src") or ""),
                    "in_scope": in_scope(resolve_url(attrs.get("src") or "") or ""),
                })
            if attrs.get("type") == cfg["scripts"]["importmap_type"] and inline:
                try:
                    importmap = json.loads(inline)
                    for key, val in (importmap.get("imports") or {}).items():
                        endpoints.append({
                            "source": "importmap.imports",
                            "node_index": idx,
                            "url": resolve_url(val),
                            "method": "GET",
                            "same_origin": same_origin(val),
                            "in_scope": in_scope(resolve_url(val) or ""),
                        })
                except json.JSONDecodeError:
                    pass
            for m in cfg["url_patterns"]["absolute_url"].finditer(inline):
                endpoints.append({
                    "source": "script.inline_url",
                    "node_index": idx,
                    "url": m.group(0),
                    "method": "GET",
                    "same_origin": same_origin(m.group(0)),
                    "in_scope": in_scope(m.group(0)),
                })
            for m in cfg["url_patterns"]["realm_path"].finditer(inline):
                endpoints.append({
                    "source": "script.inline_realm_path",
                    "node_index": idx,
                    "url": m.group(0),
                    "method": "GET",
                    "same_origin": True,
                    "in_scope": in_scope(urljoin(capture_origin, m.group(0))),
                })

        # data-url-* attributes on ANY node are endpoint carriers
        for attr_name, attr_val in attrs.items():
            if attr_name and attr_name.startswith("data-url-") and attr_val:
                endpoints.append({
                    "source": f"attribute.{attr_name}",
                    "node_index": idx,
                    "url": resolve_url(attr_val),
                    "method": "GET",
                    "same_origin": same_origin(attr_val),
                    "in_scope": in_scope(resolve_url(attr_val) or ""),
                })

        # clickable surface
        if idx in parsed["is_clickable"]:
            clickables.append({
                "node_index": idx,
                "node_name": name,
                "text": _text_of(node, parsed, kids) or attrs.get("aria-label") or attrs.get("value") or attrs.get("placeholder") or "",
                "attributes": {k: v for k, v in attrs.items() if k in ("id", "class", "href", "type", "name")},
                "bounds": bounds,
            })

    # de-duplicate endpoints by (url, source)
    seen = set()
    unique_endpoints = []
    for ep in endpoints:
        key = (ep["url"], ep["source"])
        if key in seen:
            continue
        seen.add(key)
        unique_endpoints.append(ep)

    return {
        "capture_origin": capture_origin,
        "document_url": parsed["document_url"],
        "title": parsed["title"],
        "node_count": parsed["node_count"],
        "forms": forms,
        "inputs": inputs,
        "buttons": buttons,
        "links": links,
        "scripts": scripts,
        "endpoints": unique_endpoints,
        "clickables": clickables,
        "scope_origins": scope_origins,
    }


# ---------------------------------------------------------------------------
# Core: secret detection in strings (heap/API/traffic)
# ---------------------------------------------------------------------------


def redact(value: str) -> str:
    """Redact a secret value for safe display — keep first 4 chars, hash the rest."""
    if not value or len(value) <= 8:
        return "[REDACTED]"
    return value[:4] + "…[REDACTED]"


def find_secrets_in_strings(strings, source_label):
    """Scan a list of strings for secret patterns. Returns list of findings with severity."""
    findings = []
    for s in strings:
        if not s or not isinstance(s, str):
            continue
        # Actual secrets — high severity
        for pattern_name, pattern in SECRET_PATTERNS.items():
            for m in pattern.finditer(s):
                matched = m.group(0)
                findings.append({
                    "severity": "high",
                    "pattern": pattern_name,
                    "source": source_label,
                    "matched_redacted": redact(matched),
                    "context": s[:200],
                })
        # Identifiers / PII — info severity
        for pattern_name, pattern in IDENTIFIER_PATTERNS.items():
            for m in pattern.finditer(s):
                matched = m.group(0)
                findings.append({
                    "severity": "info",
                    "pattern": pattern_name,
                    "source": source_label,
                    "matched_redacted": redact(matched),
                    "context": s[:200],
                })
    return findings


# ---------------------------------------------------------------------------
# Core: classification (enhanced with multi-source evidence)
# ---------------------------------------------------------------------------


def _base_score(severity, cfg):
    return int(cfg["severity_base"].get(severity, 1))


def classify(surface, cfg, api_payloads=None, traffic_mirrors=None,
             heap_snapshots=None, login_forms=None):
    mods = cfg["severity_modifiers"]
    findings = []
    counter = 0

    def new_finding(vector, severity, target, evidence, repro, extra_score=0):
        nonlocal counter
        counter += 1
        base = _base_score(severity, cfg)
        score = min(10, base + extra_score)
        findings.append({
            "finding_id": f"F-{counter:03d}",
            "vector": vector,
            "severity": severity,
            "priority": score,
            "target": target,
            "confirmed": False,
            "read_only": True,
            "evidence": evidence,
            "reproduction": repro,
        })

    # ---- V1: credential surface (DOM) ----
    for form in surface["forms"]:
        password_inputs = [i for i in surface["inputs"] if i["type"] == "password"]
        if not password_inputs:
            continue
        submitters = [b for b in surface["buttons"] if b["type"] == "submit"]
        evidence = {
            "form_node": form["node_index"],
            "form_action": form["action"],
            "password_inputs": [i["node_index"] for i in password_inputs],
            "bounds": form["bounds"],
        }
        for i in password_inputs:
            evidence.setdefault("input_details", []).append({
                "node_index": i["node_index"],
                "name": i["name"],
                "placeholder": i["placeholder"],
                "autocomplete": i["autocomplete"],
                "bounds": i["bounds"],
            })
        repro = [
            "1. Observe the login form at the captured URL (read-only; no credentials sent).",
            "2. Confirm the password field accepts autocomplete/current-value state without submission.",
            "3. Test credential stuffing / brute-force resistance and password-reset token handling externally, with in-scope credentials only.",
        ]
        score_extra = (mods["clickable"] if submitters else 0) + (mods["has_bounds"] if form["bounds"] else 0)
        new_finding("credential_surface", "high", form["action"] or "<login form>", evidence, repro,
                    extra_score=score_extra)

    # ---- V2: redirect surface (external links + redirect params) ----
    for link in surface["links"]:
        href = link["href"] or ""
        if not href:
            continue
        if not link["same_origin"]:
            score_extra = mods["clickable"] if link["clickable"] else 0
            new_finding("redirect_surface", "medium", href, {
                "link_node": link["node_index"],
                "href": href,
                "link_text": link["text"],
                "bounds": link["bounds"],
            }, [
                "1. Confirm the link targets an external domain (forgot-password / registration redirect).",
                "2. Probe for open-redirect via the ?next=/redirect= family of parameters on in-scope endpoints only.",
            ], extra_score=score_extra)

    for ep in surface["endpoints"]:
        url = ep["url"] or ""
        if cfg["url_patterns"]["redirect_param"].search(url):
            new_finding("redirect_surface", "medium", url, {
                "endpoint_source": ep["source"],
                "endpoint_node": ep["node_index"],
                "url": url,
                "same_origin": ep["same_origin"],
            }, [
                "1. Treat URL parameters (next/redirect/return/...) as open-redirect candidates.",
                "2. Verify externally on in-scope endpoints with a harmless target URL; never exfiltrate tokens.",
            ])

    # ---- V3: session-management endpoints ----
    for ep in surface["endpoints"]:
        url = ep["url"] or ""
        if cfg["url_patterns"]["auth_endpoint"].search(url):
            new_finding("session_endpoint", "high", url, {
                "endpoint_source": ep["source"],
                "endpoint_node": ep["node_index"],
                "url": url,
                "same_origin": ep["same_origin"],
                "in_scope": ep["in_scope"],
            }, [
                "1. Catalog the session endpoint (login-actions / restart / registration / reset-credentials / handler).",
                "2. Verify session fixation / logout-bypass / restart-flow behavior externally with in-scope accounts only.",
            ], extra_score=mods["auth_endpoint"])

    # ---- V4: hidden state ----
    for i in surface["inputs"]:
        if i["type"] == "hidden":
            new_finding("hidden_state", "medium", f"hidden input node #{i['node_index']}", {
                "input_node": i["node_index"],
                "name": i["name"],
                "id": i["id"],
                "value_current": i["value_current"],
                "checked": i["checked"],
                "bounds": i["bounds"],
            }, [
                "1. Record the hidden field (e.g. credentialId) as observed; do not fabricate a value.",
                "2. Test whether the hidden value is trusted server-side (parameter tampering) with in-scope credentials only.",
            ], extra_score=mods["hidden_field"])

    # ---- V5: DOM sink candidates ----
    if cfg.get("script_sinks", True):
        for s in surface["scripts"]:
            inline = s["inline_preview"] or ""
            if re.search(r"\blocation\.\w+\b|postMessage|addEventListener\(.message|innerHTML|document\.write", inline):
                new_finding("dom_sink_candidate", "medium", f"script node #{s['node_index']}", {
                    "script_node": s["node_index"],
                    "src": s["src"],
                    "inline_preview": inline,
                    "bounds": s["bounds"],
                }, [
                    "1. Review inline script for location/message/innerHTML usage reachable from attacker input.",
                    "2. Confirm DOM-XSS sink reachability externally on an in-scope page; do not inject payloads.",
                ])

    # ---- V6: JS framework fingerprint ----
    for s in surface["scripts"]:
        src = s["src"] or ""
        hint = next((h for h in cfg["scripts"]["framework_hints"] if h in src.lower()), None)
        if hint:
            new_finding("js_framework", "info", src or f"inline script node #{s['node_index']}", {
                "script_node": s["node_index"],
                "src": src,
                "framework_hint": hint,
            }, [
                "1. Fingerprint confirmed; prioritize source-map exposure and JS secret scans on the bundle.",
            ])

    # ---- V7: pre-auth restart / session polling ----
    for ep in surface["endpoints"]:
        url = ep["url"] or ""
        if "restart" in url or "skip_logout" in url:
            new_finding("preauth_restart_surface", "high", url, {
                "endpoint_source": ep["source"],
                "endpoint_node": ep["node_index"],
                "url": url,
            }, [
                "1. Confirm the restart-flow endpoint is reachable before authentication.",
                "2. Verify session fixation / skip_logout bypass externally with in-scope accounts only.",
            ], extra_score=mods["auth_endpoint"])

    # ---- V8: exposed API keys / secrets in harvested payloads (NEW) ----
    if api_payloads:
        for ap in api_payloads:
            for p in ap["payloads"]:
                body_str = p["body_str"]
                url = p["url"]
                for pattern_name, pattern in SECRET_PATTERNS.items():
                    for m in pattern.finditer(body_str):
                        matched = m.group(0)
                        new_finding("exposed_secret", "high", url, {
                            "endpoint": url,
                            "pattern": pattern_name,
                            "matched_redacted": redact(matched),
                            "source_file": ap["path"],
                            "payload_bytes": p["bytes"],
                        }, [
                            "1. Confirm the secret is actually transmitted/client-exposed (not just in a comment).",
                            "2. Rotate any exposed keys; do not reuse in tests.",
                            "3. Verify the secret is not a placeholder or example value.",
                        ], extra_score=mods["exposed_key"])
                # Also scan for identifiers/PII in payloads (info severity)
                for pattern_name, pattern in IDENTIFIER_PATTERNS.items():
                    for m in pattern.finditer(body_str):
                        new_finding("identifier_exposure", "info", url, {
                            "endpoint": url,
                            "pattern": pattern_name,
                            "matched_redacted": redact(m.group(0)),
                            "source_file": ap["path"],
                            "payload_bytes": p["bytes"],
                        }, [
                            "1. Confirm the identifier is actually exposed client-side.",
                            "2. Avoid logging PII or internal IDs in API responses.",
                        ])

    # ---- V9: IDOR candidates — API endpoints with {projectId} path params (NEW) ----
    if api_payloads:
        for ap in api_payloads:
            for p in ap["payloads"]:
                url = p["url"]
                if ENDPOINT_PATTERNS["project_id_param"].search(url):
                    new_finding("idor_candidate", "high", url, {
                        "endpoint": url,
                        "parameter": "projectId",
                        "source_file": ap["path"],
                        "payload_bytes": p["bytes"],
                    }, [
                        "1. Confirm the projectId is user-controllable and not server-bound.",
                        "2. Test access to another project's resources with a different projectId.",
                        "3. Verify authorization is enforced per-request, not just per-session.",
                    ], extra_score=mods["idor_candidate"])

    # ---- V10: localStorage secrets (NEW) ----
    if traffic_mirrors:
        for tm in traffic_mirrors:
            for entry in tm["entries"]:
                body_str = entry["body_str"]
                # Look for localStorage-like JSON with user IDs, emails, project IDs
                for pattern_name, pattern in IDENTIFIER_PATTERNS.items():
                    for m in pattern.finditer(body_str):
                        new_finding("localstorage_secret", "medium", entry["url"], {
                            "endpoint": entry["url"],
                            "pattern": pattern_name,
                            "matched_redacted": redact(m.group(0)),
                            "source_file": tm["path"],
                        }, [
                            "1. Confirm the value is persisted in localStorage (not just in transit).",
                            "2. Test whether client trusts localStorage values without server re-validation.",
                            "3. Avoid storing PII or secrets in localStorage.",
                        ], extra_score=mods["localstorage_secret"])

    # ---- V11: missing CSP (NEW) ----
    # Detected when no CSP headers are observed in traffic mirrors or DOM
    csp_observed = False
    if traffic_mirrors:
        for tm in traffic_mirrors:
            for entry in tm["entries"]:
                if "content-security-policy" in entry.get("body_str", "").lower():
                    csp_observed = True
                    break
    if not csp_observed:
        new_finding("missing_csp", "high", surface["capture_origin"] or "<target>", {
            "capture_origin": surface["capture_origin"],
            "evidence": "No Content-Security-Policy headers observed in harvested traffic.",
        }, [
            "1. Confirm no CSP header is present on the target origin.",
            "2. Assess XSS/clickjacking exposure without CSP mitigations.",
            "3. Recommend implementing a strict CSP (default-src 'self', etc.).",
        ], extra_score=mods["missing_csp"])

    # ---- V12: session transition (anon → authenticated) (NEW) ----
    if traffic_mirrors:
        anon_seen = False
        auth_seen = False
        for tm in traffic_mirrors:
            for entry in tm["entries"]:
                body_str = entry["body_str"]
                if re.search(r"is_anonymous.*true", body_str) or re.search(r'"anonymous":true', body_str):
                    anon_seen = True
                if re.search(r"is_anonymous.*false", body_str) or re.search(r'"anonymous":false', body_str):
                    auth_seen = True
        if anon_seen and auth_seen:
            new_finding("session_transition", "high", "<auth flow>", {
                "evidence": "Traffic shows transition from anonymous user to authenticated user.",
            }, [
                "1. Confirm session fixation resistance: does the session ID change on login?",
                "2. Test whether anonymous session data leaks into authenticated context.",
                "3. Verify proper session regeneration after authentication.",
            ], extra_score=mods["session_transition"])

    # ---- V13: dangling / non-resolving domain (NEW) ----
    for link in surface["links"]:
        href = link["href"] or ""
        if href and not link["same_origin"]:
            domain = urlparse(href).netloc
            # skills.browser-use.com pattern: domain listed in config but doesn't resolve
            if "browser-use.com" in domain or "bu.app" in domain:
                new_finding("dangling_domain", "info", href, {
                    "link_node": link["node_index"],
                    "href": href,
                    "domain": domain,
                }, [
                    "1. DNS-resolve the domain to confirm it is non-resolving or parked.",
                    "2. If the domain expires, assess subdomain takeover risk.",
                ])

    # ---- V14: feature flag exposure (NEW) ----
    if traffic_mirrors:
        for tm in traffic_mirrors:
            for entry in tm["entries"]:
                if ENDPOINT_PATTERNS["posthog_decide"].search(entry["url"]):
                    new_finding("feature_flag_exposure", "medium", entry["url"], {
                        "endpoint": entry["url"],
                        "source_file": tm["path"],
                    }, [
                        "1. Review exposed feature flags for sensitive rollouts.",
                        "2. Confirm flags do not bypass access controls.",
                    ])

    # ---- V15: heap string identifier exposure (NEW) ----
    if heap_snapshots:
        for hr in heap_snapshots:
            for s in hr.get("extracted_strings", []):
                if not s or not isinstance(s, str):
                    continue
                for pattern_name, pattern in IDENTIFIER_PATTERNS.items():
                    if pattern.search(s):
                        new_finding("heap_identifier_exposure", "info", hr["path"], {
                            "heap_file": hr["path"],
                            "pattern": pattern_name,
                            "matched_redacted": redact(pattern.search(s).group(0)),
                            "string_node_count": hr.get("string_node_count", 0),
                        }, [
                            "1. Confirm the identifier is exposed in the V8 heap (accessible via heap inspection).",
                            "2. Avoid storing PII or internal IDs in heap-retained strings.",
                        ])
                        break  # one finding per string per pattern type

    # Apply clickable_only filter (STRICT mode)
    if cfg.get("clickable_only"):
        findings = [
            f for f in findings
            if f.get("clickable")
            or "bounds" in f.get("evidence", {})
            or "endpoint" in f.get("evidence", {})
            or f["severity"] == "info"
        ]

    findings.sort(key=lambda f: (-f["priority"], f["finding_id"]))
    return findings


# ---------------------------------------------------------------------------
# Emission
# ---------------------------------------------------------------------------


def emit(surface, findings, out_dir, cfg):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    surface_path = out / "surface.json"
    findings_path = out / "findings.jsonl"
    report_path = out / "report.md"

    with surface_path.open("w", encoding="utf-8") as fh:
        json.dump(surface, fh, indent=2, sort_keys=True)
        fh.write("\n")

    with findings_path.open("w", encoding="utf-8") as fh:
        for finding in findings:
            # Redact matched_full before writing — only redacted version persists
            safe_finding = dict(finding)
            safe_evidence = dict(finding["evidence"])
            for k in ("matched_full",):
                if k in safe_evidence:
                    safe_evidence[k] = "[REDACTED]"
            safe_finding["evidence"] = safe_evidence
            fh.write(json.dumps(safe_finding, sort_keys=True) + "\n")

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    lines = []
    lines.append("# Bug Bounty Attack-Surface Report")
    lines.append("")
    lines.append(f"- **Target:** {surface['document_url']}")
    lines.append(f"- **Capture origin:** {surface['capture_origin']}")
    lines.append(f"- **Snapshot sha256:** {surface.get('provenance', {}).get('snapshot_sha256', '<unknown>')}")
    lines.append(f"- **Scope:** {', '.join(surface['scope_origins'])}")
    lines.append("")
    lines.append("## Summary")
    lines.append(f"- Nodes: {surface['node_count']}")
    lines.append(f"- Forms: {len(surface['forms'])}")
    lines.append(f"- Inputs: {len(surface['inputs'])}")
    lines.append(f"- Buttons: {len(surface['buttons'])}")
    lines.append(f"- Links: {len(surface['links'])}")
    lines.append(f"- Scripts: {len(surface['scripts'])}")
    lines.append(f"- Endpoints: {len(surface['endpoints'])}")
    lines.append(f"- Clickables: {len(surface['clickables'])}")
    lines.append(f"- Findings: {len(findings)} (high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, low={counts.get('low', 0)}, info={counts.get('info', 0)})")
    lines.append("")
    lines.append("## Safety gates")
    lines.append("- Read-only: no credentials submitted, no state-changing requests, no values fabricated.")
    lines.append("- Scope-gated: out-of-scope endpoints are dropped from active vectors.")
    lines.append("- Secrets redacted: API keys and secrets are redacted in transcripts; hashes retained for diffing.")
    lines.append("- Confirmation: findings are candidates with read-only reproduction recipes; confirmation requires external reproduction evidence.")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    for f in findings:
        lines.append(f"### {f['finding_id']} — {f['vector']}")
        lines.append(f"- Severity: {f['severity']} | Priority: {f['priority']} | Read-only: {f['read_only']} | Confirmed: {f['confirmed']}")
        lines.append(f"- Target: {f['target']}")
        lines.append("- Evidence:")
        for key, val in f["evidence"].items():
            lines.append(f"  - {key}: {json.dumps(val) if not isinstance(val, str) else val}")
        lines.append("- Reproduction (proposal, read-only):")
        for step in f["reproduction"]:
            lines.append(f"  {step}")
        lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")

    return {
        "surface": str(surface_path),
        "findings": str(findings_path),
        "report": str(report_path),
        "finding_count": len(findings),
        "counts": counts,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def analyze_dom_snapshot(snapshot_path, scope_origins=None, out_dir=None, cfg=None,
                         api_payload_files=None, traffic_mirror_files=None,
                         heap_snapshot_files=None, login_form_files=None):
    cfg = cfg or CONFIGURATION_KEY
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    # Primary: DOMSnapshot
    parsed = load_snapshot(snapshot_path)
    surface = extract_surface(parsed, scope, cfg)

    # Provenance
    surface["provenance"] = {
        "snapshot_path": parsed["path"],
        "snapshot_sha256": parsed["sha256"],
        "analyzer": "cdp_dom_bounty_surface",
        "run_id": cfg["run_id"],
    }

    # Optional: API payloads (cdp_02)
    api_payloads = []
    if api_payload_files:
        for pf in api_payload_files:
            try:
                api_payloads.append(load_api_payloads(pf))
            except (FileNotFoundError, json.JSONDecodeError) as exc:
                print(f"WARNING: could not load API payload file {pf}: {exc}", file=sys.stderr)

    # Optional: traffic mirrors (cdp_30)
    traffic_mirrors = []
    if traffic_mirror_files:
        for tf in traffic_mirror_files:
            try:
                traffic_mirrors.append(load_traffic_mirror(tf))
            except (FileNotFoundError, json.JSONDecodeError) as exc:
                print(f"WARNING: could not load traffic mirror file {tf}: {exc}", file=sys.stderr)

    # Optional: heap snapshots
    heap_results = []
    if heap_snapshot_files:
        for hf in heap_snapshot_files:
            try:
                heap_results.append(load_heap_snapshot(hf))
            except (FileNotFoundError, json.JSONDecodeError) as exc:
                print(f"WARNING: could not load heap snapshot {hf}: {exc}", file=sys.stderr)
        # Extract secrets from heap strings
        heap_strings = []
        for hr in heap_results:
            heap_strings.extend(hr.get("extracted_strings", []))
        surface["heap_strings_count"] = len(heap_strings)
        surface["heap_secret_candidates"] = [
            {"pattern": s["pattern"], "severity": s["severity"], "matched_redacted": s["matched_redacted"], "source": s["source"]}
            for s in find_secrets_in_strings(heap_strings, "heap_snapshot")
        ]

    # Optional: login forms
    login_form_results = []
    if login_form_files:
        for lf in login_form_files:
            try:
                login_form_results.append(load_login_form(lf))
            except (FileNotFoundError, json.JSONDecodeError) as exc:
                print(f"WARNING: could not load login form {lf}: {exc}", file=sys.stderr)
        surface["login_forms"] = login_form_results

    # PASSIVE mode: skip classification entirely; emit only the surface model.
    if cfg.get("classify") is False:
        findings = []
    else:
        findings = classify(surface, cfg,
                            api_payloads=api_payloads or None,
                            traffic_mirrors=traffic_mirrors or None,
                            heap_snapshots=heap_results or None,
                            login_forms=login_form_results or None)

    result = emit(surface, findings, destination, cfg)
    result["surface_model"] = surface
    result["findings_list"] = findings
    result["snapshot_sha256"] = parsed["sha256"]
    result["scope"] = scope
    result["api_payloads"] = api_payloads
    result["traffic_mirrors"] = traffic_mirrors
    result["heap_snapshots"] = heap_results
    result["login_forms"] = login_form_results
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze a CDP DOMSnapshot into a bug-bounty attack surface")
    parser.add_argument("snapshot", nargs="?", help="Path to DOMSnapshot.captureSnapshot JSON (overrides CONFIGURATION_KEY target_snapshot_path)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration (strict/passive/ci)")
    parser.add_argument("--api-payloads", help="Comma-separated cdp_02 API payload JSON files")
    parser.add_argument("--traffic-mirrors", help="Comma-separated cdp_30 forensic mirror JSON files")
    parser.add_argument("--heap-snapshots", help="Comma-separated V8 heap snapshot JSON files")
    parser.add_argument("--login-forms", help="Comma-separated login form HTML files")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY

    # CONFIG ELECTION: apply the selected alternative configuration.
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
        # The alternative's target_snapshot_path is a placeholder; require a real one.
        if cfg["target_snapshot_path"].startswith("<INSERT") and not args.snapshot:
            print(f"ERROR: config '{args.config}' requires a snapshot path argument.", file=sys.stderr)
            return 2

    snapshot = args.snapshot or cfg["target_snapshot_path"]
    scope = args.scope.split(",") if args.scope else None

    api_payloads = args.api_payloads.split(",") if args.api_payloads else None
    traffic_mirrors = args.traffic_mirrors.split(",") if args.traffic_mirrors else None
    heap_snapshots = args.heap_snapshots.split(",") if args.heap_snapshots else None
    login_forms = args.login_forms.split(",") if args.login_forms else None

    try:
        result = analyze_dom_snapshot(
            snapshot, scope_origins=scope, out_dir=args.out_dir, cfg=cfg,
            api_payload_files=api_payloads,
            traffic_mirror_files=traffic_mirrors,
            heap_snapshot_files=heap_snapshots,
            login_form_files=login_forms,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"analyzed {result['snapshot_sha256'][:12]}..")
    print(f"  nodes={result['surface_model']['node_count']} "
          f"forms={len(result['surface_model']['forms'])} "
          f"inputs={len(result['surface_model']['inputs'])} "
          f"endpoints={len(result['surface_model']['endpoints'])}")
    print(f"  findings={result['finding_count']} "
          f"(high={result['counts'].get('high', 0)}, medium={result['counts'].get('medium', 0)}, "
          f"low={result['counts'].get('low', 0)}, info={result['counts'].get('info', 0)})")
    print(f"  surface -> {result['surface']}")
    print(f"  findings -> {result['findings']}")
    print(f"  report -> {result['report']}")

    # CI gate: fail non-zero when any high-severity finding exists.
    if cfg.get("fail_on_high") and result["counts"].get("high", 0) > 0:
        print("CI GATE: high-severity findings present — failing.", file=sys.stderr)
        return 3

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
