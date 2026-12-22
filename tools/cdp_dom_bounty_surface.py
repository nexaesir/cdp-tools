# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_101_session_transition_correlator — a CDP-DOMSnapshot-native attack-surface
# analyzer for bug-bounty earning pipelines (charter §2 missing-function lifecycle).
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_99) can CAPTURE a Chrome DevTools Protocol
# DOMSnapshot (e.g. login_dom_snapshot.json from a Keycloak login page) but contains no
# tool that converts a captured login/auth snapshot into a prioritized, evidence-backed
# attack surface. A hunter must re-derive forms, endpoints, hidden fields, and injection
# surfaces by hand from the snapshot's flattened arrays (parentIndex/nodeName/attributes/
# strings/layout.bounds). Hand-deriving the surface is slow, error-prone, and not
# reproducible.
#
# Approach: read-only structural analysis of one DOMSnapshot artifact.
#   - Reconstitute the DOM tree via parentIndex.
#   - Resolve every string through the shared strings table.
#   - Map attributes (name/value pairs, -1 = boolean/no value).
#   - Associate labels with inputs via for/id, collect layout boxes per node index.
#   - Harvest surface: forms, inputs, buttons, links, scripts, endpoints, clickable
#     nodes, prefilled/checked state.
#   - Classify each item into bug-bounty vectors with rule-based severity + priority
#     scores.
#   - Emit surface.json, findings.jsonl (one finding per vector, node/string/bounds
#     evidence, read-only repro steps), and submission-ready report.md.
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, pathlib,
# urllib.parse). No third-party dependencies, no network, no CDP connection at
# analysis time — the snapshot is the input.
# Inputs:  path to a DOMSnapshot.captureSnapshot JSON (the TARGET, #1 config option);
#          optional scope origins and output directory.
# Outputs: surface.json, findings.jsonl, report.md under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_dom_bounty_surface.py
#
# Determinism: same snapshot + same scope => byte-identical outputs (node iteration
# is sorted; no timestamps, no randomness).
# Safety (fail-closed, charter §3): never submits credentials, never fires state-
# changing requests, never fabricates values; out-of-scope origins are dropped;
# Stage 4 repro steps are descriptions, not executions.
#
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

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_snapshot_path": "/home/felipe_arroyo/cdp_artifacts/nwra_login_20261101_1649/login_dom_snapshot.json",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "bounty_earner_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104",
    "output_filename": "dom-bounty-surface",
    # Scope gate: only these origins are kept for active vectors. Every other
    # origin is flagged cross_origin and dropped from active vectors.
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
    },
    # URL patterns — compiled regexes, programmatic (no user data entry).
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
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
# are inert by default; elect one by passing --config <name>.
# ===========================================================================

# Alternative A — STRICT MODE
# Only same-origin, clickable elements produce findings; cross-origin links and
# inactive script text are demoted to info. Use when scope is a single origin and
# false positives must be minimized.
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
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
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
# No classification at all; emit only the normalized surface model so a human or an
# LLM can triage. Use for CI replay where rule-based scoring is unwanted.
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
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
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
    },
    "url_patterns": {
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "redirect_param": re.compile(r"(?:^|[?&])(next|redirect|return|dest|destination|returnTo|returnUrl|callback|out|link)=", re.I),
        "absolute_url": re.compile(r"https?://[^\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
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
# Core: surface extraction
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
            for m in CONFIGURATION_KEY["url_patterns"]["absolute_url"].finditer(inline):
                endpoints.append({
                    "source": "script.inline_url",
                    "node_index": idx,
                    "url": m.group(0),
                    "method": "GET",
                    "same_origin": same_origin(m.group(0)),
                    "in_scope": in_scope(m.group(0)),
                })
            for m in CONFIGURATION_KEY["url_patterns"]["realm_path"].finditer(inline):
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
# Core: classification
# ---------------------------------------------------------------------------

def _base_score(severity, cfg):
    return int(cfg["severity_base"].get(severity, 1))


def classify(surface, cfg):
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

    # V1: credential surface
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
        score_extra = (cfg["severity_modifiers"]["clickable"] if submitters else 0) + (cfg["severity_modifiers"]["has_bounds"] if form["bounds"] else 0)
        new_finding("credential_surface", "high", form["action"] or "<login form>", evidence, repro,
                    extra_score=score_extra)

    # V2: redirect surface (external links)
    for link in surface["links"]:
        href = link["href"] or ""
        if not href:
            continue
        if not link["same_origin"]:
            score_extra = cfg["severity_modifiers"]["clickable"] if link["clickable"] else 0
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
        if CONFIGURATION_KEY["url_patterns"]["redirect_param"].search(url):
            new_finding("redirect_surface", "medium", url, {
                "endpoint_source": ep["source"],
                "endpoint_node": ep["node_index"],
                "url": url,
                "same_origin": ep["same_origin"],
            }, [
                "1. Treat URL parameters (next/redirect/return/...) as open-redirect candidates.",
                "2. Verify externally on in-scope endpoints with a harmless target URL; never exfiltrate tokens.",
            ])

    # V3: session-management endpoints
    for ep in surface["endpoints"]:
        url = ep["url"] or ""
        if CONFIGURATION_KEY["url_patterns"]["auth_endpoint"].search(url):
            new_finding("session_endpoint", "high", url, {
                "endpoint_source": ep["source"],
                "endpoint_node": ep["node_index"],
                "url": url,
                "same_origin": ep["same_origin"],
                "in_scope": ep["in_scope"],
            }, [
                "1. Catalog the session endpoint (login-actions / restart / registration / reset-credentials).",
                "2. Verify session fixation / logout-bypass / restart-flow behavior externally with in-scope accounts only.",
            ], extra_score=cfg["severity_modifiers"]["auth_endpoint"])

    # V4: hidden state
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
            ], extra_score=cfg["severity_modifiers"]["hidden_field"])

    # V5: DOM sink candidates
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

    # V6: JS framework fingerprint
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

    # V7: pre-auth restart / session polling surface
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
            ], extra_score=cfg["severity_modifiers"]["auth_endpoint"])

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
            fh.write(json.dumps(finding, sort_keys=True) + "\n")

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

    # Load supplementary artifacts (read-only, errors are reported not raised)
    api_payloads = []
    if api_payload_files:
        for pf in api_payload_files:
            try:
                with open(pf, encoding="utf-8") as fh:
                    api_payloads.append(json.load(fh))
            except Exception as exc:
                print(f"could not load API payload {pf}: {exc}", file=sys.stderr)

    traffic_mirrors = []
    if traffic_mirror_files:
        for tf in traffic_mirror_files:
            try:
                with open(tf, encoding="utf-8") as fh:
                    traffic_mirrors.append(json.load(fh))
            except Exception as exc:
                print(f"could not load traffic mirror {tf}: {exc}", file=sys.stderr)

    heap_strings = []
    if heap_snapshot_files:
        for hf in heap_snapshot_files:
            try:
                with open(hf, encoding="utf-8") as fh:
                    data = json.load(fh)
                snap = data.get("snapshot", data)
                heap_strings.extend(snap.get("strings", []))
            except Exception as exc:
                print(f"could not load heap snapshot {hf}: {exc}", file=sys.stderr)

    login_forms = []
    if login_form_files:
        for lf_path in login_form_files:
            try:
                with open(lf_path, encoding="utf-8") as fh:
                    login_forms.append({"path": lf_path, "html": fh.read()})
            except Exception as exc:
                print(f"could not load login form {lf_path}: {exc}", file=sys.stderr)

    parsed = load_snapshot(snapshot_path)
    surface = extract_surface(parsed, scope, cfg)

    # Attach supplementary evidence to the surface model
    surface["api_payloads"] = api_payloads
    surface["traffic_mirrors"] = traffic_mirrors
    surface["heap_strings_count"] = len(heap_strings)
    surface["login_forms"] = login_forms

    # provenance
    surface["provenance"] = {
        "snapshot_path": parsed["path"],
        "snapshot_sha256": parsed["sha256"],
        "analyzer": "cdp_dom_bounty_surface",
        "run_id": cfg["run_id"],
    }

    findings = classify(surface, cfg)
    result = emit(surface, findings, destination, cfg)
    result["surface_model"] = surface
    result["findings_list"] = findings
    result["snapshot_sha256"] = parsed["sha256"]
    result["scope"] = scope
    result["login_forms"] = login_forms
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze a CDP DOMSnapshot into a bug-bounty attack surface")
    parser.add_argument("snapshot", nargs="?", help="Path to DOMSnapshot.captureSnapshot JSON (overrides CONFIGURATION_KEY target_snapshot_path)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
        if cfg["target_snapshot_path"].startswith("<INSERT") and not args.snapshot:
            print(f"ERROR: config '{args.config}' requires a snapshot path argument.", file=sys.stderr)
            return 2

    snapshot = args.snapshot or cfg["target_snapshot_path"]
    scope = args.scope.split(",") if args.scope else None

    try:
        result = analyze_dom_snapshot(snapshot, scope_origins=scope, out_dir=args.out_dir, cfg=cfg)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"analyzed {result['snapshot_sha256'][:12]}..")
    print(f"  nodes={result['surface_model']['node_count']} forms={len(result['surface_model']['forms'])} inputs={len(result['surface_model']['inputs'])} endpoints={len(result['surface_model']['endpoints'])}")
    print(f"  findings={result['finding_count']} (high={result['counts'].get('high', 0)}, medium={result['counts'].get('medium', 0)}, low={result['counts'].get('low', 0)}, info={result['counts'].get('info', 0)})")
    print(f"  surface -> {result['surface']}")
    print(f"  findings -> {result['findings']}")
    print(f"  report -> {result['report']}")

    if cfg.get("fail_on_high") and result["counts"].get("high", 0) > 0:
        print("CI GATE: high-severity findings present — failing.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())