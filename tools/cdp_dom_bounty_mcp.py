# cdp_dom_bounty_mcp.py — thin stdio MCP server exposing the
# cdp_dom_bounty_surface analyzer plus the 3 new CDP tools invented for the
# bug-bounty attack-surface elevation project (charter §15: encode + register +
# use).
#
# Tools:
#   analyze_dom_snapshot(...)          → DOMSnapshot-native attack-surface analysis
#   cdp_101_session_transition_correlator(...) → anonymous→authenticated session-transition correlation
#   cdp_102_secret_sifter(...)          → secret/key extraction from heap+network+storage+JS source
#   cdp_103_origin_surface_mapper(...)   → cross-origin attack-surface mapping with risk scoring
#   capabilities() → {tools: [...], run_id, snapshot_example, vectors}
#
# No credentials in this entry; read-only analysis of local snapshot files and
# live CDP sessions. Registered in ~/.config/opencode/opencode.jsonc under
# mcp."cdp-dom-bounty".

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cdp_dom_bounty_surface import analyze_dom_snapshot, CONFIGURATION_KEY  # noqa: E402
from cdp_101_session_transition_correlator import correlate_session_transition  # noqa: E402
from cdp_102_secret_sifter import analyze_secrets  # noqa: E402
from cdp_103_origin_surface_mapper import analyze_origin_surface  # noqa: E402
from cdp_101_session_transition_correlator import correlate_session_transition as cdp_104_correlate  # noqa: E402
from cdp_105_isolated_world_dom_clone_attack_surface import run_dom_clone_attack_surface as cdp_105_run  # noqa: E402
from cdp_106_isolated_worker_pool_manager import run_worker_pool_manager as cdp_106_run  # noqa: E402
from cdp_107_isolated_world_csp_bypass_tester import run_csp_bypass_tester as cdp_107_run  # noqa: E402
from cdp_108_isolated_world_credentials_harvester import run_credentials_harvester as cdp_108_run  # noqa: E402
from cdp_109_isolated_world_time_dilation_oracle import run_time_dilation_oracle as cdp_109_run  # noqa: E402
from cdp_110_isolated_world_shadow_dom_buster import run_shadow_dom_buster as cdp_110_run  # noqa: E402
from cdp_111_isolated_world_worker_mediated_glance import run_worker_mediated_glance as cdp_111_run  # noqa: E402
from cdp_112_isolated_world_event_listener_topology import run_event_listener_topology as cdp_112_run  # noqa: E402
from cdp_113_isolated_world_heap_oracle import run_heap_oracle as cdp_113_run  # noqa: E402
from cdp_114_isolated_world_bridge_detector import run_bridge_detector as cdp_114_run  # noqa: E402
from cdp_115_isolated_world_stealth_manager import run_stealth_manager as cdp_115_run  # noqa: E402
from cdp_116_spa_hydration_oracle import run_hydration_oracle as cdp_116_run  # noqa: E402
from cdp_117_cdp_serialization_probe import run_serialization_probe as cdp_117_run  # noqa: E402
from cdp_118_multi_world_session_correlator import run_multi_world_correlator as cdp_118_run  # noqa: E402

RUN_ID = CONFIGURATION_KEY["run_id"]

VECTORS = [
    "credential_surface",
    "redirect_surface",
    "session_endpoint",
    "hidden_state",
    "dom_sink_candidate",
    "js_framework",
    "preauth_restart_surface",
    "exposed_secret",
    "idor_candidate",
    "localstorage_secret",
    "missing_csp",
    "session_transition",
    "dangling_domain",
    "feature_flag_exposure",
    "heap_identifier_exposure",
    "identifier_exposure",
]


def _respond(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _handle(request: dict) -> dict:
    method = request.get("method")
    params = request.get("params") or {}
    rid = request.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "cdp-dom-bounty", "version": "2.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {
                        "name": "analyze_dom_snapshot",
                        "description": "Analyze a CDP DOMSnapshot JSON (+ optional API payloads, traffic mirrors, heap snapshots, login forms) into a prioritized bug-bounty attack surface (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["snapshot_path"],
                            "properties": {
                                "snapshot_path": {"type": "string"},
                                "scope_origins": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "In-scope origins; defaults to CONFIGURATION_KEY scope.",
                                },
                                "out_dir": {"type": "string"},
                                "config": {
                                    "type": "string",
                                    "enum": ["strict", "passive", "ci"],
                                    "description": "Alternative configuration: strict (clickable-only), passive (surface only), ci (fail on high-severity).",
                                },
                                "api_payloads": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "cdp_02_live_api_payload_harvesting JSON files.",
                                },
                                "traffic_mirrors": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "cdp_30_forensic_response_mirror JSON files.",
                                },
                                "heap_snapshots": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "V8 HeapProfiler.takeHeapSnapshot JSON files.",
                                },
                                "login_forms": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "Raw login form HTML files.",
                                },
                            },
                        },
                    },
                    {
                        "name": "cdp_101_session_transition_correlator",
                        "description": "Correlate anonymous→authenticated session transitions via CDP: captures pre/post auth state (cookies, storage, window globals), detects session fixation, missing rotation, token-in-storage, and replay risk (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target login URL."},
                                "login_action": {"type": "string", "description": "JS expression to trigger login (optional)."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "login_wait_ms": {"type": "integer", "description": "Wait ms after login action (default 5000)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_102_secret_sifter",
                        "description": "Sift browser artifacts for secrets: scans heap snapshots, network bodies, storage, and JS source with pattern matching, entropy gating, JWT analysis, and HMAC-based redaction (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL to scan."},
                                "api_payloads": {"type": "array", "items": {"type": "string"}, "description": "cdp_02 API payload JSON files."},
                                "traffic_mirrors": {"type": "array", "items": {"type": "string"}, "description": "cdp_30 forensic mirror JSON files."},
                                "heap_snapshots": {"type": "array", "items": {"type": "string"}, "description": "V8 heap snapshot JSON files."},
                                "login_forms": {"type": "array", "items": {"type": "string"}, "description": "Login form HTML files."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                            },
                        },
                    },
                    {
                        "name": "cdp_103_origin_surface_mapper",
                        "description": "Map cross-origin attack surface: discovers subdomains/CDNs/third-party scripts/OOPiFs, enumerates endpoints/scripts/forms per origin, classifies origins, scores risk (takeover, CORS, third-party script) (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["seed"],
                            "properties": {
                                "seed": {"type": "string", "description": "Seed URL to map."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins (fail-closed)."},
                                "out_dir": {"type": "string"},
                                "watch_ms": {"type": "integer", "description": "Network watch window ms (default 5000)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_104_isolated_world_session_hijack_detector",
                        "description": "Detect session fixation by comparing cookie/token state across isolated world and main world (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target login URL."},
                                "login_action": {"type": "string", "description": "JS expression to trigger login (optional)."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "login_wait_ms": {"type": "integer", "description": "Wait ms after login action (default 5000)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_105_isolated_world_dom_clone_attack_surface",
                        "description": "Clone DOM into isolated world, mutate freely, test XSS payloads without affecting the main page (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "max_payloads": {"type": "integer", "description": "Maximum payloads to test (default 20)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_106_isolated_worker_pool_manager",
                        "description": "Spawn dedicated workers inside isolated worlds for background harvesting (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "pool_size": {"type": "integer", "description": "Number of workers (default 4)."},
                                "selector": {"type": "string", "description": "CSS selector for workers to enumerate."},
                            },
                        },
                    },
                    {
                        "name": "cdp_107_isolated_world_csp_bypass_tester",
                        "description": "Test CSP bypasses in isolated world without polluting main page CSP state (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "max_vectors": {"type": "integer", "description": "Maximum CSP bypass vectors to test (default 20)."},
                                "no_bypass": {"type": "boolean", "description": "Observe only, do not bypass CSP."},
                            },
                        },
                    },
                    {
                        "name": "cdp_108_isolated_world_credentials_harvester",
                        "description": "Extract credentials/tokens from isolated world without exposing to main page (read-only, values redacted).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "cookie_domains": {"type": "array", "items": {"type": "string"}, "description": "Cookie domains to harvest."},
                                "no_redact": {"type": "boolean", "description": "Do not redact credential values (dangerous)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_109_isolated_world_time_dilation_oracle",
                        "description": "Virtual time control per isolated world for testing time-based attacks (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "budget_ms": {"type": "integer", "description": "Virtual time advance budget ms (default 5000)."},
                                "max_probes": {"type": "integer", "description": "Maximum time probes (default 10)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_110_isolated_world_shadow_dom_buster",
                        "description": "Access closed shadow roots across origins via isolated world + grantUniversalAccess (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "max_shadow_hosts": {"type": "integer", "description": "Maximum shadow hosts to enumerate (default 50)."},
                                "no_cross_origin": {"type": "boolean", "description": "Do not traverse cross-origin shadow DOM."},
                                "no_closed": {"type": "boolean", "description": "Do not include closed shadow roots."},
                            },
                        },
                    },
                    {
                        "name": "cdp_111_isolated_world_worker_mediated_glance",
                        "description": "Worker-mediated offscreen capture from isolated world (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "width": {"type": "integer", "description": "Canvas width (default 1280)."},
                                "height": {"type": "integer", "description": "Canvas height (default 720)."},
                                "format": {"type": "string", "enum": ["png", "jpeg"], "description": "Output format (default png)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_112_isolated_world_event_listener_topology",
                        "description": "Enumerate event listeners in isolated world without page detection (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "selector": {"type": "string", "description": "CSS selector for nodes to inspect."},
                                "max_nodes": {"type": "integer", "description": "Maximum nodes to inspect (default 100)."},
                                "pierce_shadow": {"type": "boolean", "description": "Pierce shadow roots for listener enumeration."},
                            },
                        },
                    },
                    {
                        "name": "cdp_113_isolated_world_heap_oracle",
                        "description": "Heap oracle within isolated world to detect page-injected tracking without polluting main heap (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "limit": {"type": "integer", "description": "Maximum classes to report (default 50)."},
                                "match_mode": {"type": "string", "enum": ["exact", "substring"], "description": "Class match mode (default substring)."},
                                "budget_bytes": {"type": "integer", "description": "Heap snapshot budget bytes (default 1000000)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_114_isolated_world_bridge_detector",
                        "description": "Detect postMessage bridges between isolated world and main world (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "capture_window_ms": {"type": "integer", "description": "Message capture window ms (default 8000)."},
                                "max_messages": {"type": "integer", "description": "Maximum messages to capture (default 200)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_115_isolated_world_stealth_manager",
                        "description": "Create isolated worlds with randomized names to avoid detection (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "rotation_count": {"type": "integer", "description": "Number of worlds to create (default 3)."},
                                "name_prefix": {"type": "string", "description": "World name prefix (default iso)."},
                                "name_hex_len": {"type": "integer", "description": "Hex chars in random suffix (default 16)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_116_spa_hydration_oracle",
                        "description": "Wait for SPA hydration before capturing DOM state (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "selector": {"type": "string", "description": "CSS selector for hydration signal."},
                                "min_elements": {"type": "integer", "description": "Minimum matching elements (default 1)."},
                                "poll_interval_ms": {"type": "integer", "description": "Poll interval ms (default 250)."},
                                "timeout_ms": {"type": "integer", "description": "Timeout ms (default 15000)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_117_cdp_serialization_probe",
                        "description": "Detect CDP object-serialization side effects (getter triggers) (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "max_probes": {"type": "integer", "description": "Maximum probes to run (default 10)."},
                            },
                        },
                    },
                    {
                        "name": "cdp_118_multi_world_session_correlator",
                        "description": "Correlate session state across multiple isolated worlds (read-only).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["target"],
                            "properties": {
                                "target": {"type": "string", "description": "Target URL."},
                                "scope": {"type": "array", "items": {"type": "string"}, "description": "In-scope origins."},
                                "out_dir": {"type": "string"},
                                "world_count": {"type": "integer", "description": "Number of isolated worlds (default 3)."},
                                "login_action": {"type": "string", "description": "JS expression to trigger login (optional)."},
                                "login_wait_ms": {"type": "integer", "description": "Wait ms after login action (default 5000)."},
                            },
                        },
                    },
                    {
                        "name": "capabilities",
                        "description": "Return server capabilities and default configuration.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ],
            },
        }

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "capabilities":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "run_id": RUN_ID,
                    "tools": [
                        "analyze_dom_snapshot",
                        "cdp_101_session_transition_correlator",
                        "cdp_102_secret_sifter",
                        "cdp_103_origin_surface_mapper",
                        "cdp_104_isolated_world_session_hijack_detector",
                        "cdp_105_isolated_world_dom_clone_attack_surface",
                        "cdp_106_isolated_worker_pool_manager",
                        "cdp_107_isolated_world_csp_bypass_tester",
                        "cdp_108_isolated_world_credentials_harvester",
                        "cdp_109_isolated_world_time_dilation_oracle",
                        "cdp_110_isolated_world_shadow_dom_buster",
                        "cdp_111_isolated_world_worker_mediated_glance",
                        "cdp_112_isolated_world_event_listener_topology",
                        "cdp_113_isolated_world_heap_oracle",
                        "cdp_114_isolated_world_bridge_detector",
                        "cdp_115_isolated_world_stealth_manager",
                        "cdp_116_spa_hydration_oracle",
                        "cdp_117_cdp_serialization_probe",
                        "cdp_118_multi_world_session_correlator",
                        "capabilities",
                    ],
                    "vectors": VECTORS,
                    "default_scope": CONFIGURATION_KEY["scope_origins"],
                    "snapshot_example": (
                        "/home/felipe_arroyo/cdp_artifacts/nwra_login_20261101_1649/"
                        "login_dom_snapshot.json"
                    ),
                },
            }
        if name == "analyze_dom_snapshot":
            if "snapshot_path" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "snapshot_path is required"},
                }
            try:
                api_payloads = args.get("api_payloads") or None
                traffic_mirrors = args.get("traffic_mirrors") or None
                heap_snapshots = args.get("heap_snapshots") or None
                login_forms = args.get("login_forms") or None
                result = analyze_dom_snapshot(
                    args["snapshot_path"],
                    scope_origins=args.get("scope_origins"),
                    out_dir=args.get("out_dir"),
                    cfg=None,
                    api_payload_files=api_payloads,
                    traffic_mirror_files=traffic_mirrors,
                    heap_snapshot_files=heap_snapshots,
                    login_form_files=login_forms,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "surface": result["surface"],
                        "findings": result["findings"],
                        "report": result["report"],
                        "finding_count": result["finding_count"],
                        "counts": result["counts"],
                        "snapshot_sha256": result["snapshot_sha256"],
                        "scope": result["scope"],
                        "heap_strings_count": result["surface_model"].get("heap_strings_count", 0),
                        "login_forms": result["login_forms"],
                    },
                }
            except (FileNotFoundError, ValueError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_101_session_transition_correlator":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(correlate_session_transition(
                    args["target"],
                    scope_origins=args.get("scope"),
                    login_action=args.get("login_action"),
                    login_wait_ms=args.get("login_wait_ms", 5000),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "transition_id": result["transition_id"],
                        "report": result["report"],
                        "findings": result["findings"],
                        "finding_count": result["finding_count"],
                        "risk_score": result["risk_score"],
                        "rotation_occurred": result["rotation_occurred"],
                        "session_fixation": result["session_fixation"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_102_secret_sifter":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                result = analyze_secrets(
                    args["target"],
                    scope_origins=args.get("scope"),
                    out_dir=args.get("out_dir"),
                    cfg=None,
                    api_payload_files=args.get("api_payloads"),
                    traffic_mirror_files=args.get("traffic_mirrors"),
                    heap_snapshot_files=args.get("heap_snapshots"),
                    login_form_files=args.get("login_forms"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "scan_id": result["scan_id"],
                        "findings": result["findings"],
                        "findings_count": result["finding_count"],
                        "summary": result["summary"],
                        "report": result["report_path"],
                        "redacted": result["report_model"].get("redacted", True),
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_103_origin_surface_mapper":
            if "seed" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "seed is required"},
                }
            try:
                result = analyze_origin_surface(
                    args["seed"],
                    scope_origins=args.get("scope"),
                    out_dir=args.get("out_dir"),
                    cfg=None,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "surface_map": result["surface_map"],
                        "report": result["report"],
                        "origin_count": result["origin_count"],
                        "out_of_scope_dropped": result["out_of_scope_dropped"],
                        "risk_summary": result["risk_summary"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_104_isolated_world_session_hijack_detector":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_104_correlate(
                    args["target"],
                    scope_origins=args.get("scope"),
                    login_action=args.get("login_action"),
                    login_wait_ms=args.get("login_wait_ms", 5000),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "transition_id": result["transition_id"],
                        "report": result["report"],
                        "findings": result["findings"],
                        "finding_count": result["finding_count"],
                        "risk_score": result["risk_score"],
                        "rotation_occurred": result["rotation_occurred"],
                        "session_fixation": result["session_fixation"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_105_isolated_world_dom_clone_attack_surface":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_105_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    max_payloads=args.get("max_payloads", 20),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "clone_id": result["clone_id"],
                        "report": result["report"],
                        "results": result["results"],
                        "payloads_tested": result["payloads_tested"],
                        "exploitable_count": result["exploitable_count"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_106_isolated_worker_pool_manager":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_106_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    pool_size=args.get("pool_size", 4),
                    selector=args.get("selector"),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "pool_id": result["pool_id"],
                        "report": result["report"],
                        "results": result["results"],
                        "workers_spawned": result["workers_spawned"],
                        "pool_size": result["pool_size"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_107_isolated_world_csp_bypass_tester":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_107_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    max_vectors=args.get("max_vectors", 20),
                    bypass_csp=not args.get("no_bypass", False),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "bypass_id": result["bypass_id"],
                        "report": result["report"],
                        "results": result["results"],
                        "vectors_tested": result["vectors_tested"],
                        "bypass_found_count": result["bypass_found_count"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_108_isolated_world_credentials_harvester":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_108_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    cookie_domains=args.get("cookie_domains"),
                    redact_values=not args.get("no_redact", False),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "harvest_id": result["harvest_id"],
                        "report": result["report"],
                        "harvested": result["harvested"],
                        "cookie_count": result["cookie_count"],
                        "local_storage_count": result["local_storage_count"],
                        "session_storage_count": result["session_storage_count"],
                        "finding_count": result["finding_count"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_109_isolated_world_time_dilation_oracle":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_109_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    budget_ms=args.get("budget_ms", 5000),
                    max_probes=args.get("max_probes", 10),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "dilation_id": result["dilation_id"],
                        "report": result["report"],
                        "probes": result["probes"],
                        "virtual_time_reached": result["virtual_time_reached"],
                        "drift_detected": result["drift_detected"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_110_isolated_world_shadow_dom_buster":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_110_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    max_shadow_hosts=args.get("max_shadow_hosts", 50),
                    traverse_cross_origin=not args.get("no_cross_origin", False),
                    include_closed_shadow=not args.get("no_closed", False),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "shadow_id": result["shadow_id"],
                        "report": result["report"],
                        "results": result["results"],
                        "shadow_hosts_found": result["shadow_hosts_found"],
                        "shadow_roots_accessible": result["shadow_roots_accessible"],
                        "exposures": result["exposures"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_111_isolated_world_worker_mediated_glance":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_111_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    canvas_width=args.get("width", 1280),
                    canvas_height=args.get("height", 720),
                    fmt=args.get("format", "png"),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "glance_id": result["glance_id"],
                        "report": result["report"],
                        "image": result["image"],
                        "offscreen_capture_ok": result["offscreen_capture_ok"],
                        "screenshot_bytes": result["screenshot_bytes"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_112_isolated_world_event_listener_topology":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_112_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    selector=args.get("selector"),
                    max_nodes=args.get("max_nodes", 100),
                    pierce_shadow=args.get("pierce_shadow", False),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "topology_id": result["topology_id"],
                        "report": result["report"],
                        "results": result["results"],
                        "nodes_inspected": result["nodes_inspected"],
                        "total_listeners": result["total_listeners"],
                        "sensitive_listeners": result["sensitive_listeners"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_113_isolated_world_heap_oracle":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_113_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    limit=args.get("limit", 50),
                    match_mode=args.get("match_mode", "substring"),
                    budget_bytes=args.get("budget_bytes", 1000000),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "oracle_id": result["oracle_id"],
                        "report": result["report"],
                        "classes": result["classes"],
                        "probe_ok": result["probe_ok"],
                        "tracking_classes": result["tracking_classes"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_114_isolated_world_bridge_detector":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_114_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    capture_window_ms=args.get("capture_window_ms", 8000),
                    max_messages=args.get("max_messages", 200),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "bridge_id": result["bridge_id"],
                        "report": result["report"],
                        "messages": result["messages"],
                        "messages_captured": result["messages_captured"],
                        "automation_bridges": result["automation_bridges"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_115_isolated_world_stealth_manager":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_115_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    rotation_count=args.get("rotation_count", 3),
                    name_prefix=args.get("name_prefix", "iso"),
                    name_hex_len=args.get("name_hex_len", 16),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "stealth_id": result["stealth_id"],
                        "report": result["report"],
                        "creations": result["creations"],
                        "worlds_created": result["worlds_created"],
                        "denylist_matches": result["denylist_matches"],
                        "all_stealth": result["all_stealth"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_116_spa_hydration_oracle":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_116_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    selector=args.get("selector"),
                    min_elements=args.get("min_elements", 1),
                    poll_interval_ms=args.get("poll_interval_ms", 250),
                    timeout_ms=args.get("timeout_ms", 15000),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "hydration_id": result["hydration_id"],
                        "report": result["report"],
                        "events": result["events"],
                        "hydrated": result["hydrated"],
                        "total_elapsed_ms": result["total_elapsed_ms"],
                        "poll_count": result["poll_count"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_117_cdp_serialization_probe":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_117_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    max_probes=args.get("max_probes", 10),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "serialization_id": result["serialization_id"],
                        "report": result["report"],
                        "probes": result["probes"],
                        "any_detected": result["any_detected"],
                        "probe_results": result["probe_results"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        if name == "cdp_118_multi_world_session_correlator":
            if "target" not in args:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "target is required"},
                }
            try:
                import asyncio
                result = asyncio.run(cdp_118_run(
                    args["target"],
                    scope_origins=args.get("scope"),
                    world_count=args.get("world_count", 3),
                    login_action=args.get("login_action"),
                    login_wait_ms=args.get("login_wait_ms", 5000),
                    cdp_endpoint="http://127.0.0.1:9222",
                    out_dir=args.get("out_dir"),
                ))
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "correlation_id": result["correlation_id"],
                        "report": result["report"],
                        "diffs": result["diffs"],
                        "world_count": result["world_count"],
                        "total_diffs": result["total_diffs"],
                        "finding_count": result["finding_count"],
                        "risk_score": result["risk_score"],
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32603, "message": str(exc)},
                }
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {"code": -32601, "message": f"unknown tool: {name}"},
        }

    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {"code": -32601, "message": f"unknown method: {method}"},
    }


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            _respond({"jsonrpc": "2.0", "id": None,
                      "error": {"code": -32700, "message": "parse error"}})
            continue
        response = _handle(request)
        _respond(response)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
