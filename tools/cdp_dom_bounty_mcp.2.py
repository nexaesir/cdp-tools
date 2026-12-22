# cdp_dom_bounty_mcp.py — thin stdio MCP server exposing the
# cdp_dom_bounty_surface analyzer (charter §15: encode + register + use).
#
# Tools:
#   analyze_dom_snapshot(snapshot_path, scope_origins, out_dir, config,
#                        api_payloads, traffic_mirrors, heap_snapshots,
#                        login_forms) -> {surface, findings, report,
#                        finding_count, counts, snapshot_sha256, scope}
#   capabilities() -> {tools: [...], run_id, snapshot_example, vectors}
#
# No credentials in this entry; read-only analysis of local snapshot files.
# Registered in ~/.config/opencode/opencode.jsonc under mcp."cdp-dom-bounty".

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cdp_dom_bounty_surface import analyze_dom_snapshot, CONFIGURATION_KEY  # noqa: E402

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
                "serverInfo": {"name": "cdp-dom-bounty", "version": "2.0.0"},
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
                    "tools": ["analyze_dom_snapshot", "capabilities"],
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
                    cfg=None,  # use CONFIGURATION_KEY; --config not applicable via MCP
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
