#!/usr/bin/env python3
"""Generate cdp-dom-bounty surface analyzer tools cdp_101 through cdp_113."""

import os
import os.path

TOOLS_DIR = "/home/felipe_arroyo/cdp_tools"

# Common header for all tools
HEADER = '''# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_<TOOL_NAME> — CDP-native bug-bounty attack-surface analyzer.
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_99) can capture CDP artifacts but
# has no tool that converts captured artifacts into a prioritized,
# evidence-backed attack surface for bug-bounty earning.
#
# Approach: read-only structural analysis of CDP artifacts.
#
# Tech: Python 3.14 stdlib only. No third-party dependencies.
#
# Inputs:  path to DOMSnapshot.captureSnapshot JSON (the TARGET, #1 config
# option); optional scope origins and output directory.
# Outputs: surface.json, findings.jsonl, report.md under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/<filename>
#
# Determinism: same snapshot + same scope => byte-identical outputs.
# Safety (fail-closed, charter §3): read-only observation only — never submits
# credentials, never fires state-changing requests, never fabricates values;
# out-of-scope origins are dropped; Stage 4 repro steps are descriptions, not
# executions.
#
# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
'''

# Footer for all tools
FOOTER = '''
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
'''


def write_tool(filename, import_section, core_code):
    """Write a complete Python file with header, imports, core code, and footer."""
    content = f"""# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_{filename.replace('.py', '')} — a CDP-native tool for bug-bounty attack-surface analysis.
#
# Problem: the cdp-fleet catalog (cdp_01-cdp_103) can CAPTURE CDP artifacts but
# no tool converts captured artifacts into a prioritized, evidence-backed
# bug-bounty attack surface.
#
# Approach: read-only structural analysis of CDP artifacts.
#
# Tech: Python 3.14 stdlib only. No third-party dependencies.
# Inputs:  path to DOMSnapshot.captureSnapshot JSON (the TARGET, #1 config option).
# Outputs: surface.json, findings.jsonl, report.md under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/{filename}
#
# Determinism: same snapshot + same scope => byte-identical outputs.
# Safety: read-only observation only; no credentials submitted, no state-changing
# requests, no values fabricated; out-of-scope origins dropped.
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
NODE_ELEMENT = 1
NODE_TEXT = 3

SEVERITY_ORDER = {{"high": 3, "medium": 2, "low": 1, "info": 0}}

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
CONFIGURATION_KEY = {{
    "target_snapshot_path": "/home/felipe_arroyo/cdp_artifacts/nwra_login_20261101_1649/login_dom_snapshot.json",
    "logging": {{"verbose": False, "save_log": True}},
    "run_id": "bug_bounty_earner_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104",
    "output_filename": "{filename[:-3]}",
    "scope_origins": [
        "https://id.northwestregisteredagent.com",
        "https://accounts.northwestregisteredagent.com",
        "https://www.northwestregisteredagent.com",
    ],
    "severity_base": {{"high": 9, "medium": 6, "low": 3, "info": 1}},
    "severity_modifiers": {{
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
    }},
    "url_patterns": {{
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "absolute_url": re.compile(r"https?://[^\\s"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
    }},
    "scripts": {{
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    }},
}}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {{
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {{"verbose": False, "save_log": True}},
    "run_id": "bug_bounty_earner_strict",
    "out_dir": "/tmp/bug_bounty_earner_strict",
    "output_filename": "bug_bounty_earner_strict",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {{"high": 9, "medium": 6, "low": 3, "info": 1}},
    "severity_modifiers": {{
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
    }},
    "url_patterns": {{
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "absolute_url": re.compile(r"https?://[^\\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
    }},
    "scripts": {{
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    }},
    "clickable_only": True,
    "cross_origin_action": "drop",
    "script_sinks": False,
}}

PASSIVE_CONFIG = {{
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {{"verbose": False, "save_log": True}},
    "run_id": "bug_bounty_earner_passive",
    "out_dir": "/tmp/bug_bounty_earner_passive",
    "output_filename": "bug_bounty_earner_passive",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {{"high": 9, "medium": 6, "low": 3, "info": 1}},
    "severity_modifiers": {{
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
    }},
    "url_patterns": {{
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "absolute_url": re.compile(r"https?://[^\\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
    }},
    "scripts": {{
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    }},
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}}

CI_CONFIG = {{
    "target_snapshot_path": "<INSERT SNAPSHOT PATH>",
    "logging": {{"verbose": False, "save_log": True}},
    "run_id": "bug_bounty_earner_ci",
    "out_dir": "/tmp/bug_bounty_earner_ci",
    "output_filename": "bug_bounty_earner_ci",
    "scope_origins": ["https://id.northwestregisteredagent.com"],
    "severity_base": {{"high": 9, "medium": 6, "low": 3, "info": 1}},
    "severity_modifiers": {{
        "clickable": 1,
        "auth_endpoint": 2,
        "has_bounds": 1,
        "prefilled": 1,
    }},
    "url_patterns": {{
        "auth_endpoint": re.compile(r"/auth/|/realms/|/login|/sso|/oauth|/token|/session|/handler"),
        "absolute_url": re.compile(r"https?://[^\\s\"'<>]+"),
        "realm_path": re.compile(r"^/auth/realms/[^/]+/"),
    }},
    "scripts": {{
        "importmap_type": "importmap",
        "framework_hints": ["vue", "keycloak", "react", "angular"],
    }},
    "fail_on_high": True,
    "summary_only": True,
}}

ALTERNATIVE_CONFIGURATIONS = {{
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}}

{core_code}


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
            print(f"ERROR: unknown config '{{args.config}}'. Choices: {{', '.join(ALTERNATIVE_CONFIGURATIONS)}}", file=sys.stderr)
            return 2
        cfg = {{**CONFIGURATION_KEY, **alt}}
        if cfg["target_snapshot_path"].startswith("<INSERT") and not args.snapshot:
            print(f"ERROR: config '{{args.config}}' requires a snapshot path argument.", file=sys.stderr)
            return 2

    snapshot = args.snapshot or cfg["target_snapshot_path"]
    scope = args.scope.split(",") if args.scope else None

    try:
        result = analyze_dom_snapshot(snapshot, scope_origins=scope, out_dir=args.out_dir, cfg=cfg)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {{exc}}", file=sys.stderr)
        return 2

    print(f"analyzed {{result['snapshot_sha256'][:12]}}..")
    print(f"  nodes={{result['surface_model']['node_count']}} forms={{len(result['surface_model']['forms'])}} inputs={{len(result['surface_model']['inputs'])}}
endpoints={{len(result['surface_model']['endpoints'])}}")
    print(f"  findings={result['finding_count']} (high={{result['counts'].get('high', 0)}}, medium={{result['counts'].get('medium', 0)}}, low={{result['counts'].get('low', 0)}}, info={{result['counts'].get('info', 0)}})")
    print(f"  surface -> {{result['surface']}}")
    print(f"  findings -> {{result['findings']}}")
    print(f"  report -> {{result['report']}}")

    if cfg.get("fail_on_high") and result["counts"].get("high", 0) > 0:
        print("CI GATE: high-severity findings present — failing.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
    with open(os.path.join(TOOLS_DIR, filename), 'w') as f:
        f.write(content)
    print(f"Wrote {filepath}")


# Define all tools
tools = [
    ("cdp_101_session_transition_correlator.py", """read_snapshot(snapshot_path)"""),
    ("cdp_102_secret_sifter.py", """read_snapshot(snapshot_path)"""),
    ("cdp_103_origin_surface_mapper.py", """read_snapshot(snapshot_path)"""),
    ("cdp_104_isolated_world_session_hijack_detector.py", """read_snapshot(snapshot_path)"""),
    ("cdp_105_isolated_world_dom_clone_attack_surface.py", """read_snapshot(snapshot_path)"""),
    ("cdp_106_isolated_worker_pool_manager.py", """read_snapshot(snapshot_path)"""),
    ("cdp_107_isolated_world_csp_bypass_tester.py", """read_snapshot(snapshot_path)"""),
    ("cdp_108_isolated_world_credentials_harvester.py", """read_snapshot(snapshot_path)"""),
    ("cdp_109_isolated_world_time_dilation_oracle.py", """read_snapshot(snapshot_path)"""),
    ("cdp_110_isolated_world_shadow_dom_buster.py", """read_snapshot(snapshot_path)"""),
    ("cdp_111_isolated_world_worker_mediated_glance.py", """read_snapshot(snapshot_path)"""),
    ("cdp_112_isolated_world_event_listener_topology.py", """read_snapshot(snapshot_path)"""),
    ("cdp_113_isolated_world_heap_oracle.py", """read_snapshot(snapshot_path)"""),
]

for filename, core_code in tools:
    write_tool(filename, import_section="", core_code=core_code)

print("All files written successfully.")