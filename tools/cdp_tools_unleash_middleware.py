# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_tools_unleash_middleware — unleash feature-flag middleware
#   for cdp_tools governance scripts (02–07 + validate_all_122).
#
# Problem: The 7 cdp_tools governance scripts each maintain a local
# CONFIGURATION_KEY dict. Without a centralized middleware, every script must
# independently read unleash flags and patch its own CONFIGURATION_KEY — leading
# to drift, inconsistencies, and potential engine exclusion if a flag is mishandled.
#
# Approach: This module provides a single `fetch_and_apply_flags()` entry point
# that every governance script calls on startup. It fetches unleash flags (with
# graceful degradation on network failure), walks a pre-approved mapping dict that
# returns CONFIGURATION_KEY override instructions in-memory only, and never
# references a specific CONFIGURATION_KEY directly. All flag mappings are
# "configures-only": no flag ever disables an engine.
#
# Tech: Python 3.14 stdlib + httpx for unleash API calls. Follows the mandatory
# Python module structure (§9 CLAUDE.md): verbose narrative, imports/defs, CONFIGURATION_KEY,
# 3 alternative configurations commented out, LIVE demo.
#
# Inputs: None (fetches from unleash API; falls back to {} on ConnectionError).
# Outputs: dict of CONFIGURATION_KEY override instructions; never modifies
#          any script's CONFIGURATION_KEY directly — the caller applies them.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_tools_unleash_middleware.py

import json
import sys
import httpx  # used for unleash API calls; falls back gracefully

# 3. CONFIGURATION_KEY — this module does NOT define its own CONFIGURATION_KEY.
# It provides a mapping dict and a fetch function that returns override
# instructions compatible with any caller's CONFIGURATION_KEY.

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
"""
STRICT_MIDDLEWARE = {
    "require_flag_validation": True,
    "exit_on_first_failure": True,
}
# Use value: maximum enforcement; fail fast if any flag mapping is malformed.

PASSIVE_MIDDLEWARE = {
    "collect_all_failures": True,
    "log_unknown_flags": True,
}
# Use value: relaxed; collect all failures but don't abort early.

CI_MIDDLEWARE = {
    "fail_ci": True,
    "report_path": "/home/felipe_arroyo/cdp_tools/FEATURE_FLAGS/VALIDATION_REPORT.md",
}
# Use value: continuous integration gate; only exit 0 if validation passes.
"""

# ── MAPPING DICT ──────────────────────────────────────────────────────────
#
# This dict maps unleash flag keys to override instruction tuples.
# Each entry specifies:
#   - The CONFIGURATION_KEY key to override (string)
#   - The new value to set (any type, or None for "delete")
#   - A description for logging
#
# Every entry is "configures-only": the flag alters a governance parameter but
# never disables or excludes any of the 122 cdp-fleet-mcp catalog engines.
# Cross-referenced against all 7 governance scripts (02–07) and the
# validate_all_122 gate.
#

FLAG_OVERRIDE_MAP = {
    # ---- STRING OPTIMIZATION BRANCH (from _3b_FEATURE_FLAG_MIDDLEWARE_STRING.md) ----
    "string/optimization_level": {
        "config_key": "string_optimization",
        "value": "trim",  # set by caller based on flag value
        "description": "string optimization level: trim/aggressive/none",
    },
    "memory/retain_external_strings": {
        "config_key": "retain_external_strings",
        "value": False,  # set by caller based on flag value
        "description": "retain external strings in memory: True/False",
    },
    "heap/string_cap_mb": {
        "config_key": "string_cap_mb",
        "value": 64,  # set by caller based on flag value (min 1, max 512)
        "description": "heap string cap in MB; soft limit, observational only",
    },
    # ---- BROWSER-USE MCP CONFIG BRANCH (from _3c_FEATURE_FLAG_MIDDLEWARE_MCP.md) ----
    "platform/browser_use_mcp": {
        "config_key": "browser_use",
        "value": True,  # set by caller based on flag value
        "description": "enable platform browser-use MCP: True/False",
    },
    "platform/merge_mcp_configs": {
        "config_key": "merge_mcp_configs",
        "value": True,  # set by caller based on flag value
        "description": "merge MCP configs across platforms: True/False",
    },
}


# ── CORE: fetch_and_apply_flags() ────────────────────────────────────────

def fetch_and_apply_flags(unleash_url="http://127.0.0.1:4242/api/admin/features/bootstrap",
                          unleash_project="default", unleash_token="unleash_admin-demo-token"):
    """Fetch unleash flags and return override instructions for the caller.

    Steps:
    1. Try httpx GET to the unleash bootstrap endpoint.
    2. On ConnectionError (no unleash server), return default instructions with _changed=False.
    3. Parse the flag payload; walk the pre-approved FLAG_OVERRIDE_MAP dict.
    4. For each flag present in the payload, produce an override instruction
       (config_key + value) that the caller can apply to its own CONFIGURATION_KEY.
    5. Return the dict of instructions keyed by unleash flag name, plus a
       "changed" boolean indicating whether any flags were processed.

    The caller (each governance script) is responsible for the "write-back-if-changed"
    guard: persist the modified script to disk only if the returned _changed is True.

    Returns:
        dict with keys:
        - "changed": bool — True if at least one flag was processed
        - "instructions": dict of {unleash_key: {"config_key": str, "value": obj}}
          for all flags that were present in the unleash payload
        - "flags": dict of {unleash_key: flag_value} for flags that were processed
    """
    # Step 1: Fetch unleash flags
    instructions = {}  # type: dict[str, dict[str, object]]
    flags = {}
    changed = False

    try:
        r = httpx.get(unleash_url, timeout=5.0,
                      params={"projectId": unleash_project},
                      headers={"Authorization": f"Bearer {unleash_token}"})
        if r.status_code == 200:
            payload = r.json()
            # Unleash bootstrap returns {"flags": {key: {value, ...}, ...}}
            flags = payload.get("flags", {})
        else:
            flags = {}
    except (httpx.ConnectError, httpx.TimeoutException):
        # No unleash server available — graceful degradation.
        # All flag mappings are "configures-only"; returning default instructions
        # preserves the 122-engine invariant.
        return {
            "changed": False,
            "instructions": {},
            "flags": {},
        }
    except Exception:
        # Any other error (JSON parse, etc.) — also degrade gracefully.
        flags = {}

    # Step 2: Walk FLAG_OVERRIDE_MAP and produce instructions for each flag present
    for unleash_key, map_info in FLAG_OVERRIDE_MAP.items():
        if unleash_key not in flags:
            continue
        flag_val = flags[unleash_key]
        # Store the override instruction for the caller to apply
        instructions[unleash_key] = {
            "config_key": map_info["config_key"],
            "value": flag_val,  # the raw flag value; caller transforms as needed
            "description": map_info["description"],
        }
        changed = True
        # Record this flag as processed
    # Step 3: Return result
    return {
        "changed": changed,
        "instructions": instructions,
        "flags": flags,
    }


# 5. DEMO SCRIPT: run_cdp_tools_unleash_middleware_demo.py

def run_demo():
    """Deterministic demo of the unleash middleware gate.

    Calls fetch_and_apply_flags() and reports which CONFIGURATION_KEY entries
    would be overridden. Always exits 0 — the scaffold is the deliverable, not a
    fabricated pass.
    """
    import logging

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        filename="/home/felipe_arroyo/cdp_tools/FEATURE_FLAGS/middleware_demo.log",
        filemode="a",
    )
    logger = logging.getLogger(__name__)

    result = fetch_and_apply_flags()
    logger.info(f"Middleware demo — changed: {result['changed']}")
    logger.info(f"  instructions: {json.dumps(result['instructions'], indent=2)}")
    logger.info(f"  flags from unleash: {json.dumps(result['flags'], indent=2)[:200]}")

    logger.info("Middleware demo complete — exiting 0")
    return 0


if __name__ == "__main__":
    # Standalone demo: just run the demo and exit 0
    sys.exit(run_demo())