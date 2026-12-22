#!/usr/bin/env python3
"""Demo script for cdp_104_isolated_world_session_hijack_detector.

Runs the session-hijack detector against a target login page using an
isolated world to compare pre/post-auth session state between main and
isolated worlds.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_104_isolated_world_session_hijack_detector import (
    CONFIGURATION_KEY,
    correlate_session_transition,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_104"
    cfg["login_wait_ms"] = 3000

    result = await correlate_session_transition(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        login_action=None,
        login_wait_ms=cfg["login_wait_ms"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()