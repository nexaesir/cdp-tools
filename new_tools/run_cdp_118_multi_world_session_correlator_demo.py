#!/usr/bin/env python3
"""Demo script for cdp_118_multi_world_session_correlator.

Correlates session state across multiple isolated worlds and the main page
world to detect cross-world session fixation, missing rotation, and token
replay.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_118_multi_world_session_correlator import (
    CONFIGURATION_KEY,
    run_multi_world_correlator,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_118"
    cfg["world_count"] = 3

    result = await run_multi_world_correlator(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        world_count=cfg["world_count"],
        login_action=cfg["login_action"],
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