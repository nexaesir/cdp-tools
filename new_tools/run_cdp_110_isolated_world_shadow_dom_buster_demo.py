#!/usr/bin/env python3
"""Demo script for cdp_110_isolated_world_shadow_dom_buster.

Runs the shadow DOM buster against a target URL, reading closed shadow roots
via an isolated world with grantUniversalAccess.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_110_isolated_world_shadow_dom_buster import (
    CONFIGURATION_KEY,
    run_shadow_dom_buster,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_110"
    cfg["max_shadow_hosts"] = 20

    result = await run_shadow_dom_buster(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        max_shadow_hosts=cfg["max_shadow_hosts"],
        traverse_cross_origin=cfg["traverse_cross_origin"],
        include_closed_shadow=cfg["include_closed_shadow"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()