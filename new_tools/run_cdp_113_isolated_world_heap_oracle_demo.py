#!/usr/bin/env python3
"""Demo script for cdp_113_isolated_world_heap_oracle.

Runs the isolated-world heap oracle against a target URL, performing heap
snapshot analysis inside an isolated world to detect page-injected tracking.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_113_isolated_world_heap_oracle import (
    CONFIGURATION_KEY,
    run_heap_oracle,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_113"
    cfg["limit"] = 20

    result = await run_heap_oracle(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        limit=cfg["limit"],
        match_mode=cfg["match_mode"],
        budget_bytes=cfg["budget_bytes"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()