#!/usr/bin/env python3
"""Demo script for cdp_106_isolated_worker_pool_manager.

Runs the isolated-world worker pool manager against a target URL, spawning
workers inside an isolated world for background harvesting.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_106_isolated_worker_pool_manager import (
    CONFIGURATION_KEY,
    run_worker_pool_manager,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_106"
    cfg["pool_size"] = 2

    result = await run_worker_pool_manager(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        pool_size=cfg["pool_size"],
        selector=cfg["selector"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()