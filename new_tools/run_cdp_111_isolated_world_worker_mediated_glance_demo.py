#!/usr/bin/env python3
"""Demo script for cdp_111_isolated_world_worker_mediated_glance.

Runs the worker-mediated glance against a target URL, performing offscreen
capture from inside an isolated world.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_111_isolated_world_worker_mediated_glance import (
    CONFIGURATION_KEY,
    run_worker_mediated_glance,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_111"
    cfg["canvas_width"] = 800
    cfg["canvas_height"] = 600

    result = await run_worker_mediated_glance(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        canvas_width=cfg["canvas_width"],
        canvas_height=cfg["canvas_height"],
        fmt=cfg["format"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()