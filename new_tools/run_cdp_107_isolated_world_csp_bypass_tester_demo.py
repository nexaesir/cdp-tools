#!/usr/bin/env python3
"""Demo script for cdp_107_isolated_world_csp_bypass_tester.

Runs the CSP bypass tester against a target URL, testing CSP bypass vectors
inside an isolated world without polluting the main page CSP state.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_107_isolated_world_csp_bypass_tester import (
    CONFIGURATION_KEY,
    run_csp_bypass_tester,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_107"
    cfg["max_vectors"] = 5

    result = await run_csp_bypass_tester(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        max_vectors=cfg["max_vectors"],
        bypass_csp=cfg["bypass_csp"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()