#!/usr/bin/env python3
"""Demo script for cdp_109_isolated_world_time_dilation_oracle.

Runs the time dilation oracle against a target URL, advancing virtual time
inside an isolated world to test time-based attacks.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_109_isolated_world_time_dilation_oracle import (
    CONFIGURATION_KEY,
    run_time_dilation_oracle,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_109"
    cfg["budget_ms"] = 3000
    cfg["max_probes"] = 5

    result = await run_time_dilation_oracle(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        budget_ms=cfg["budget_ms"],
        max_probes=cfg["max_probes"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()