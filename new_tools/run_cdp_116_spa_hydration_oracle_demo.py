#!/usr/bin/env python3
"""Demo script for cdp_116_spa_hydration_oracle.

Waits for SPA hydration before capturing DOM state, solving the
'0 nodes matched' problem on client-rendered pages.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_116_spa_hydration_oracle import (
    CONFIGURATION_KEY,
    run_hydration_oracle,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_116"
    cfg["poll_interval_ms"] = 250
    cfg["timeout_ms"] = 10000

    result = await run_hydration_oracle(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        selector=cfg["selector"],
        min_elements=cfg["min_elements"],
        poll_interval_ms=cfg["poll_interval_ms"],
        timeout_ms=cfg["timeout_ms"],
        require_ready_state_complete=cfg["require_ready_state_complete"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()