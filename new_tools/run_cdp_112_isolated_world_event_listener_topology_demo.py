#!/usr/bin/env python3
"""Demo script for cdp_112_isolated_world_event_listener_topology.

Runs the event listener topology tool against a target URL, enumerating
event listeners inside an isolated world without page detection.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_112_isolated_world_event_listener_topology import (
    CONFIGURATION_KEY,
    run_event_listener_topology,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_112"
    cfg["max_nodes"] = 30

    result = await run_event_listener_topology(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        selector=cfg["selector"],
        max_nodes=cfg["max_nodes"],
        pierce_shadow=cfg["pierce_shadow"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()