#!/usr/bin/env python3
"""Demo script for cdp_114_isolated_world_bridge_detector.

Detects postMessage bridges between isolated worlds and the main page world,
identifying automation bridge patterns that leak detection signals.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_114_isolated_world_bridge_detector import (
    CONFIGURATION_KEY,
    run_bridge_detector,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_114"
    cfg["capture_window_ms"] = 5000
    cfg["max_messages"] = 50

    result = await run_bridge_detector(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        capture_window_ms=cfg["capture_window_ms"],
        max_messages=cfg["max_messages"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()