#!/usr/bin/env python3
"""Demo script for cdp_105_isolated_world_dom_clone_attack_surface.

Runs the DOM clone attack surface tester against a target URL, executing
XSS/injection payloads inside an isolated world clone.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_105_isolated_world_dom_clone_attack_surface import (
    CONFIGURATION_KEY,
    run_dom_clone_attack_surface,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_105"
    cfg["max_payloads"] = 5

    result = await run_dom_clone_attack_surface(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        max_payloads=cfg["max_payloads"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()