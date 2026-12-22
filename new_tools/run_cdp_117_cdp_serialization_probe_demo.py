#!/usr/bin/env python3
"""Demo script for cdp_117_cdp_serialization_probe.

Detects CDP object-serialization side effects (getter triggers) that
anti-bot systems use to fingerprint automation sessions.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_117_cdp_serialization_probe import (
    CONFIGURATION_KEY,
    run_serialization_probe,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_117"
    cfg["max_probes"] = 4

    result = await run_serialization_probe(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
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