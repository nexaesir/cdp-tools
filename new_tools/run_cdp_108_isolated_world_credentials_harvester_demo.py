#!/usr/bin/env python3
"""Demo script for cdp_108_isolated_world_credentials_harvester.

Runs the isolated-world credentials harvester against a target URL,
extracting cookies/localStorage/sessionStorage inside an isolated world
with values redacted before egress.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_108_isolated_world_credentials_harvester import (
    CONFIGURATION_KEY,
    run_credentials_harvester,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://cloud.browser-use.com/dashboard"
    cfg["out_dir"] = "/home/felipe_arroyo/cdp_artifacts/isolated_world_demo_108"

    result = await run_credentials_harvester(
        cfg["target_url"],
        scope_origins=cfg["scope_origins"],
        cookie_domains=cfg["cookie_domains"],
        redact_values=cfg["redact_values"],
        cdp_endpoint=cfg["cdp_endpoint"],
        out_dir=cfg["out_dir"],
        cfg=cfg,
    )
    print(json.dumps(result, indent=2, default=str))


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()