#!/usr/bin/env python3
"""Demo script for the NXDOMAIN resolver module.

Tests a list of URLs: a live one (browser-use.com), a dead one
(skills.browser-use.com), and reports structured verdicts for each.
"""
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nxdomain_resolver import (
    CONFIGURATION_KEY,
    NXDomainResolver,
)


async def amain():
    urls = [
        "https://browser-use.com",          # live
        "https://skills.browser-use.com",   # NXDOMAIN (dead)
        "https://nonexistent-domain-xyz123.com",  # NXDOMAIN (dead)
    ]
    results = []
    for url in urls:
        cfg = dict(CONFIGURATION_KEY)
        cfg["target_url"] = url
        cfg["headless"] = False
        cfg["chrome_port"] = 9230
        cfg["max_retries"] = 2
        executor = NXDomainResolver(cfg)
        result = await executor.run_full_cycle()
        results.append(result)
        print(json.dumps(result["navigation"], indent=2))

    # Summary
    live = sum(1 for r in results if r["navigation"]["success"])
    dead = sum(1 for r in results if not r["navigation"]["success"])
    print(f"\nSummary: {live} live, {dead} dead/unresolvable")


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()
