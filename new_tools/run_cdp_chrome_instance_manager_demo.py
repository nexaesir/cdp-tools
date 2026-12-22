#!/usr/bin/env python3
"""Demo script for cdp_chrome_instance_manager.

Launches a pool of Chrome instances with D-Bus remediation on ports 9225-9228,
demonstrates acquiring a healthy CDP endpoint, and reports pool status.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cdp_chrome_instance_manager import (
    CONFIGURATION_KEY,
    launch_chrome_pool,
    acquire_chrome_endpoint,
    recycle_all_instances,
    terminate_all_instances,
)


async def amain():
    cfg = dict(CONFIGURATION_KEY)
    cfg["start_port"] = 9225
    cfg["end_port"] = 9228
    cfg["cdp_wait_seconds"] = 20
    cfg["max_uses"] = 3
    cfg["out_dir"] = "/tmp/cdp_instance_manager_demo"

    print("=== Launching Chrome instance pool ===")
    result = launch_chrome_pool(cfg)
    print(f"Pool ID: {result['pool_id']}")
    print(f"Total instances: {result['status']['total_instances']}")
    print(f"Healthy instances: {result['status']['healthy_instances']}")
    print(f"CDP endpoints: {result['status']['cdp_endpoints']}")

    print("\n=== Acquiring CDP endpoint ===")
    result = acquire_chrome_endpoint(cfg)
    print(f"Endpoint acquired: {result['endpoint']}")
    print(f"Success: {result['success']}")
    print(f"Pool status: {json.dumps(result['pool_status'], indent=2)}")

    print("\n=== Health check all instances ===")
    print(json.dumps(result['health'], indent=2))

    print("\n=== Recycling all instances ===")
    result = recycle_all_instances(cfg)
    print(f"Recycled: {result['recycled']} instances")
    print(f"Pool status: {json.dumps(result['pool_status'], indent=2)}")

    print("\n=== Terminating all instances ===")
    result = terminate_all_instances(cfg)
    print(f"Terminated: {result['terminated']}")


def main():
    asyncio.run(amain())


if __name__ == "__main__":
    main()