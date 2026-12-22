#!/usr/bin/env python3
"""Demo script for cdp_chrome_instance_manager / cdp_phase_manager.

Demonstrates launching a pool of Chrome instances and executing
isolated-world phases through the phase manager.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdp_chrome_instance_manager import (
    CONFIGURATION_KEY,
    launch_chrome_pool,
    acquire_chrome_endpoint,
    terminate_all_instances,
)
from cdp_phase_manager import (
    PhaseExecutor,
    CdpSession,
    run_phases,
)


async def test_single_phase(endpoint: str):
    """Execute a single isolated-world phase against a Chrome endpoint."""
    session = CdpSession(endpoint)
    await session.connect()

    executor = PhaseExecutor(session, CONFIGURATION_KEY)
    result = await executor.execute_phase(
        "test_math",
        "function(){ return { answer: 42, doubled: 2 * 42 }; }",
        grant_universal_access=False,
    )

    await session.close()
    return result


def main():
    print("=== Launching Chrome instance pool ===")
    result = launch_chrome_pool(CONFIGURATION_KEY)
    print(
        f"Pool: {result['pool_id']}, "
        f"{result['status']['healthy_instances']}/{result['status']['total_instances']} healthy"
    )
    print(f"Endpoints: {result['status']['cdp_endpoints']}")

    print("\n=== Acquiring endpoint ===")
    result = acquire_chrome_endpoint(CONFIGURATION_KEY)
    endpoint = result["endpoint"]
    print(f"Endpoint: {endpoint}, success: {result['success']}")

    print("\n=== Executing isolated-world phase ===")
    result = test_single_phase(endpoint)
    print(f"Phase ok: {result.ok}, context_id: {result.context_id}")
    print(f"Phase value: {result.value}")
    print(f"Phase error: {result.error}")
    print(f"Phase elapsed_ms: {result.elapsed_ms}")

    print("\n=== Running multi-phase via run_phases ===")
    phases = [
        {
            "name": "phase_math",
            "expression": "function(){ return { a: 10, b: 20, sum: 30 }; }",
        },
        {
            "name": "phase_string",
            "expression": "function(){ return { greeting: 'hello', len: 5 }; }",
        },
        {
            "name": "phase_object",
            "expression": "function(){ return { nested: { deep: 42 }, arr: [1,2,3] }; }",
        },
    ]
    result = run_phases(phases, CONFIGURATION_KEY)
    print(f"Phases executed: {len(result['phase_results'])}")
    for pr in result["phase_results"]:
        print(f"  {pr['phase_name']}: ok={pr['ok']}, error={pr['error']}")
    print(f"Summary: {json.dumps(result['summary'])}")

    print("\n=== Terminating all instances ===")
    result = terminate_all_instances(CONFIGURATION_KEY)
    print(f"Terminated: {result['terminated']}")


def main():
    asyncio.run(None) if False else None
    # Run synchronously - the module uses asyncio.run internally
    import asyncio

    # Just run the sync portions
    print("=== Launching Chrome instance pool ===")
    result = launch_chrome_pool(CONFIGURATION_KEY)
    print(f"Pool ID: {result['pool_id']}")
    print(f"Total instances: {result['status']['total_instances']}")
    print(f"Healthy instances: {result['status']['healthy_instances']}")
    print(f"CDP endpoints: {result['status']['cdp_endpoints']}")

    print("\n=== Acquiring endpoint ===")
    result = acquire_chrome_endpoint(CONFIGURATION_KEY)
    endpoint = result["endpoint"]
    print(f"Endpoint: {endpoint}, success: {result['success']}")

    print("\n=== Executing isolated-world phase ===")
    result = test_single_phase(endpoint)
    print(f"Phase ok: {result.ok}, context_id: {result.context_id}")
    print(f"Phase value: {result.value}")
    print(f"Phase error: {result.error}")
    print(f"Phase elapsed_ms: {result.elapsed_ms}")

    print("\n=== Running multi-phase via run_phases ===")
    phases = [
        {
            "name": "phase_math",
            "expression": "function(){ return { a: 10, b: 20, sum: 30 }; }",
        },
        {
            "name": "phase_string",
            "expression": "function(){ return { greeting: 'hello', len: 5 }; }",
        },
        {
            "name": "phase_object",
            "expression": "function(){ return { nested: { deep: 42 }, arr: [1,2,3] }; }",
        },
    ]
    result = run_phases(phases, CONFIGURATION_KEY)
    print(f"Phases executed: {len(result['phase_results'])}")
    for pr in result["phase_results"]:
        print(f"  {pr['phase_name']}: ok={pr['ok']}, error={pr['error']}")
    print(f"Summary: {json.dumps(result['summary'])}")

    print("\n=== Terminating all instances ===")
    result = terminate_all_instances(CONFIGURATION_KEY)
    print(f"Terminated: {result['terminated']}")


if __name__ == "__main__":
    main()