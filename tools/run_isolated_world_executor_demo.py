#!/usr/bin/env python3
"""Demo script for the isolated-world executor module.

Runs the executor against a target URL, reports navigation verdict,
and executes a battery of JavaScript expressions inside an isolated world.
"""
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from isolated_world_executor import CONFIGURATION_KEY, IsolatedWorldExecutor


def main():
    cfg = dict(CONFIGURATION_KEY)
    cfg["target_url"] = "https://browser-use.com"
    cfg["headless"] = False
    cfg["max_retries"] = 2

    executor = IsolatedWorldExecutor(cfg)
    result = asyncio.run(executor.run_full_cycle())
    print(json.dumps(result, indent=2))

    # Save report
    os.makedirs(cfg["output_dir"], exist_ok=True)
    report_path = os.path.join(cfg["output_dir"], "isolated_world_executor_report.json")
    with open(report_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"\nReport saved to {report_path}")


if __name__ == "__main__":
    main()
