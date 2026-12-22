#!/usr/bin/env python3
# =============================================================================
# CDP BROWSER — LIVE DEMO
#
# Demonstrates the cdp_browser launcher against a browser that is already
# answering, without starting a second process: it attaches to the fleet
# endpoint on port 9222, brings a tab to the front, and prints the MEASURED
# verdict (visibilityState + hasFocus). Deterministic: --attach-only means the
# demo never launches anything, so its only side effect is raising a tab.
#
# Usage:
#   python3 ~/cdp_tools/run_cdp_browser_demo.py [port]
#
# Exit code is the tool's own: 0 verified visible, 1 unverified, 2 error.
# =============================================================================
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).with_name("cdp_browser.py")


def main() -> int:
    port = sys.argv[1] if len(sys.argv) > 1 else "9222"
    command = [
        sys.executable,
        str(TOOL),
        "--attach-only",
        "--port",
        port,
        "--url",
        "about:blank",
        "--window-state",
        "normal",
        "--json",
    ]
    print("$ " + " ".join(command))
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.stdout:
        try:
            print(json.dumps(json.loads(completed.stdout), indent=2))
        except json.JSONDecodeError:
            print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    print(f"exit_code={completed.returncode}")
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
