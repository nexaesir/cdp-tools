#!/usr/bin/env python3
"""Deterministic LIVE demo of the cdp-tools demand encoder (CLAUDE.md §9).

SYSTEM  : demand_encoder — demand/opportunities -> combined tool -> demand_demo.
PROBLEM : the encoder must be demonstrable end-to-end even before any real
          scout capture exists, and its demo must never pretend synthetic input
          is a real demand signal.
APPROACH: run encode() against the bundled synthetic fixture (input_mode
          recorded as synthetic_fixture in spec.json / DEMO.md / test_report),
          with the live gate left to STRICT-LIVE semantics: it PASSes only if
          Chrome answers and chain step 1 executes, otherwise it reports NOT
          RUN — never PASS.
TECH    : python3.14 stdlib; imports demand_encoder from this directory.
INPUTS  : fixtures/synthetic_opportunity.json; optional CDP_BROWSER_URL.
OUTPUTS : stdout JSON report; artifacts under demand_demo/tools/<demo_id>/.
USE     : python3 run_demand_encoder_demo.py            (from demand_encoder/)
          python3 run_demand_encoder_demo.py --offline  (force NOT RUN live)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from demand_encoder import CONFIGURATION_KEY, encode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic demand-encoder demo.")
    ap.add_argument("--offline", action="store_true", help="force live gate NOT RUN")
    ap.add_argument("--browser-url", default=CONFIGURATION_KEY["browser_url"])
    ap.add_argument("--output-root", default=None, help="redirect demo artifacts (tests)")
    args = ap.parse_args(argv)

    report = encode(
        use_fixture=True,
        browser_url=args.browser_url,
        skip_live=args.offline,
        output_root=Path(args.output_root) if args.output_root else None,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
