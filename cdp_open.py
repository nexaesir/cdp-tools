#!/usr/bin/env python3
"""Open a URL over raw CDP and print the result as one JSON line.

Usage:
    python3 cdp_open.py https://example.com
    python3 cdp_open.py https://example.com --timeout 30

Exit code 0 when the page loaded, 1 when it did not.
Needs a local Chromium binary (CHROMIUM_BIN or on PATH) or an open
debugging port on 127.0.0.1:9222 (INTENT_ROUTER_CDP_PORT).
"""

from __future__ import annotations

import argparse
import json

import cdp


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Open a URL in raw CDP and print JSON")
    parser.add_argument("url", help="page URL, e.g. https://example.com")
    parser.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for load")
    args = parser.parse_args(argv)
    try:
        out = cdp.open_url(args.url, timeout=args.timeout)
    except Exception as exc:  # report as JSON so callers can parse one shape
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
