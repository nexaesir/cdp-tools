#!/usr/bin/env python3
"""run_cdp_window_focus_demo.py — deterministic LIVE demo + benchmark.

REAL baseline: open a competing tab and bring IT to the front. The target tab
then measures document.visibilityState == "hidden" with hasFocus == false —
the exact failure a human hand-off must not have. Each cycle then runs
cdp_window_focus and measures whether the target comes back visible + focused.

A baseline that does not actually hide the target proves nothing, so the demo
REFUSES to report success unless every cycle's baseline was hidden. WSLg's WM
ignores windowState:"minimized"; a competing foreground tab is the honest
cross-platform way to produce a background tab.

Output: JSON summary + per-cycle evidence. Exit 0 only if baseline was hidden
AND the tool verified on every cycle.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.request

import cdp_window_focus as core

CONFIGURATION_KEY = {
    "host": "127.0.0.1",
    "port": 9222,
    "match": "",
    "cycles": 3,
    "settle_ms": 300,
    "out": None,
}

# ALTERNATIVE A — one-shot verification after a human hand-off (cycles=1).
# ALTERNATIVE_A = {"host": "127.0.0.1", "port": 9222, "match": "",
#                  "cycles": 1, "settle_ms": 300, "out": None}
# ALTERNATIVE B — stress the raise path on a relayed endpoint (cycles=5).
# ALTERNATIVE_B = {"host": "127.0.0.1", "port": 9223, "match": "",
#                  "cycles": 5, "settle_ms": 400, "out": None}
# ALTERNATIVE C — benchmark with a longer settle for slow compositors (cycles=3).
# ALTERNATIVE_C = {"host": "127.0.0.1", "port": 9222, "match": "",
#                  "cycles": 3, "settle_ms": 800, "out": None}


def _base(host: str, port: int) -> str:
    return f"http://{host}:{port}"


def _pages(host: str, port: int) -> list[dict]:
    data = core._http_json(f"{_base(host, port)}/json/list", 6.0)
    return [t for t in data if t.get("type") == "page"]


def _target(host: str, port: int, match: str) -> dict:
    return core._pick_page(_pages(host, port), match)


def _state_of(target: dict) -> dict:
    session = core.CdpSession(target.get("webSocketDebuggerUrl", ""), 6.0)
    try:
        return core._state(session)
    finally:
        session.close()


def _browser(host: str, port: int) -> core.CdpSession:
    version = core._http_json(f"{_base(host, port)}/json/version", 6.0)
    return core.CdpSession(version.get("webSocketDebuggerUrl", ""), 6.0)


def _competing_tab(host: str, port: int) -> dict:
    req = urllib.request.Request(f"{_base(host, port)}/json/new?about:blank", method="PUT")
    with urllib.request.urlopen(req, timeout=6) as fh:
        return json.loads(fh.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live demo/benchmark for cdp_window_focus.")
    parser.add_argument("--out", default=CONFIGURATION_KEY["out"])
    parser.add_argument("--cycles", type=int, default=CONFIGURATION_KEY["cycles"])
    parser.add_argument("--match", default=CONFIGURATION_KEY["match"])
    parser.add_argument("--settle-ms", type=int, default=CONFIGURATION_KEY["settle_ms"])
    args = parser.parse_args(argv)
    cfg = dict(CONFIGURATION_KEY)
    cfg.update(out=args.out, cycles=args.cycles, match=args.match, settle_ms=args.settle_ms)

    rows = []
    for index in range(1, cfg["cycles"] + 1):
        competitor = _competing_tab(cfg["host"], cfg["port"])
        browser = _browser(cfg["host"], cfg["port"])
        try:
            session = core.CdpSession(competitor.get("webSocketDebuggerUrl", ""), 6.0)
            try:
                session.call("Page.bringToFront")
            finally:
                session.close()
            time.sleep(0.6)
            target = _target(cfg["host"], cfg["port"], cfg["match"])
            baseline = _state_of(target)
            started = time.perf_counter()
            result = core.focus_window(host=cfg["host"], port=cfg["port"],
                                       match=cfg["match"], settle_ms=cfg["settle_ms"])
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        finally:
            browser.call("Target.closeTarget", {"targetId": competitor["id"]})
            browser.close()
        rows.append({
            "cycle": index,
            "baselineVisibility": baseline.get("visibilityState"),
            "baselineFocus": baseline.get("hasFocus"),
            "verified": result.get("verified"),
            "afterVisibility": result.get("after", {}).get("visibilityState"),
            "afterFocus": result.get("after", {}).get("hasFocus"),
            "elapsedMs": elapsed,
        })

    times = [r["elapsedMs"] for r in rows]
    baseline_hidden = sum(1 for r in rows if r["baselineVisibility"] == "hidden"
                          and r["baselineFocus"] is False)
    tool_visible = sum(1 for r in rows if r["afterVisibility"] == "visible"
                       and r["afterFocus"] is True)
    summary = {
        "demo": "run_cdp_window_focus_demo",
        "cycles": cfg["cycles"],
        "baseline_hidden_and_unfocused": f"{baseline_hidden}/{cfg['cycles']}",
        "tool_visible_and_focused": f"{tool_visible}/{cfg['cycles']}",
        "median_ms": round(statistics.median(times), 2) if times else None,
        "max_ms": max(times) if times else None,
        "verified": baseline_hidden == cfg["cycles"] and tool_visible == cfg["cycles"],
        "rows": rows,
    }
    text = json.dumps(summary, indent=2)
    print(text)
    if cfg["out"]:
        with open(cfg["out"], "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0 if summary["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
