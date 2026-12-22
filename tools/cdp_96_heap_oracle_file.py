#!/usr/bin/env python3
# =============================================================================
# CDP TOOL 96 — HEAP ORACLE (FILE-BASED, NO BUDGET LIMITS)
#
# PROBLEM
#   cdp_96_heap_oracle (the cdp-fleet MCP catalog tool, family91_100.ts)
#   enforced a parse budget on heap snapshots: budget_bytes defaulted to
#   1,000,000 (1 MB) with a hard schema ceiling of 100,000,000 (100 MB), and
#   any snapshot exceeding the budget was rejected with INVALID_STATE.
#   That made heap_search unusable on real captures — the browser-use.com
#   sweep produced 33 MB headful and headless snapshots, both above the 1 MB
#   default and the headful one even above the 100 MB ceiling once on-wire
#   framing is counted. The tool could not parse its own output.
#
#   This standalone file-based replica implements the SAME heap_search
#   algorithm (flat V8 node-stream aggregation by class, substring/exact
#   selector filter, top-N by selfSize) but with NO budget limitations of any
#   kind: no default budget, no max budget ceiling, no snapshot-size
#   rejection gate. It reads V8 heap snapshot JSON files directly from disk.
#
# APPROACH
#   Parse the V8 heap snapshot JSON (snapshot.meta + flat nodes array +
#   strings table). Walk the flat node stream with stride = len(node_fields),
#   resolve each node's class name via the strings table, accumulate count +
#   selfSize per class, apply the selector filter (substring by default),
#   sort by selfSize descending, return the top N. No byte cap, no depth cap
#   on the parse, no truncation.
#
# TECH
#   Python 3 standard library only (json, sys, argparse, pathlib, collections).
#   Reads .snapshot JSON files produced by cdp_18_heap_snapshot_sampling or
#   any V8 HeapProfiler.takeHeapSnapshot dump.
#
# INPUTS
#   positional snapshot path(s), --selector, --match-mode, --limit, --json.
#
# OUTPUTS
#   Human-readable summary on stdout (or one JSON object with --json) carrying
#   per-class count/selfSize, total nodes, snapshot bytes, selector used, and
#   the fact that no budget was enforced.
#
# EXIT CODES
#   0 parsed successfully | 2 tool/protocol error (bad file, bad JSON).
# =============================================================================
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# -----------------------------------------------------------------------------
# CONFIGURATION_KEY — every default concentrated here
# -----------------------------------------------------------------------------
CONFIGURATION_KEY = {
    "selector": "",            # class name filter; empty = every class
    "match_mode": "substring",  # substring | exact
    "limit": 50,               # top N classes by selfSize
    "json": False,
    "logging": {"verbose": False},
}


# -----------------------------------------------------------------------------
# ALTERNATIVE CONFIGURATIONS (all implemented; swap into CONFIGURATION_KEY)
# -----------------------------------------------------------------------------
# A. EXHAUSTIVE CLASS DUMP — no limit, every class printed.
# ALTERNATIVE_A = {
#     "selector": "", "match_mode": "substring", "limit": 0,
#     "logging": {"verbose": True},
# }
#
# B. EXACT-MATCH CLASS PROBE — one specific class only.
# ALTERNATIVE_B = {
#     "selector": "Object", "match_mode": "exact", "limit": 5,
#     "logging": {"verbose": False},
# }
#
# C. QUIET TOP-10 — minimal output, just the ten heaviest classes.
# ALTERNATIVE_C = {
#     "selector": "", "match_mode": "substring", "limit": 10,
#     "logging": {"verbose": False},
# }


def _log(message: str) -> None:
    if CONFIGURATION_KEY["logging"]["verbose"]:
        print(f"[cdp_96_heap_oracle_file] {message}", file=sys.stderr)


class HeapOracleError(RuntimeError):
    """A parse or I/O failure the caller must see, not swallow."""


def load_snapshot(path: Path) -> dict:
    """Load and minimally validate a V8 heap snapshot JSON file."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise HeapOracleError(f"cannot read snapshot {path}: {exc}") from exc

    snapshot = data.get("snapshot") or {}
    meta = snapshot.get("meta") or {}
    node_fields = meta.get("node_fields")
    strings = data.get("strings")
    nodes = data.get("nodes")

    if not isinstance(node_fields, list) or "name" not in node_fields:
        raise HeapOracleError(
            f"{path}: snapshot.meta.node_fields missing or lacks 'name' — not a V8 heap snapshot"
        )
    if not isinstance(strings, list):
        raise HeapOracleError(f"{path}: snapshot strings table missing — not a V8 heap snapshot")
    if not isinstance(nodes, list) or len(nodes) == 0:
        raise HeapOracleError(f"{path}: snapshot nodes array missing or empty — not a V8 heap snapshot")

    return data


def aggregate_by_class(data: dict) -> Tuple[int, List[Tuple[str, int, int]], List[str]]:
    """
    Walk the flat V8 node stream and aggregate (count, selfSize) per class.

    Chrome >=153 emits a FLATTENED node stream: one number per cell, stride
    = len(meta.node_fields). Nested-array iteration silently skips every node.
    Returns (total_nodes, [(class, count, selfSize) sorted by selfSize desc], strings).
    No budget of any kind is applied — every node in the stream is visited.
    """
    snapshot = data["snapshot"]
    meta = snapshot["meta"]
    fields: List[str] = meta["node_fields"]
    strings: List[str] = data["strings"]
    nodes: List[Any] = data["nodes"]

    stride = max(1, len(fields))
    name_idx = fields.index("name")
    size_idx = fields.index("self_size") if "self_size" in fields else -1

    total_nodes = len(nodes) // stride
    by_class: Dict[str, List[int]] = {}  # class -> [count, selfSize]

    _log(f"stride={stride} name_idx={name_idx} size_idx={size_idx} total_nodes={total_nodes}")

    for i in range(0, len(nodes), stride):
        cell = nodes[i + name_idx]
        if cell is None:
            continue
        klass = strings[cell] if isinstance(cell, int) and 0 <= cell < len(strings) else str(cell)

        size = 0
        if size_idx >= 0:
            size_cell = nodes[i + size_idx]
            if isinstance(size_cell, (int, float)) and not isinstance(size_cell, bool):
                size = int(size_cell)

        row = by_class.setdefault(klass, [0, 0])
        row[0] += 1
        row[1] += size

    ranked = [
        (klass, count, self_size)
        for klass, (count, self_size) in by_class.items()
    ]
    ranked.sort(key=lambda r: r[2], reverse=True)
    return total_nodes, ranked, strings


def filter_by_selector(
    ranked: List[Tuple[str, int, int]],
    selector: str,
    match_mode: str,
    limit: int,
) -> List[Tuple[str, int, int]]:
    """Apply the class-name selector filter and top-N cap."""
    if selector:
        if match_mode == "exact":
            ranked = [r for r in ranked if r[0] == selector]
        else:
            needle = selector.lower()
            ranked = [r for r in ranked if needle in r[0].lower()]
    if limit and limit > 0:
        ranked = ranked[:limit]
    return ranked


def run(snapshot_path: Path, selector: str, match_mode: str, limit: int) -> dict:
    """Execute heap_search on one on-disk snapshot. No budget limits."""
    data = load_snapshot(snapshot_path)
    total_nodes, ranked, strings = aggregate_by_class(data)
    filtered = filter_by_selector(ranked, selector, match_mode, limit)

    snapshot_bytes = snapshot_path.stat().st_size
    return {
        "tool": "cdp_96_heap_oracle_file",
        "mode": "heap_search",
        "snapshot": str(snapshot_path),
        "snapshot_bytes": snapshot_bytes,
        "budget_enforced": False,
        "budget_bytes": None,
        "total_nodes": total_nodes,
        "classes_returned": len(filtered),
        "selector": selector or "(none — all classes)",
        "match_mode": match_mode,
        "limit": limit or "unlimited",
        "strings_table_entries": len(strings),
        "classes": [
            {"class": klass, "count": count, "self_size": self_size}
            for klass, count, self_size in filtered
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cdp_96_heap_oracle_file",
        description="Heap oracle: aggregate V8 heap snapshot by class, no budget limits.",
    )
    parser.add_argument("snapshot", nargs="+", help="V8 heap snapshot JSON file path(s)")
    parser.add_argument(
        "--selector",
        default=CONFIGURATION_KEY["selector"],
        help='Class name filter (empty = every class)',
    )
    parser.add_argument(
        "--match-mode",
        default=CONFIGURATION_KEY["match_mode"],
        choices=["substring", "exact"],
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=CONFIGURATION_KEY["limit"],
        help="Top N classes by selfSize (0 = unlimited)",
    )
    parser.add_argument("--json", action="store_true", default=CONFIGURATION_KEY["json"])
    parser.add_argument("--verbose", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    CONFIGURATION_KEY["logging"]["verbose"] = bool(args.verbose)
    CONFIGURATION_KEY["json"] = bool(args.json)

    results = []
    for snap_str in args.snapshot:
        path = Path(snap_str)
        try:
            result = run(
                snapshot_path=path,
                selector=args.selector,
                match_mode=args.match_mode,
                limit=args.limit,
            )
        except HeapOracleError as exc:
            print(f"cdp_96_heap_oracle_file: {exc}", file=sys.stderr)
            return 2
        results.append(result)

    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))
    else:
        for result in results:
            print(f"snapshot : {result['snapshot']}")
            print(f"bytes    : {result['snapshot_bytes']:,}  (no budget enforced)")
            print(f"nodes    : {result['total_nodes']:,}")
            print(f"selector : {result['selector']}  [{result['match_mode']}]")
            print(f"limit    : {result['limit']}")
            print("classes  :")
            if result["classes"]:
                for row in result["classes"]:
                    print(
                        f"  {row['class']:<40} count={row['count']:>8,}  selfSize={row['self_size']:>12,}"
                    )
            else:
                print("  (none matched)")
            print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
