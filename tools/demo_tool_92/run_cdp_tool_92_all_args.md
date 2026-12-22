# Artifact: run_cdp_tool_92_all_args.py

## What this artifact is
Full all-args live demo implementation of cdp-fleet-mcp tool 92 (`cdp_92_indexeddb_dump`, IndexedDB.dump). Python 3.14 stdlib script that drives the real tool through the suite's focused diagnostic (`scripts/inspect-tool.mjs`) against the live Chrome DevTools endpoint at http://127.0.0.1:9222 and the fixture origin at http://127.0.0.1:8781. No mock, no fixture replay: every run is a live browser execution.

It implements every tool-92 schema option — origin, mode, database, store, index, limit, include_indexes, include_counts, keys_only, direction, start_key, end_key, lower_open, upper_open, max_value_bytes, timeout_ms, ttl_seconds — plus a `--target-url` CLI sweep mode that routes external-origin dumps through `probe_target.mjs`. Includes a verbose logger with progress bar, an independent Python-side verdict (PASS/FAIL), evidence JSON + Markdown summary artifact persistence, an embedded optional live benchmark (`--benchmark`), and three fully implemented but inert alternative configurations (`--config worker-index|cdp-range|cdp-schema`) per Script structure.txt.

## How it was produced
- Authored by the cdp-fleet agent per Script structure.txt (verbose narrative introduction / dependency imports + global definitions / CONFIGURATION_KEY with all config concentrated / three alternative configurations at the end / optional embedded live benchmark).
- Pool run: `run_20261103_tool92` (task: cdp_92_indexeddb_dump completion).
- Source artifact: `/home/felipe_arroyo/cdp_artifacts/run_20261103_tool92/run_cdp_tool_92_all_args.py` (656 lines).
- Production verification:
  - Live-tested against the fixture origin (http://127.0.0.1:8781), default config: verdict PASS.
  - ruff clean.
  - Attempted against ucla.com via --target-url sweep mode: blocked — no outbound internet; the run produced a real opaque-origin EVAL_REJECTED result rather than a hardcoded pass.
- Supersedes `run_cdp_tool_92.py` as the complete all-args implementation.

## Why it matters to cdp_tools
- Explicit `target_project: cdp_tools` tag in ARTIFACT_INDEX.json.
- Systemwide new-tool design: the canonical live demo for tool 92, the fleet's IndexedDB dump operation (IndexedDB has no network representation, no DOM enumeration — tool 92 is the only inspectable surface).
- Regression evidence: content-addressed evidenceHash (SHA-256 of canonical payload) published to Redis lets a later run compare byte-for-byte and reproduce the exact command.
- Three commercial use values documented in-file: offline-first application forensics, privacy/consent QA (storage footprint per consent banner/analytics tag), migration verification (store set, key paths, index metadata, record counts before/after a schema upgrade).

## Suggested use
- Run as the reference demo for cdp_92_indexeddb_dump: `python3 run_cdp_tool_92_all_args.py` (fixture, default config).
- Run the embedded live benchmark: `python3 run_cdp_tool_92_all_args.py --benchmark`.
- Elect an alternative configuration: `python3 run_cdp_tool_92_all_args.py --config worker-index` (or `cdp-range`, `cdp-schema`).
- Sweep an external origin: `python3 run_cdp_tool_92_all_args.py --target-url https://ucla.com` (routes through probe_target.mjs; requires outbound internet).
- Reproduce any past run byte-for-byte using the recorded evidenceHash and args.

## Routing record
- Copied (never moved) from pool to `/home/felipe_arroyo/cdp_tools/demo_tool_92/run_cdp_tool_92_all_args.py`.
- Pool source retained unchanged; nothing deleted, moved, or overwritten.
- Route logged in `/home/felipe_arroyo/cdp_artifacts/ROUTED.json`.
