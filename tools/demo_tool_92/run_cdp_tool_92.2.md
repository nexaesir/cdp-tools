# run_cdp_tool_92.2.py — routed from cdp artifact pool (run_20261103_tool92)

## What it is
Versioned copy of `run_cdp_tool_92.py` — full-featured deterministic live demo for
cdp-fleet-mcp tool 92 (`cdp_92_indexeddb_dump`, the fleet's "IndexedDB.dump"
operation). Python 3.14 stdlib drives the real tool through
`scripts/inspect-tool.mjs` against the live Chrome DevTools endpoint at
http://127.0.0.1:9222 and the fixture origin at http://127.0.0.1:8781 — no mock,
no fixture replay, live browser execution on every run — then issues an
independent Python-side verdict over the tool's own returned data (database /
store / record census, SHA-256 evidenceHash, worker provenance
`ranInWorker`/`inWorker`, counts-vs-totalRecords consistency, key-path /
index / schema fields). On success it persists an evidence JSON, a Markdown
summary, and a timestamped verbose log under `run_cdp_tool_92_outputs/`.

## How it was produced
Authored by the cdp-fleet agent per `Script structure.txt` (verbose introduction /
imports + logging / CONFIGURATION_KEY / three fully implemented but inert
alternative configurations / optional embedded live benchmark). Pooled from run
`run_20261103_tool92` (ARTIFACT_INDEX.json; target_project: cdp_tools; created
2026-11-03T11:00:00Z). Run task: cdp_92_indexeddb_dump completion run.

## Measured verdict
**PASS** — independent verdict over the live default-config worker dump:
2 DB(s), 6 store(s), 17 rows, totalRecords=17, inWorker=True,
evidenceHash 989595c9e10e49d2b65d56a89e91226525427f83bcb856ed388e639f858b198b.
Per ARTIFACT_INDEX.json notes, verified PASS live on all four configurations
(default, worker-index, cdp-range, cdp-schema); ruff clean. Embedded live
benchmark: 5 runs, median 5755 ms (min 5558, max 6274).

## Version note
This is version `.2` because `demo_tool_92/run_cdp_tool_92.py` already exists at
this destination (529 lines, placed by an earlier curation pass with its own
explanation `run_cdp_tool_92.md`). The pool copy is 542 lines and differs from
the existing copy, so per the no-overwrite rule it is versioned rather than
overwriting. Both versions are retained; the existing copy remains the primary
demonstration and this one preserves the exact pool bytes. A byte-identical
canonical copy also exists at `/home/felipe_arroyo/cdp_tools/run_cdp_tool_92.py`.
Pool source retained at
`/home/felipe_arroyo/cdp_artifacts/run_20261103_tool92/run_cdp_tool_92.py`.

## Why it matters to cdp_tools
It is the reference live demo for tool 92 and doubles as regression evidence:
every output is bound to a content hash and to the exact command that produced
it, so a later run can prove (or disprove) the same observation byte-for-byte.
The CONFIGURATION_KEY structure with three inert alternative configurations also
makes it the template for later `run_cdp_tool_<N>.py` demos.

Commercial-use value (from the script header):
1. Offline-first application forensics — enumerate what a PWA/Electron app
   actually stored, including stores the UI never shows.
2. Privacy / consent QA — measure the concrete storage footprint per origin with
   an archivable hash.
3. Migration verification — prove store set / key paths / index metadata /
   record counts across an IndexedDB schema upgrade.

## Suggested use
`python3 demo_tool_92/run_cdp_tool_92.2.py` against a live fleet Chrome (9222)
plus fixture (8781) to re-verify tool 92. Use `--config worker-index |
cdp-range | cdp-schema` for the alternative runs, or `--benchmark` for the
embedded live benchmark (median ~5.755 s per dump, see the routed benchmark
record). Copy this structure as `run_cdp_tool_<N>.py` when adding later tools.
