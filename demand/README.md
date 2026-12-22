# `~/cdp_tools/demand/` — demand-scout drop zone

**Writer:** marketing-suite `demand_scout` agents (`agents/demand_scout.py`,
launched via `marketing_suite/demand/launch.py`).
**Reader:** the cdp_tools-level demand encoder
(`~/cdp_tools/demand_encoder/demand_encoder.py`), which consumes this
directory, encodes a combined cdp-tool, tests it for efficacy, and stores the
demonstrated result under `~/cdp_tools/demand_demo/`.

This directory is the hand-off boundary between the two tiers: marketing
agents *find* automation problems that `~/cdp_tools` can solve (in isolation or
in combination); the encoder *builds and proves* the tool.

## Layout

```
demand/
├── README.md               # this contract
├── search_log.jsonl        # append-only search ledger (dedupe source, shared fleet-wide)
├── opportunities/          # one JSON per identified automation problem
│   └── opp_<id12>.json
└── raw/                    # harvested evidence, one dir per opportunity id
    └── opp_<id12>/
        ├── harvest_<n>.json      # cdp_harvest_api_payloads / forensic mirror output
        ├── axtree_<n>.json       # cdp_accessibility_tree output
        ├── page_<n>.pdf          # cdp_print_pdf deterministic capture (when taken)
        └── search_<n>.json       # raw search response for the query that found it
```

## Opportunity schema (`opportunities/opp_*.json`, schema_version 1.0)

| Field | Type | Meaning |
|---|---|---|
| `id` | `opp_<12-hex>` | sha256 of the canonical source URL; stable across scouts |
| `schema_version` | `"1.0"` | contract version |
| `status` | `captured \| encoded \| demoed \| rejected` | lifecycle; scout writes `captured`, encoder advances it |
| `created_at` | ISO-8601 UTC | capture time |
| `created_by` | `demand_scout:<agent_id>` | which scout found it |
| `title` | string | one-line problem name |
| `problem_statement` | string | the automation problem, in the asker's terms where possible |
| `source.urls` | string[] | every URL this opportunity rests on (normalized) |
| `source.search_queries` | string[] | the queries that found it (also present in search_log) |
| `source.kind` | `discussion_board \| article \| publication \| docs \| other` | surface class |
| `evidence.artifacts` | string[] | paths relative to `demand/`, must exist |
| `evidence.quotes` | string[] | verbatim excerpts (no paraphrase presented as quote) |
| `cdp_tools_candidate` | string[] | cdp-fleet tool names the scout believes compose to solve it |
| `proposed_combined_workflow` | string | ordered steps of the proposed composition |
| `confidence` | 0.0–1.0 | scout's triage confidence; encoder treats < 0.5 as `rejected` |

**Invariants (the encoder enforces all of them, fail-closed):**

1. Every path in `evidence.artifacts` resolves under `demand/raw/` — no
   traversal, no absolute paths.
2. Every URL in `source.urls` appears in `search_log.jsonl` (the log is the
   provenance of record; an opportunity citing an unlogged URL is a defect).
3. `cdp_tools_candidate` names only tools that exist in the cdp-fleet catalog.
4. Nothing in this directory is deleted by the pipeline. Scouts append;
   `rejected` is a status, never an `rm`.

## `search_log.jsonl` — one JSON object per line

```json
{"ts":"2026-10-30T12:00:00Z","agent":"demand_scout:scout1","tool":"research_server.search",
 "query":"...","urls":["https://..."],"skipped_dupes":2,"notes":""}
```

Every search a scout issues is logged **whether or not its results were new**.
On startup each scout loads the log, normalizes every logged URL, and excludes
them from triage — the fleet never works the same URL twice. The log is
append-only; coordination is by convention (`zcoord` lease per site) and the
log's own monotonicity.

## Lifecycle

```
scout captures  ->  opportunities/opp_X.json (status: captured) + raw/opp_X/*
encoder ingests ->  status: encoded, demand_demo/tools/<demo_id>/ built
encoder proves  ->  status: demoed (with demo_id + measured test result)
                    or     rejected (with reason; file kept as evidence)
```
