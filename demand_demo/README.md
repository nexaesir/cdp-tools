# `~/cdp_tools/demand_demo/` — encoded, efficacy-tested tool demos

**Writer:** the cdp_tools-level demand encoder
(`~/cdp_tools/demand_encoder/demand_encoder.py`) and nothing else.
**Input:** `~/cdp_tools/demand/` (see its README for the opportunity contract).

Each subdirectory of `tools/` is one *combined cdp-tool*: a composition of
existing `~/cdp_tools` capabilities, synthesized from one or more demand
opportunities and **tested for efficacy before it is stored here**. A demo
that was not measured does not land in this directory — an untested artifact
would be indistinguishable from a working one.

## Layout

```
demand_demo/
├── README.md               # this contract
└── tools/
    └── <demo_id>/          # demo_id = dmo_<12-hex> of the source opportunity ids
        ├── tool.py         # the encoded combined tool (runnable, stdlib-first)
        ├── spec.json       # machine contract: composed tools, args, entrypoint
        ├── test_report.json# MEASURED results — every check, its verdict, its evidence
        └── DEMO.md         # human summary: problem, composition, how to run, result
```

## `spec.json` (schema_version 1.0)

| Field | Meaning |
|---|---|
| `demo_id` | `dmo_<12-hex>` |
| `schema_version` | `"1.0"` |
| `created_at` | ISO-8601 UTC |
| `opportunities` | source `opp_*` ids (≥1) |
| `name` | kebab-case tool name |
| `description` | one paragraph: what it automates |
| `composed_tools` | cdp-fleet tool names, in execution order |
| `entrypoint` | `{"file": "tool.py", "function": "run"}` |
| `inputs` | argument schema (JSON-Schema subset) |
| `outputs` | result schema |

## `test_report.json` — the honesty contract

Every check carries a verdict from exactly this set:

| Verdict | Meaning |
|---|---|
| `PASS` | the check ran and its assertion held — evidence attached |
| `FAIL` | the check ran and its assertion did not hold |
| `NOT RUN` | the check could not run (e.g. Chrome harness unreachable) — **never reported as PASS** |

Checks performed, in order: (1) `python3 -m py_compile tool.py`; (2) spec
conformance — every name in `composed_tools` exists in the cdp-fleet catalog;
(3) offline determinism — `run(dry_run=True)` is byte-identical across two
invocations; (4) live harness probe — only when `CDP_BROWSER_URL` answers;
otherwise `NOT RUN` with the reason. `demo_status` is `DEMONSTRATED` only if
checks 1–3 PASS **and** check 4 is PASS; `NOT RUN` on 4 caps the status at
`OFFLINE_VALIDATED` and the DEMO.md says so in its first paragraph.

## Lifecycle

```
demand/opportunities/opp_X (captured)
   -> encoder composes + writes tools/<demo_id>/
   -> encoder measures (test_report.json)
   -> DEMO.md written from the MEASURED report, never from intent
   -> demand/opportunities/opp_X.status := demoed | rejected
```
