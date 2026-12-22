# dmo_42dc958ff5cc — combined cdp tool

- input mode: `synthetic_fixture` (SYNTHETIC demo input — not a real captured problem)
- composed from: opp_000000000001
- generated: 2026-10-30T20:26:26+00:00 by demand_encoder/1.0.0
- overall verdict: **PASS**
- demo status: **DEMO-STRATED**

## Chain

| # | tool_id | tool |
|---|---------|------|
| 1 | 1 | `cdp_01_zero_delay_spa_execution` |
| 2 | 2 | `cdp_02_live_api_payload_harvesting` |
| 3 | 3 | `cdp_03_axtree_navigation` |

## Gates

| gate | verdict | problems |
|------|---------|----------|
| compose | PASS | — |
| offline | PASS | — |
| live | PASS | — |

## Sources

- http://synthetic.invalid/landing-qa

## Honesty

- `NOT RUN` means the gate did not execute — never treat it as PASS.
- A `DEMO-STRATED` status requires the live gate to have executed and passed.
- `OFFLINE_VALIDATED` = compose + offline gates passed; no live proof yet.
