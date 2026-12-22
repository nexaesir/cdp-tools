# _06 Versioned skill registry on Redis — `cdp_tools_integrations_06_skill_registry.md`

> **Context introduction (read first).** This is prompt **_06 of 7**, executed in strict numerical order (_01 → _07): requires _05 PASS (shared learning compounds only behind gates). **Altered in `cdp_tools` in this phase:** Redis skills: data + readers in src/snapshot + src/session; goto consults registry. **Explicitly untouched in this phase:** codegen, policy, gates beyond reading them. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _06 of 7 (implement SIXTH, only after _05 PASS; shared learning compounds only behind _05 gates). Build the versioned skill registry borrowed with attribution from browser-harness small focused skill files, contribution paths, and per-host autoload of at most 10 skills per goto, adapted to measured compounding: skills:{origin}:{mechanic} HASH entries with sha256, source, verifies, hits, fails, and updated_at; skills:hits TimeSeries hit-rate; skills:events STREAM plus PUBLISH fan-out so one discovery wakes N subscribers; goto consults the registry before inventing an approach; the single-layer rule keeps helpers and tools sharing src/snapshot plus src/session with no second CDP implementation. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior knowledge-systems engineer fluent in Redis data modelling, skill lifecycle, and fleet learning where one discovery becomes every peer fix.

## Goal
Produce compounding memory with proof instead of folklore. Acceptance: second miss on same origin plus role serves cached skill with counter plus one, fan-out reaches at least one measured subscriber, stale sha re-verifies before serving, suite green.
Model it on: The live cdp-fleet-mcp tree (src/client/RawCdpClient.ts, src/client/helpers.ts, src/server.ts with its exactly-90 registry assert, scripts/fixture-server.mjs, scripts/verify-all.mjs) and the audited roadmap ~/cdp_tools/INTEGRATION_ARCHITECTURE_BEYOND_90.md including its 2026-10-15 Redis-plus-workers audit appendix.

## Constraints
**Permitted:**
- TypeScript strict mode, target ES2022, module NodeNext
- puppeteer-core as CDP transport only, devtools-protocol types, MCP SDK stdio, zod schemas
- Page.createIsolatedWorld, Runtime.addBinding, addScriptToEvaluateOnNewDocument, Target.setAutoAttach flatten true
- the existing ioredis RedisLike handle confined to established namespaces only
- explicit verification commands whose exit codes are read
**Forbidden:**
- no `any` and no `@ts-ignore`; use unknown plus narrowing or an exact protocol type
- no invented CDP method names — after phase _01 every method resolves against the generated protocol map
- no swallowed exceptions: a failed CDP call surfaces a typed CdpError, never a silent default
- no self-certification: never write tested, verified, or works without the exact command and its exit code adjacent
- never modify Agent_cdp_next.txt or cdp_tool_snippets.mjs (read-only inputs); never renumber the 90-tool id sequence
- no outbound network calls beyond the browser under test and the declared package registry
- never present `node --check` as a runtime test — label it PARSE GATE (SYNTAX ONLY)
- upstream ideas are described only as borrowed with attribution; no synonym verb for taking ideas appears in any prompt text or comment

## Specification
1. **schema** — HASH per skill with sha256, source skill file reference, verifies, hits, fails, updated_at; HSET plus HGETALL round-trip verified on every write
2. **events** — XADD skills:events on discover, verify, hit, miss; PUBLISH skills:{origin} fan-out with local-subscriber receipt proof reusing the t43 measure-how-many-arrived pattern; XLEN and XRANGE read-back in reports
3. **hit-rate** — TS.ADD skills:hits with ZSET fallback reusing the t45 degradation honesty; the breaker consults the window before auto-preferring a skill
4. **Redis all five shapes** — HASH registry, STREAM events and proposals, PUBLISH fan-out, SET NX PX single-writer update lease, TimeSeries or ZSET hit-rate; no primitive invented and no namespace outside skills plus the existing selectors, sso, lease, snap, proto, audit, verify families
5. **workers** — goto-time consult resolves in an isolated world; t58 grammar compile runs worker-side; skill-doc parsing runs in a t84 worker and never as a main-thread walk; t85 yields between registry lookups
6. **single layer** — readers import from src/snapshot plus src/session only; a parse-gate check rejects any second CDP helper copy

## Interaction Logic
miss

verifying

committed

hit

fanned-out

stale

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- registry readers in src/snapshot and src/session
- Redis skills: namespaces as data
- scripts/phase-06.log plus scripts/phase-06.jsonl
Briefly explain:
- how one agent self-heal becomes the fleet fix with subscriber receipts
- why sha pinning plus re-verification beats trust-on-read caches
- how hit-rate windows stop a once-good skill from serving forever

## Capability Requirements
Requirements on the target environment (verify before dispatch):
- `code_execution` — the target must run what it writes and act on the result.
- `tool_use` — the target must invoke external tools or functions.
- `structured_output` — the target must emit machine-parseable output (JSON, tables, schemas).
- `reasoning` — the target must carry out multi-step deduction and expose the steps.
- `iterative_refinement` — the target must revise its own output against a stated bar.
- `long_context` — the target must hold a large body of input at once.


---

## Build report (engine-measured, not asserted)

- engine: prompt-forge v1.0.0 (`PromptForge.batch`, save=true)
- tier: L — code is the deliverable, or >= 11 independent acceptance axes
- archetype: A (engineering); slot order: role, goal, constraints, specification, register, output_request
- gate verdict: PASS (no high-severity findings); gaps: []; warnings: 1
- ready_to_dispatch: True
- literal metrics: 18 specifying literals; chars=6404, words=934, values=18, technologies=12, negations=26, explicit_limits=3
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-06-skill-registry.md` (byte-identical to the prompt above)
