# _07 Telemetry release gate + canary — `cdp_tools_integrations_07_telemetry_gate.md`

> **Context introduction (read first).** This is prompt **_07 of 7**, executed in strict numerical order (_01 → _07): requires _06 PASS; gates _01–_06, builds nothing new except the gate. **Altered in `cdp_tools` in this phase:** EXTEND scripts/verify-skills.mjs + scripts/live-readonly-observer.mjs; ADDITIVE CI only. **Explicitly untouched in this phase:** no tool, snapshot, session, policy, or registry behaviour changes. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _07 of 7 (implement LAST, only after _06 PASS; gates everything from _01 codegen through _06 registry and builds nothing new except the gate). Build the telemetry release gate borrowed with attribution from upstream project velocity at 760 commits and 353 pull requests gated by evidence, adapted to the measured trio: extend scripts/verify-skills.mjs so every skill and promotion shows screencast frames acked in the t31 pattern with frame count, effective fps, max and p95 intervals, CPU self-time by function in the t33 pattern, ledger digest change in the t30 pattern with captured count plus bytes plus 64-hex sha256, and snapshot-hash delta in the t34 pattern; green self-report without all four signals is FAIL; scripts/live-readonly-observer.mjs becomes the pre-deploy canary on Next.js-class targets; verdicts are exactly one of RETURN_TO_ENCODER, DEPLOY, REVERT with reasons plus policy. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior release and QC engineer fluent in CDP telemetry including Page screencast, Profiler, Network ledger, DOMSnapshot hashing, Tracing, and fail-closed rollout with reasoned verdicts.

## Goal
Prove faster instead of claiming faster. Acceptance: a purposely-broken skill FAILs naming its missing signal, a healthy skill shows all four signals, the breaker pauses promotion on an injected burst, and the full suite of build plus parse-gate plus verify plus verify-skills exits 0.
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
1. **assertions** — per skill require frameCount at least 1, totalSamples above 0, 64-hex ledgerDigest, 64-hex hashBefore and hashAfter; report slowest frame, top hot function, and byte count beside every PASS and FAIL
2. **SLO streams** — XADD verify:evidence star skill, pass, frames, samples, digest with XLEN and XRANGE read-back reusing the t57 proof pattern; errors:{domain} plus sla TimeSeries reusing t64 and t45 with ZSET fallback; breaker pauses promotion on breach
3. **Redis** — STREAM evidence, TimeSeries or ZSET SLOs, PUBLISH verdict fan-out with subscriber count, SET NX PX single gate-run lease so two CI jobs never double-promote
4. **workers** — evidence collected concurrently with parallel-world analyzers in the t78 pattern carrying distinct contextToken proof plus the t79 autoscaled pool with busy-time measured and terminated after; screencast, CPU, and ledger collected off the critical path via t85 yields; t72 heartbeat proves long gates are not throttled
5. **canary** — observer runs read-only and secret-by-default with listeners disposed per call and connection dropped at end, writing its live-readonly-observer.json record
6. **verdict** — exactly one of RETURN_TO_ENCODER, DEPLOY, REVERT with accumulated reasons and policy; tester failure short-circuits before simulation in the non-negotiable encode, test, simulate, decide, apply order

## Interaction Logic
candidate

evidence

slo-check

verdict

applied

returned

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- extended scripts/verify-skills.mjs
- canary record wiring
- additive CI configuration
- scripts/phase-07.log plus scripts/phase-07.jsonl
- final program report with per-phase gates, suite exits, digests, counts
Briefly explain:
- how velocity plus predicates beats velocity alone
- what the canary catches that fixture tests cannot on real Next.js pages
- why predicate-before-duty ordering is non-negotiable in rollout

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
- literal metrics: 25 specifying literals; chars=6945, words=1015, values=25, technologies=14, negations=25, explicit_limits=4
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-07-telemetry-gate.md` (byte-identical to the prompt above)
