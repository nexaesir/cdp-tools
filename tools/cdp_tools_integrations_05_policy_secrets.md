# _05 Policy, capabilities, secrets — `cdp_tools_integrations_05_policy_secrets.md`

> **Context introduction (read first).** This is prompt **_05 of 7**, executed in strict numerical order (_01 → _07): requires _04 PASS (gates enforce on leases). **Altered in `cdp_tools` in this phase:** ADD policy.json + src/policy/*; ADDITIVE dispatch hooks only. **Explicitly untouched in this phase:** codegen, snapshot, sessions, registry, gates beyond hooking. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _05 of 7 (implement FIFTH, only after _04 PASS; gates enforce on _04 leases). Build secrets plus capability gates borrowed with attribution from playwright-mcp caps, allowed and blocked origins, secrets redaction, image responses, output-dir quotas, console levels, and viewport sizing, adapted to fail-closed: policy.json plus src/policy/ with per-origin allow and block (blocklist evaluated before allowlist with redirects re-checked), per-capability enable mapping vision to t31 and t70, pdf to the t52 print-media factory, devtools to t32, t33, t64, dotenv secrets redaction in both text and structuredContent channels, image-responses allow, omit, only modes, output-dir plus max-size eviction, and console-level filtering; every outbound send stays propose-only until quorum; live-view URLs hidden by default. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior platform-security engineer fluent in CDP policy enforcement, secret handling, and capability gating.

## Goal
Produce enterprise-deployable automation that refuses rather than leaks. Acceptance: blocked origin denied with typed reason, secret redacted in both channels, over-quota file evicts oldest-first, breaker trips on injected error burst, suite green.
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
1. **policy** — deny-by-default file with symmetric allow and block semantics plus redirect re-check; per-capability tool allowlist; viewport and user-agent overrides logged
2. **secrets** — dotenv map replaces matches with bracketed REDACTED name tokens in text plus structuredContent carrying the same payload; audit trail keeps digests only
3. **outputs** — output directory with max-size eviction oldest-first and counted like the bounded replay ring; console-level filtering inclusive of severity
4. **Redis** — per-origin token bucket reusing t53; circuit breaker TS.ADD and TS.RANGE with ZSET fallback reusing t45 with the tuned threshold in config and never magic; audit:policy STREAM with XADD and XLEN read-back appending every allow and deny with digest; breaker pauses promotions on breach
5. **workers** — enforcement pre-check inside an isolated world with pageGlobalsLeaked false measured; t27 redaction overlay clip-union computed worker-side with a risk score before sharing; bodies hashed in a t87 SubtleCrypto worker with SHA-256 and HMAC verified against expected hex where known so only digests enter transcripts and streams
6. **dispatch hook** — policy evaluated pre-send as an additive hook with no tool-signature changes; denial returns a typed INVALID_ARGS or policy code with reason, never a silent skip

## Interaction Logic
unclassified

classified

redacted

audited

dispatched

held

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- policy.json
- src/policy/*.ts
- additive dispatch hooks
- scripts/phase-05.log plus scripts/phase-05.jsonl
Briefly explain:
- why fail-closed beats convenience-disclaimer postures for credential safety
- how image omit modes save tokens without losing evidence digests
- how the breaker window makes rate limits tunable and defensible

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
- gate verdict: PASS (no high-severity findings); gaps: []; warnings: 2
- ready_to_dispatch: True
- literal metrics: 19 specifying literals; chars=6623, words=953, values=19, technologies=11, negations=28, explicit_limits=1
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-05-policy-secrets.md` (byte-identical to the prompt above)
