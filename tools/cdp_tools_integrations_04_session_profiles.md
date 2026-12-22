# _04 Sessions, profiles, leases, SSO — `cdp_tools_integrations_04_session_profiles.md`

> **Context introduction (read first).** This is prompt **_04 of 7**, executed in strict numerical order (_01 → _07): requires _03 PASS (login flows arrive as verified skills). **Altered in `cdp_tools` in this phase:** ADD src/session/*; REUSE t51/t42/t53/t10/t21 with no signature breaks. **Explicitly untouched in this phase:** codegen, snapshot core, policy, registry, gates. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _04 of 7 (implement FOURTH, only after _03 PASS; login and cookie flows arrive as _03-verified skills). Build the session and profile manager borrowed with attribution from playwright-mcp profiles (persistent per-workspace, isolated memory-only, storage-state import, init-page and init-script hooks, extension mode, idle-timeout, shared context), adapted to raw CDP plus the existing SSO relay: src/session/ with persistent profiles/{workspaceHash}/, ephemeral isolated contexts, storage-state in and out, init-page.ts and init-script.js via the t21 addScriptToEvaluateOnNewDocument hook path, extension-mode read-only observer preset of tools t03, t05, t11, t12, t30 through t35, t39, t70, leaseTarget with TTL plus idle reaper plus shared-context flag semantics, with zero Playwright dependency. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior identity and session engineer fluent in Storage, Network cookies, Target leases, addScriptToEvaluateOnNewDocument hooks, and credential hygiene.

## Goal
Produce one session API covering personal, parallel, and burst use: one login serves N workers. Acceptance: one fixture login relays to two workers, lease contention grants exactly one winner, idle targets reap, rotation stream non-empty, suite green.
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
1. **profiles** — persistent versus ephemeral contexts with workspace-hash isolation; storage-state file import and export; init hooks run before page scripts and are removable
2. **leases** — lease:target:{id} SET NX PX plus PTTL read-back with auto-expire on worker death and watchdog Target.closeTarget returning the slot in the fail-closed t10 pattern
3. **SSO relay** — one login exports to sso:{key} TTL packet and idle workers adopt only with an explicit adopt flag; every rotation audited
4. **Redis** — sso:{key} SET EX plus TTL read-back reusing t51; lease keys NX PX plus PTTL reusing t42; login token bucket GET, INCRBY, EXPIRE reusing t53; sso:rotations STREAM with XADD, XLEN, XRANGE
5. **workers** — SharedWorker cross-tab bus in the t74 versioned pub-sub pattern with missed-message detection carries the cookie-sync heartbeat; Dedicated Worker long-poll in the t72 pattern with counted beats keeps SSO warm without foreground timers; rotation events route main-to-worker over the t86 relay bridge with both bindingCalled events read; the t53 governor sheds load before proxy reputation burns
6. **observer** — extension-mode attach by explicit targetId with a read-only tool allowlist and secret-by-default outputs where cookie values never enter transcripts

## Interaction Logic
anonymous

authenticated

relayed

leased

idled

rotated

error

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- src/session/*.ts
- observer preset wiring
- scripts/phase-04.log plus scripts/phase-04.jsonl
Briefly explain:
- how TTL leases map cloud browser-hour billing to self-healing capacity
- why one-way relay is the default and adoption needs an explicit flag
- why agents must never log out or clear shared-profile cookies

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
- literal metrics: 18 specifying literals; chars=6584, words=952, values=18, technologies=12, negations=25, explicit_limits=2
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-04-session-profiles.md` (byte-identical to the prompt above)
