# _03 Governed generative helpers + 17 skills — `cdp_tools_integrations_03_governed_helpers.md`

> **Context introduction (read first).** This is prompt **_03 of 7**, executed in strict numerical order (_01 → _07): requires _02 PASS (predicates locate elements by ref). **Altered in `cdp_tools` in this phase:** ADD agent-workspace/ (gitignored), skills/registry.json, src/js/skill-*.mjs (17), scripts/verify-skills.mjs. **Explicitly untouched in this phase:** codegen, snapshot core, sessions, policy, gates beyond skill cases. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _03 of 7 (implement THIRD, only after _02 PASS; predicates locate elements by _02 refs). Build the governed generative-helper pipeline borrowed with attribution from browser-harness agent-written helpers, one-mechanic-per-file pure-CDP skills, and per-host domain skills, adapted to promotion governance: agents draft helpers in gitignored agent-workspace/ only; scripts/verify-skills.mjs runs each against the fixture; t50 k-of-n quorum across sessions must agree with dissent retained; only then does the helper commit with a pinned digest. Port all 17 upstream skills (connection, cookies, cross-origin-iframes, dialogs, downloads, drag-drop, dropdowns, iframes, make-video, network, print-as-pdf, profile-sync, screenshots, scrolling, shadow-dom, tabs, uploads, viewport) as skill-<name>.mjs in pure session.Domain.method form, shortest working call first with the trap documented after; CDP-91 Tier A dom-to-refetch-to-evaluate-to-ax becomes the default resolver. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior agent-systems engineer fluent in CDP mechanics, skill design, and L1, L2, L3 governance where lower layers propose and never self-certify.

## Goal
Produce same-day adaptability with fleet memory: a helper that passes quorum once becomes shared knowledge, one that does not stays local. Acceptance: scratch helper passes fixture predicate, quorum commits with digest, HASH read-back matches, unquorumed shared write refused, suite green.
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
1. **workspace** — gitignored agent-workspace/ scratch plus skills/registry.json carrying hash, origin, role, measured predicate, and pass count; protected src/ never written by task runs
2. **skill shape** — one mechanic per file in pure CDP with a predicate header naming mechanic, domains, fixture assertion, and PASS condition
3. **promotion ladder** — propose as L1 with selfCertified false, then fixture verify, then L2 t50 quorum, then L3 commit with pinned digest; an attempt relaxing two constraints at once is rejected per the t47 rule
4. **Redis** — skill:proposal STREAM with XADD propose and XACK only after quorum plus fixture PASS extending t41 exactly-once; skill:{origin}:{mechanic} HASH extending t44 with HGETALL verifiable; verify:lease:{skill} SET NX PX plus PTTL read-back extending t42; XAUTOCLAIM reaps stalled verifications
5. **workers** — quorum runs fan out on the t79 autoscaled pool with busy-time measured and pool terminated after; verification executes inside isolated worlds in the t71 pattern with the t83 harness proving pageGlobalsVisible false; long verifications drain via the t73 ServiceWorker queue with explicit attach; cross-context asserts route over the t86 relay bridge with both bindingCalled events read
6. **resolver** — all skills resolve selectors through CDP-91 Tier A plus _02 refs; screenshots only when layout or imagery is the assertion

## Interaction Logic
missing

drafting

verifying

quorum

committed

rejected

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- agent-workspace/ plus skills/registry.json
- 17 src/js/skill-*.mjs assets
- scripts/verify-skills.mjs
- scripts/phase-03.log plus scripts/phase-03.jsonl
Briefly explain:
- how quorum with retained dissent stops fabricated helpers entering shared state
- why exactly-once XACK semantics matter for verification leases
- how isolated-world verification proves zero page-global clobber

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
- literal metrics: 21 specifying literals; chars=6961, words=988, values=21, technologies=12, negations=25, explicit_limits=3
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-03-governed-helpers.md` (byte-identical to the prompt above)
