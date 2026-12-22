# _02 Snapshot-first deterministic refs — `cdp_tools_integrations_02_snapshot_refs.md`

> **Context introduction (read first).** This is prompt **_02 of 7**, executed in strict numerical order (_01 → _07): requires _01 PASS (generated bindings + cdp:capability probes). **Altered in `cdp_tools` in this phase:** ADD src/snapshot/* + src/js/snapshot-*.mjs; MODIFY t58 in src/tools/family51_70.ts only. **Explicitly untouched in this phase:** codegen, sessions, policy, registry, gates. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _02 of 7 (implement SECOND, only after _01 PASS; reads method support from the cdp:capability stream, never hand-written names). Build the snapshot-first deterministic action grammar borrowed with attribution from microsoft/playwright-mcp stable refs, boxes, find, and numbered network and console tools, adapted to raw CDPSession with zero Playwright dependency: src/snapshot/ captures accessibility snapshots to stable refs (ref equals backendDOMNodeId resolved by DOM.resolveNode, never a CSS string), viewport-relative boxes from DOM.getBoxModel content-quad centres, findSnapshot text-or-regex with ancestor-path context, numbered network request ledger with on-demand bodies, and level-filtered console messages, all memoised by the t34 DOMSnapshot hash so re-extraction happens only on hash change; extend t58 to emit role-name-ref-box rows into the Redis HASH with TTL and hit counter. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior CDP engineer fluent in Accessibility, DOM and DOMSnapshot, Runtime, Network, Console, and token-efficient agent UX where refs replace screenshots.

## Goal
Produce deterministic ref clicks that beat CSS-selector single-shot flakes (the measured button FAIL becomes a ref PASS path). Acceptance: capture returns refs with validated boxes, find avoids full-tree dumps, hash-unchanged recapture serves cache, HASH hit counter increments, suite green.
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
1. **capture** — filter the AX tree before printing thousands of nodes; validate boxes as viewport pixels with scroll-first signal on negative or oversized geometry; mode none skips capture as a token saver
2. **find** — case-insensitive substring or slash-delimited regex with flags; returns matching node plus ancestor path like search snippets
3. **network and console** — Network.enable ledger with numbers plus getResponseBody on demand; console levels error, warning, info, debug each inclusive of more severe levels
4. **Redis** — selectors:{origin}:{role} HASH plus EXPIRE TTL plus HINCRBY hits extending t44; snap:{hash} SET cache; snap:changes STREAM with XLEN read-back; snap:invalidate PUBLISH with measured subscriber count reusing the t43 pattern
5. **workers** — find and parse run worker-side in the t84 DOMParser pattern; ref resolution fans out over parallel isolated worlds in the t78 pattern with distinct contextToken proof; t85 scheduler yields between passes; never a main-thread walk of up to 19000 nodes
6. **t58 extension** — grammar compiler emits role, name, ref, box rows and persists with write_back verification read-back per the existing t44 and t58 contract

## Interaction Logic
stale

capturing

cached

finding

acting

verifying

error

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- src/snapshot/*.ts
- extended t58 in src/tools/family51_70.ts
- src/js/snapshot-*.mjs assets
- scripts/phase-02.log plus scripts/phase-02.jsonl
Briefly explain:
- why stable refs beat CSS selectors on RSC pages that swap documents
- how hash-gating collapses redundant re-parsing to near zero
- how boxes plus activeElement read-back prove a click landed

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
- literal metrics: 19 specifying literals; chars=6667, words=961, values=19, technologies=13, negations=25, explicit_limits=2
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-02-snapshot-refs.md` (byte-identical to the prompt above)
