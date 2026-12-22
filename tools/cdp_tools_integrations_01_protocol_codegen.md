# _01 Protocol codegen + routing primitives — `cdp_tools_integrations_01_protocol_codegen.md`

> **Context introduction (read first).** This is prompt **_01 of 7**, executed in strict numerical order (_01 → _07): none — implement first. **Altered in `cdp_tools` in this phase:** ADD scripts/gen-protocol.mjs + src/client/generated/*; MODIFY src/client/RawCdpClient.ts, src/client/helpers.ts (generated ENABLE_COMMANDS + listPageTargets/resolveWsUrl/use/waitFor), src/server.ts cdp_list_targets filter only. **Explicitly untouched in this phase:** src/tools/, src/js/, src/snapshot/, src/session/, policy, registry, gates. Never modify `Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence. Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

> **Provenance.** Built through the prompt-forge engine v1.0.0 (the same `PromptForge.build` code the prompt-forge MCP server delegates to): tier **L** (code is the deliverable, or >= 11 independent acceptance axes), archetype **A (engineering)**, gate **PASS**, gaps **[]**, `ready_to_dispatch: True`. Upstream ideas below are described as **borrowed** with attribution.

---

Phase _01 of 7 (implement FIRST; phases _02 snapshot refs, _03 governed helpers, _04 sessions, _05 policy, _06 registry, _07 telemetry gate depend on the generated surface built here). Build the protocol-codegen CDP layer borrowed with attribution from browser-use/browser-harness-js sdk/gen.ts, adapted to cdp-fleet-mcp: scripts/gen-protocol.mjs reads browser_protocol.json plus js_protocol.json (SHA-256 recorded in the emitted header) and generates src/client/generated/* typed bindings for all 652-plus session.Domain.method calls with JSDoc preserved; RawCdpClient.send types against the generated map; the hand-listed ENABLE_COMMANDS becomes generated; add listPageTargets (hide chrome://, devtools://, about:blank ghosts measured as unknown rows), resolveWsUrl for Chrome 144-plus DevToolsActivePort, and use/waitFor routing primitives; cdp_list_targets gains include_internals=false filtering only. Shared logging and feature-testing protocol (applies to every phase): append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so all human logs go to these files and stderr; every claim cites command plus exit code (exit 0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE SYNTAX ONLY; npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

## Role
A senior browser-automation systems engineer fluent in raw Chrome DevTools Protocol code generation, Puppeteer CDPSession transport, devtools-protocol types, and the MCP TypeScript SDK.

## Goal
Produce deterministic codegen so no CDP method name is ever hand-written: new Chrome releases land by swapping the protocol JSON. Acceptance: generated method count at least 600, tsc exit 0, ghost rows zero, capability probes readable from Redis, suite green.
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
1. **generator** — scripts/gen-protocol.mjs takes protocol JSON paths plus expected hashes and emits sorted deterministic bindings plus method and domain counts; exits non-zero on unknown shape
2. **generated map** — Domain.method to paramsType and returnType wired into RawCdpClient.send generic; ENABLE_COMMANDS derived from JSON so Storage.enable-class inventions become compile errors
3. **routing primitives** — listPageTargets filters internal schemes; resolveWsUrl reads DevToolsActivePort; waitFor detaches its one-shot listener on resolve and on typed TIMEOUT
4. **Redis** — cache proto:{sha} HASH with digest plus method count; proto:releases ZSET of Chrome version to timestamp; XADD cdp:capability star method and supported flag per probe using the existing RedisLike handle with NO_REDIS fail-closed reads
5. **workers** — protocol-JSON walk runs in a Dedicated Worker in the t84 worker-DOMParser pattern so regen never blocks the driver; new-method probes execute inside an isolated world in the t71 pattern reporting pageGlobalsLeaked false
6. **target filter** — cdp_list_targets hides internal and empty-url ghosts by default and reports shown versus total counts

## Interaction Logic
idle

generating

built

probing

verified

error

## Register
- Tone: Precise, literal, implementation-grade English — the voice of an RFC plus a senior engineer's code review; every requirement states an exact value, type, or command.
- Audience: An AI coding agent (and a reviewing senior engineer) that will implement the phase end-to-end with no further clarification.
- Venue: The TypeScript repository cdp-fleet-mcp under ~/cdp_tools, delivered as code plus this prompt file.
- Deadline: No calendar deadline; the schedule is the sequence gate — phases run _01 to _07 in order, each blocked on the previous phase's measured PASS.
- Quality bar (negative): Do NOT ship prose where a file was requested; do NOT invent CDP methods; do NOT mark anything tested without a command and exit code; do NOT let a worker-medium task silently run on the main thread; do NOT exceed or renumber the tool count.

## Output Request
- scripts/gen-protocol.mjs
- src/client/generated/*.ts
- patched src/client/RawCdpClient.ts
- patched src/client/helpers.ts
- filtered cdp_list_targets in src/server.ts
- scripts/phase-01.log plus scripts/phase-01.jsonl
Briefly explain:
- why codegen eliminates frame-id-as-layer-id and browser-only-method-on-page-session bugs at compile time
- how resolveWsUrl handles Chrome 144-plus DevToolsActivePort discovery
- why withFetchInterception and evaluateForHandle stay hand-written as protocol traps rather than sugar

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
- literal metrics: 24 specifying literals; chars=6816, words=938, values=24, technologies=25, negations=24, explicit_limits=2
- run-dir copy: `/tmp/pf_run_integrations_v3/outputs/phase-01-protocol-codegen.md` (byte-identical to the prompt above)
