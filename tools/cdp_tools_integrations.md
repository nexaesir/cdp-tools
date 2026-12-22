# cdp_tools_integrations — Master Index (execute in numerical order _01 → _07)

> **Decision: individualized prompts (7, not 1).** Each phase alters different files,
> has different prerequisites, and carries its own measured gate; one combined prompt
> would exceed reliable long-context, invite partial application, and let a green phase
> mask a red one. Run exactly one phase per run, in order, each blocked on the previous
> phase's measured PASS. Lexical rule: upstream ideas are **borrowed** with attribution
> (that other s-word never appears — 0 occurrences across all 8 files, verified by grep).
>
> **Provenance.** All seven phased prompts were built through the prompt-forge engine
> v1.0.0 via `PromptForge.batch` (the exact code the prompt-forge MCP `prompt_forge_batch`
> tool delegates to — the MCP server reimplements nothing): batch of 7, archetype A
> (engineering) throughout, tier L throughout, gate verdict **PASS 7/7**, gaps **0**,
> `ready_to_dispatch: true` 7/7, run dir `/tmp/pf_run_integrations_v3/` (batch_result.json
> plus `outputs/phase-*.md` byte-identical to the prompts in the phased files).

## Execution order (strict)

| Order | File | Phase | Alters now (head) |
|---|---|---|---|
| _01 | `cdp_tools_integrations_01_protocol_codegen.md` | Protocol codegen + routing primitives | ADD scripts/gen-protocol.mjs + src/client/generated/* |
| _02 | `cdp_tools_integrations_02_snapshot_refs.md` | Snapshot-first deterministic refs | ADD src/snapshot/* + src/js/snapshot-*.mjs |
| _03 | `cdp_tools_integrations_03_governed_helpers.md` | Governed generative helpers + 17 skills | ADD agent-workspace/ (gitignored), skills/registry.json, src/js/skill-*.mjs (17), scripts/verify-skills.mjs |
| _04 | `cdp_tools_integrations_04_session_profiles.md` | Sessions, profiles, leases, SSO | ADD src/session/* |
| _05 | `cdp_tools_integrations_05_policy_secrets.md` | Policy, capabilities, secrets | ADD policy.json + src/policy/* |
| _06 | `cdp_tools_integrations_06_skill_registry.md` | Versioned skill registry on Redis | Redis skills: data + readers in src/snapshot + src/session |
| _07 | `cdp_tools_integrations_07_telemetry_gate.md` | Telemetry release gate + canary | EXTEND scripts/verify-skills.mjs + scripts/live-readonly-observer.mjs |

Full per-phase alteration windows, prerequisites, and untouched lists live in each
phased file's context introduction. Cross-phase rules: never modify
`Agent_cdp_next.txt`, `cdp_tool_snippets.mjs`, or the 90-tool id sequence without the
registry-bump procedure in _01; ioredis stays confined to established namespaces
(`cdp:`, `skill:`, `sso:`, `lease:`, `snap:`, `proto:`, `audit:`, `verify:`).

## Shared logging + feature-testing protocol (all phases)

Shared logging + feature-testing protocol: append-only scripts/phase-NN.log plus scripts/phase-NN.jsonl with one JSON object per step (at, step, command, exit, ms, evidence); stdout carries only MCP framing so human logs go to these files and stderr; every claim cites command plus exit code (0 pass, 1 findings, 2 harness failure); node --check is labeled PARSE GATE (SYNTAX ONLY); npm run build plus npm run parse-gate must exit 0; the full npm run verify suite must stay green or the phase is REVERT; append one line per repair to ~/.agent_fix_log.md.

Per-phase measured PREDICATEs live in the phased prompts. A phase that greens its own
gate but reds the suite is REVERT.

## File map

- This master: `~/cdp_tools/cdp_tools_integrations.md`
- Phases: `~/cdp_tools/cdp_tools_integrations_01_protocol_codegen.md` through
  `~/cdp_tools/cdp_tools_integrations_07_telemetry_gate.md` (names sort in execution order)
- Roadmap + audit: `~/cdp_tools/INTEGRATION_ARCHITECTURE_BEYOND_90.md`
  (2026-10-15 Redis-plus-workers audit appendix — every phase uses a Redis primitive
  AND a worker/isolated-world path where the browser medium allows)
- Reference probe: `~/cdp_tools/cdp_91_resilient_probe.mjs` + design note
