# Nexaesir Raw CDP Browser — Project-Wide Instruction (cdp_tools)

**Purpose (authoritative):** All persistent, fully equipped CDP sessions in this project directory are deployed through the **Raw CDP Nexaesir Browser** harness. Do not substitute high-level automation abstractions (no Puppeteer high-level page API, no Playwright wrappers) for browser control; use **raw Chrome DevTools Protocol** (HTTP `/json/*` endpoints + WebSocket `CDPSession`/JSON-RPC methods and events) as encoded by the project (`cdp_browser.py`, `cdp-fleet-mcp` raw CDPSession/typed routing, `mcp_call.py` stdio MCP, harvest/workflow engines, forever tether).

**Canonical entry point (harness/wrapper):**
- `felipe_arroyo/cdp_tools/raw_cdp_nexaesir_browser.py`

This single deterministic harness **launches and wraps** the full resident stack on a designated debugging port, labeled and observed per spec.

## Mandatory operating precepts (project principles)
1. **Raw CDP only (transport/control plane):** launch/attach/probe via `http://127.0.0.1:<PORT>/json/version`, `/json/list`, `/json/new` (PUT/GET); drive targets/sessions over WebSocket with explicit CDP domains/methods (e.g. `Page/Runtime/Browser/Target/Network/DOM`), monotonic message ids, event/result separation, and measured verification (never asserted). The Phase 01 harness (`cdp_harness/cdp-fleet-mcp`, when built) exposes **typed 90-tool routing over a raw CDPSession** — full access is required when available.
2. **No Chrome binary in the project directory:** resolve/launch using project implementation (`cdp_browser.resolve_binary`/`binary_candidates`: `CDP_BROWSER_BIN`, extracted `~/.local/opt/*/extract/opt/google/chrome/chrome`, system/which, WSL paths). Apply project WSL2/D-Bus remediation flags from `cdp_chrome_launcher_workaround.py` when needed/selected. Fail closed with actionable resolution if no environment binary is found.
3. **Precondition-driven, instant tool firing (118-tool catalog `cdp_01`–`cdp_118`):** keep `cdp_deterministic_harvest_engine.py` and `cdp_browser_workflow_engine.py` attached (detached, endpoint-bound) so preconditions/triggers auto-invoke tools/processes over observed live CDP/browser state with orderly, disk-backed evidence/capture for the entire browsing session. Expose implemented analyzer surfaces (`cdp_dom_bounty_mcp.py`, `cdp_101`–`cdp_118` isolated-world/origin/secret/session analyzers) and Phase 01 fleet routing.
4. **Forever tether/crawl (Redis-split, trigger-reactive):** run `cdp_forever_tether_crawler.py` attached to the same endpoint — target_url-agnostic (default `https://www.google.com/`), persistent survey, **save trigger subject to disk and fire on encounter**, spawn headless max-capacity crawlers preconfigured to fire cdp_tools on triggers, enqueue/crawl sub-URLs until exhausted with persisted queue, **split after 100 back-enqueued using Redis workers** (shared frontier/Lua claim-enqueue; in-process fallback when Redis unavailable).
5. **Persistence + auditable artifacts:** all components run for the **entire browsing session**; continuously persist manifests, logs, probes, triggers, queue/seen/done, pages/evidence/state/invocations under a designated run output directory on disk. Preserve exit/status and fail-closed per layer (report, never claim success on failed/unrun checks).
6. **Deterministic, non-expansive operation:** execute the requested scope completely; no unrequested refactors/features; additive/dynamic integration of landed phase deliverables (01 built when present; 02–07 when their runtime artifacts appear).

## Required deployment spec (nexaesir instance)
- **Launch** a Chrome instance on an **open, designated debugging port** `<PORT>` (refuse if not free) and attach/equip the full stack to `http://127.0.0.1:<PORT>`.
- **Instance label:** `nexaesir_<PORT>` (isolated profile dir `.../nexaesir_<PORT>_<ts>/chrome_profile/nexaesir_<PORT>`, class hint). **Log tab:** second tab titled **`<PORT>.log`** in the same debugging-ported browser.
- **Target:** `--target-url` (input, **default `https://www.google.com/`**, target_url-agnostic).
- **Verbose logging (real-time):** every event to **terminal + saved file** (`logs/session.log` and component logs) **and live-streamed** to the `<PORT>.log` tab via **raw CDP `Runtime.evaluate`** append (best-effort stream; file/terminal always). Log events include, where applicable: `crawler`/`worker`, `url`/`url_being_crawled`, `triggering_precondition`, `process_triggered`, `saved_to_disk`.
- **Equipped (max implemented, simultaneous):** instant 118 CDP tools (engines/workflow/analyzers/catalog), **full `cdp-fleet-mcp` access + Phase 01 implemented integration** (built dist+node), `forever_crawler_tether` (precondition survey, trigger save/fire, Redis-split headless crawlers), harvester + workflow engines, dom_bounty/isolated-world analyzers, persistent endpoint-bound processes for the session.

## How to run (canonical)
```bash
# Non-destructive plan + project binary resolution (no launch)
python3 felipe_arroyo/cdp_tools/raw_cdp_nexaesir_browser.py \
  --port 9333 --target-url https://www.google.com/ --demo

# LIVE: launch nexaesir_<PORT> on designated free port, fully equipped, persistent
python3 felipe_arroyo/cdp_tools/raw_cdp_nexaesir_browser.py \
  --port 9333 --target-url https://www.google.com/ --profile MAX_CAPACITY_EQUIPPED

# Explicit WSL2/D-Bus-safe bring-up (project workaround flags)
python3 felipe_arroyo/cdp_tools/raw_cdp_nexaesir_browser.py \
  --port 9333 --target-url https://www.google.com/ --profile WSL2_DBUS_SAFE_EQUIPPED

# Passive equip/survey (no crawler fanout/firing)
python3 felipe_arroyo/cdp_tools/raw_cdp_nexaesir_browser.py \
  --port 9333 --target-url https://www.google.com/ --profile PASSIVE_EQUIPPED
```
Options: `--headless/--headed`, `--launch-mode project_cdp_browser|wsl2_dbus_safe|minimal`, `--wsl2-dbus-safe/--no-wsl2-dbus-safe`, `--chrome-binary`, `--output-dir`, `--no-harness|--no-forever-tether|--no-harvester|--no-workflow`.

## Outputs (designated, on disk)
`<output_dir>/nexaesir_<PORT>_<ts>/` → `plan.json`, `launch_manifest.json`, `ACCESS_URL_ONLY.md`, `mcp_connect_status.json`, `logs/session.log` (+ `chrome/harness/harvester/workflow/forever_tether` stdout/err), `[PORT].log` live stream, `chrome_profile/nexaesir_<PORT>/`, `harvester_engine_output/`, `workflow_engine_output/`, `forever_tether_output/` (triggers, queue, pages, evidence, manifests).

## Resident technologies assembled by the harness (implemented/integrated)
- Raw CDP launch/attach/verify: `cdp_browser.py`, endpoint/WS tab control, log streaming via `Runtime.evaluate`.
- Deterministic precondition harvest & workflow chaining (118 catalog): `cdp_deterministic_harvest_engine.py`, `cdp_browser_workflow_engine.py`.
- Phase 01 fleet MCP (raw CDPSession, typed routing, generated protocol, workers/redis/session primitives): `cdp_harness/cdp-fleet-mcp` (`dist/index.js`, `CDP_BROWSER_URL`).
- MCP stdio proof/bridge: `mcp_call.py` (one-session `cdp_connect`+`cdp_status`).
- Forever tether/crawler (trigger survey/save/fire, Redis Lua claim/enqueue/split@100, headless workers, persistent frontier): `cdp_forever_tether_crawler.py` (modeled on `Forever_crawler_tool_02.txt`).
- Analyzers/surfaces: `cdp_dom_bounty_mcp.py`, `cdp_101`–`cdp_118` isolated-world tools; additive phase 02–07 deliverables when present.

**Instruction to agents:** for max-capability, persistent, precondition-reactive operation on a designated debug port, invoke this raw CDP harness (or its equivalent assembly) and report the run/output directory, manifest, session/log-tab status, equipped layers, and any layer that failed or could not run. Never claim a layer is active without evidence (endpoint/MCP proof/PID/log/manifest).