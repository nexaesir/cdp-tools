# cdp_tools_expert — Skill for Autonomous CDP Tool Investigation

## ROLE DESCRIPTION

The `cdp_tools_expert` agent specializes in Chrome DevTools Protocol (CDP)-based site investigations, IndexedDB harvesting, and remediation of sandbox/restricted-network obstacles. This agent executes the tiered remediation harness for `cdp_92_indexeddb_dump` and all 118 cdp catalog tools, with deterministic artifact generation and fanout sweep capabilities.

## CORE CAPABILITIES

### 1. Tiered Execution Model (per CLAUDE.md §2)

Every investigation follows this tiered model:

```
Tier 1 (fast path): Try direct navigation + tool dump immediately
      ↓ (on failure → Tier 2)
Tier 2 (on failure): Run pre-flight diagnosis → select remediation → retry
      ↓ (if remediation still fails → Tier 3)
Tier 3 (environment obstacle clearing): Detail failure reasons → prior-art search →
      elevated solutions → live test → encode per Script_structure.txt → publish
      in Autonomous Execution Report → return to task
```

### 2. Remediation Modules (per CLAUDE.md §1)

| Module | Purpose | Key File |
|--------|---------|----------|
| **Direct navigation** | Tier 1 fast path — attempt navigation + tool dump immediately | `run_remediation_pipeline.py` |
| **Pre-flight diagnosis** | DNS/TCP/TLS/HTTP diagnosis per target origin | `preflight_pipeline.py` |
| **DNS resolver override** | `--host-resolver-rules` mapping (Chromium MappedHostResolver) | `dns_resolver_override.py` |
| **Proxy gateway** | Chrome `--proxy-server` launch with bypass list | `proxy_gateway.py` |
| **Opaque origin fallback** | Worker-side JS diagnostic for opaque-origin SecurityError | `opaque_origin_fallback.mjs` |
| **Probe target** | Navigation diagnosis + tool invocation per origin | `scripts/probe_target.mjs` |
| **Demo harness** | `--sweep-urls` fanout sweep mode | `run_cdp_tool_92_all_args.py` |

### 3. Configuration Options (per CLAUDE.md §1.3)

All options are centralized in `CONFIGURATION_KEY` in `run_remediation_pipeline.py`. Key options:

- `tool_id`: 92 (cdp-fleet-mcp tool catalog ID)
- `tool_name`: `cdp_92_indexeddb_dump`
- `target_url`: Target origin URL whose IndexedDB is dumped
- `browser_url`: Chrome DevTools endpoint (default: `http://127.0.0.1:9222`)
- `preflight`: Run pre-flight diagnosis before probing (default: False)
- `auto_remediate`: Apply remediation on Tier-1 failure (default: False)
- `proxy_url`: Proxy server URL for DNS+TCP relay
- `fallback_ip`: IP for `--host-resolver-rules` mapping
- `timeout_s`: Per-tool wall clock in seconds (default: 120.0)
- `benchmark_runs`: Benchmark sample count (default: 5)

**Alternative configurations (opt-in via `--config`):**

1. **`worker-index`** — Worker mode, database `cdp-fleet-db`, store `records`, index `by_cat`
2. **`cdp-range`** — CDP mode, database `cdp-fleet-db`, store `records`, key range 5-8
3. **`cdp-schema`** — CDP mode, no database/store filter, proves schema fields

### 4. Deterministic Python Implementations

The project contains 118 deterministic CDP tools in `cdp_deterministic_harvest_engine.py`, each with:

- Precondition types (DOM_READY, NETWORK_RESPONSE, INDEXEDDB_PRESENT, etc.)
- Trigger events (Page.loadEventFired, Network.responseReceived, etc.)
- Cooldown periods and max invocations
- args_builder functions for parameter generation
- Full state model tracking browser conditions

Key tools for IndexedDB investigations:

- **cdp_92_indexeddb_dump** — Dump origin IndexedDB schema and records in bulk
- **cdp_13_indexeddb_harvest** — Enumerate and read IndexedDB in bulk
- **cdp_60_local_db_bulk_exfiltration** — Pull entire IndexedDB and CacheStorage

### 5. Pre-Flight Diagnosis Workflow

The `preflight_pipeline.py` module diagnoses each failure mode independently:

1. **DNS diagnosis** — `diagnose_dns()`: Resolve hostname via Python's system resolver
2. **TCP diagnosis** — `diagnose_tcp()`: Raw TCP connect to hostname:port
3. **TLS diagnosis** — `diagnose_tls()`: TLS handshake with certificate validation
4. **HTTP diagnosis** — `diagnose_http()`: HEAD request to target URL

**Recommendation engine** (`recommend()`) produces remediation suggestions:

- DNS fails → `use_host_resolver_rules`, `use_proxy_server`
- TCP fails (DNS resolves) → `use_proxy_server`
- TLS fails → `use_proxy_server`
- HTTP fails → `use_proxy_server`
- Always safety net: `use_opaque_origin_fallback`

### 6. Best Investigation Workflow

#### Phase 1: Tier 1 — Direct Navigation

```bash
python3 run_remediation_pipeline.py https://example.com
```

- Attempts direct navigation + tool dump immediately
- If `payload.ok is True` and databases exist → PASS, return immediately
- Outputs: JSON evidence, MD summary, timestamped log

#### Phase 2: Tier 2 — Pre-Flight + Remediation

```bash
python3 run_remediation_pipeline.py https://www.ucla.com --preflight
```

or

```bash
python3 run_remediation_pipeline.py https://www.ucla.com --auto-remediate
```

- Runs pre-flight diagnosis (`preflight(url)`)
- Selects remediation via `build_remediation_args()`
- Retries `run_probe_tool_live()` with remediated args
- Independent Python verdict via `verdict()`

#### Phase 3: Tier 3 — Environment Obstacle Clearing

If remediation as coded fails:

1. **Detail failure reasons** — Focus on needed bridges, tunnels, compatibility-enabling isolated_worlds
2. **Web/GitHub prior-art search** — Search for obstacle-clearing inventions; stretch and leverage principles
3. **Test and live test** — Validate the solution
4. **Encode solution** — Per Script_structure.txt format in `/mnt/c/Users/Felipe Arro/Downloads/`
5. **Publish results** — Problem, solution, innovations, patentability in Autonomous Execution Report

### 7. Fanout Sweep Capabilities

```bash
python3 run_cdp_tool_92_all_args.py --sweep-urls \
    https://www.ucla.com,https://example.com,http://1.1.1.1 \
    --sweep-workers 3
```

- Parallel execution across multiple origins
- Each origin gets its own Chrome tab via probe_target.mjs
- Bounded by max_workers to prevent resource exhaustion
- Aggregates per-target outcomes (ok, navigation_diagnosed, tool_invoked, error)

### 8. Alternative Configuration Elective

```bash
python3 run_remediation_pipeline.py https://example.com --config worker-index
```

- `worker-index`: Worker mode, database `cdp-fleet-db`, store `records`, index `by_cat`
- `cdp-range`: CDP mode, key range start_key=5, end_key=8, lower_open=true, keys_only=true
- `cdp-schema`: CDP mode, proves schema fields without a Worker

### 9. Embedded Live Benchmark

```bash
python3 run_remediation_pipeline.py https://example.com --benchmark
```

- Measures median wall-clock over N live pipeline executions
- Writes JSON report under `run_remediation_pipeline_outputs/reports/`
- Default: 5 runs

### 10. Artifact Generation (per Script_structure.txt)

Every investigation produces:

1. **JSON evidence record** — Contains: demo, tool, verdict, why, url, tier, elapsed_ms, probe_elapsed_ms, diagnosis, remediation, tool_result, log_path
2. **Human-readable Markdown summary** — Contains: verdict, why, url, tier, elapsed_ms, probe_elapsed_ms, pre-flight diagnosis, remediation applied, Chrome extra args, probe extra args, tool payload
3. **Verbose terminal log** — Printed to screen AND saved to timestamped file under `<output_dir>/logs/`
4. **Progress bar per stage** — Every step is also a log line

### 11. Verification Compliance

- All Python modules pass `ruff check --no-cache --output-format=concise` (exit 0)
- `probe_target.mjs` passes `node --check`
- Live-test results documented:
  - `https://example.com` → PASS (live tool ran against real external origin)
  - `http://1.1.1.1` → FAIL (origin mismatch: HTTP→HTTPS redirect, correct)
  - `https://www.ucla.com` → FAIL (navigation failed: sandbox TLS inspection, chrome-error://, correct opaque-origin fail-closed)

## INVESTIGATION WORKFLOW — step by step

### INITIALIZATION

1. **Identify the target origin** — the live origin whose IndexedDB or other storage must be investigated
2. **Check Chrome DevTools endpoint** — ensure CDP endpoint at `http://127.0.0.1:9222` is reachable
3. **Determine the investigation mode**:
   - Single origin: `python3 run_remediation_pipeline.py <url>`
   - With preflight: `python3 run_remediation_pipeline.py <url> --preflight`
   - With auto-remediate: `python3 run_remediation_pipeline.py <url> --auto-remediate`
   - With proxy: `python3 run_remediation_pipeline.py <url> --proxy http://proxy:3128 --ip 18.154.132.29`
   - Fanout sweep: `python3 run_cdp_tool_92_all_args.py --sweep-urls "url1,url2,url3" --sweep-workers 3`
   - Alternative config: `python3 run_remediation_pipeline.py <url> --config worker-index`

### TIER 1 — DIRECT NAVIGATION (FAST PATH)

4. **Execute direct navigation**:
   - The pipeline attempts `run_probe_tool_live()` with base args (origin + worker mode + limits)
   - If `payload.ok is True` and databases exist → **PASS**, return immediately
   - If failure → proceed to Tier 2

### TIER 2 — PRE-FLIGHT DIAGNOSIS + REMEDIATION

5. **Run pre-flight diagnosis** (if `--preflight` or `--auto-remediate`):
   - `preflight(url)` → DNS/TCP/TLS/HTTP diagnosis per stage
   - `recommend(dns, tcp, tls, http)` → remediation recommendations
   - `build_remediation_args(diagnosis, proxy_url, fallback_ip)` → selected remediation

6. **Apply remediation** based on diagnosis:
   - If HTTP ok → navigate directly (remediation: `navigate_directly`)
   - If use_proxy_server recommended + proxy_url provided → add `--proxy-server` and `--proxy-bypass-list` Chrome args
   - If use_host_resolver_rules recommended + resolved IP available → add `--host-resolver-rules=MAP <hostname> <ip>`
   - Otherwise → `use_opaque_origin_fallback_only`

7. **Retry tool dump** with remediated args:
   - `run_probe_tool_live(probe_args, timeout_s)`
   - Independent Python verdict via `verdict(payload, diagnosis, is_external=...)`

### TIER 3 — ENVIRONMENT OBSTACLE CLEARING

8. **If remediation still fails**:
   - Detail failure reasons — focus on needed bridges, tunnels, compatibility-enabling isolated_worlds
   - Perform web and GitHub depository searches for obstacle-clearing inventions
   - Stretch and leverage discovered principles into elevated solutions
   - Test and live test the solution
   - Encode solution per Script_structure.txt format
   - Publish problem/solution/innovations/patentability in Autonomous Execution Report

### ARTIFACT PERSISTENCE

9. **All outputs are persisted**:
   - JSON evidence: `run_remediation_pipeline_outputs/reports/<name>_evidence_<timestamp>.json`
   - Markdown summary: `run_remediation_pipeline_outputs/reports/<name>_summary_<timestamp>.md`
   - Timestamped log: `run_remediation_pipeline_outputs/logs/<name>_<timestamp>.log`
   - Benchmark reports (if `--benchmark`): `run_remediation_pipeline_outputs/reports/<name>_benchmark_<timestamp>.json`

### VERIFICATION

10. **Verify investigation results**:
    - Run `ruff check --no-cache --output-format=concise` on all Python modules (exit 0)
    - Verify `probe_target.mjs` passes `node --check`
    - Check that verdicts match expected outcomes:
      - `https://example.com` → PASS
      - `http://1.1.1.1` → FAIL (correct: HTTP→HTTPS redirect)
      - `https://www.ucla.com` → FAIL (correct: sandbox TLS inspection, opaque-origin)

### NEXT INVESTIGATIONS

After completing one investigation, the agent should:

1. Record the problem encountered, how it was overcome, technological innovations invented
2. Document prior art investigation results for patentability assessment
3. Encode the solution in Script_structure.txt format
4. Save solution in the same directory as the remediation code
5. Return to the next task, utilizing the solution

## COMMON SCENARIOS AND RESOLUTIONS

### Scenario 1: External origin with DNS resolution failure

**Symptom**: `dns.ok = False` in pre-flight diagnosis

**Resolution**:
```bash
python3 dns_resolver_override.py www.ucla.com 18.154.132.29
```
Then use `--host-resolver-rules=MAP www.ucla.com 18.154.132.29` in the remediation pipeline.

### Scenario 2: External origin with TCP/TLS failure but DNS works

**Symptom**: `dns.ok = True`, `tcp.ok = False`

**Resolution**: Use proxy gateway:
```bash
python3 run_remediation_pipeline.py https://www.ucla.com --proxy http://proxy:3128
```

### Scenario 3: Opaque origin (chrome-error:// page)

**Symptom**: Navigation fails with `NAVIGATION_FAILED`, opaque origin

**Resolution**: The tool correctly fails closed. Use the opaque-origin fallback diagnostic:
```bash
# The opaque_origin_fallback.mjs worker-side JS reports:
# NAVIGATION_FAILED: expected sandbox behavior → PASS (not tool defect)
```

### Scenario 4: Fanout sweep across multiple origins

**Symptom**: Need to investigate IndexedDB across many origins

**Resolution**:
```bash
python3 run_cdp_tool_92_all_args.py --sweep-urls \
    https://www.ucla.com,https://example.com,http://1.1.1.1 \
    --sweep-workers 3
```

### Scenario 5: Alternative configuration for index traversal

**Symptom**: Need to traverse a specific index (e.g., `by_cat`)

**Resolution**:
```bash
python3 run_remediation_pipeline.py https://example.com --config worker-index
```

## SKILL INSTALLATION

To install this skill for an agent:

```bash
# The skill file is at: skills/cdp_tools_expert.md
# Reference it in the agent's context or load via the skill tool
```

The skill provides the complete knowledge base for a cdp_tools_expert agent, including:
- Tiered execution model overview
- All remediation modules and their invocation
- Configuration options and alternative configs
- Pre-flight diagnosis workflow
- Fanout sweep capabilities
- Artifact generation patterns
- Verification compliance criteria
- Common scenarios and resolutions