/**
 * Family 10 — tools 101-118: bug-bounty-earner extension family.
 *
 * These tools delegate to the standalone Python implementations in
 * ~/cdp_tools/ which were developed from the bug-bounty attack-surface
 * elevation research (web/GitHub/HuggingFace prior art, 3 subagent reports).
 *
 *   101 — session_transition_correlator : anonymous→authenticated session
 *           transition detection across DOM+network+storage (session fixation,
 *           missing rotation, token-in-storage, replay risk).
 *   102 — secret_sifter                   : heap+network+storage+JS-source
 *           secret scanning with pattern matching, Shannon-entropy gating, JWT
 *           analysis, decode-and-rescan, and HMAC-based redaction.
 *   103 — origin_surface_mapper           : cross-origin attack-surface
 *           mapping with per-origin classification and risk scoring
 *           (subdomain takeover, CORS misconfiguration, third-party script risk).
 *   104 — isolated_world_session_hijack_detector : session fixation detection
 *           by comparing cookie/token state across isolated world and main world.
 *   105 — isolated_world_dom_clone_attack_surface : clone DOM into isolated
 *           world, mutate freely, test XSS payloads without affecting main page.
 *   106 — isolated_worker_pool_manager : spawn dedicated workers inside isolated
 *           worlds for background harvesting.
 *   107 — isolated_world_csp_bypass_tester : test CSP bypasses in isolated world.
 *   108 — isolated_world_credentials_harvester : extract credentials/tokens from
 *           isolated world without exposing to main page.
 *   109 — isolated_world_time_dilation_oracle : virtual time control per isolated
 *           world for testing time-based attacks.
 *   110 — isolated_world_shadow_dom_buster : access closed shadow roots across
 *           origins via isolated world + grantUniversalAccess.
 *   111 — isolated_world_worker_mediated_glance : worker-mediated offscreen
 *           capture from isolated world.
 *   112 — isolated_world_event_listener_topology : enumerate event listeners in
 *           isolated world without page detection.
 *   113 — isolated_world_heap_oracle : heap oracle within isolated world to
 *           detect page-injected tracking without polluting main heap.
 *   114 — isolated_world_bridge_detector : detect postMessage bridges between
 *           isolated world and main world.
 *   115 — isolated_world_stealth_manager : create isolated worlds with randomized
 *           names to avoid detection.
 *   116 — spa_hydration_oracle : wait for SPA hydration before capturing DOM state.
 *   117 — cdp_serialization_probe : detect CDP object-serialization side effects
 *           (getter triggers).
 *   118 — multi_world_session_correlator : correlate session state across multiple
 *           isolated worlds.
 *
 * Contract rules — every one bound, and MEASURED where it can be:
 *   1. Every handler returns a discriminated union via guard(); never a bare
 *      throw across the MCP boundary.
 *   2. Every returned field is MEASURED. A field that says something happened
 *      carries the number that proves it.
 *   3. Read-only observation only: no credential submission, no state-changing
 *      requests, no value fabrication; out-of-scope origins dropped (fail-closed).
 *   4. Secrets redacted by default (value_hmac retained for dedup, raw values
 *      never written to transcripts).
 */

import { z } from 'zod';
import { defineTool, ok, err, ToolResult } from '../types.js';
import { guard } from '../client/helpers.js';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';

/** Typed tool-local error with the required CdpError shape (err takes ONE object). */
type ToolCode = 'INVALID_STATE' | 'TIMEOUT' | 'UNSUPPORTED' | 'INVALID_ARGS' | 'EVAL_REJECTED' | 'CDP_REJECTED' | 'REDIS_ERROR' | 'INTERNAL';
function toolErr(tool: string, method: string, code: ToolCode, message: string): ToolResult<never> {
  return err({
    domain: tool.startsWith('cdp_101') ? 'Page' : tool.startsWith('cdp_102') ? 'Network' : 'Page',
    method,
    code,
    message,
    retriable: code === 'TIMEOUT' || code === 'REDIS_ERROR',
    tool,
  });
}

const CDP_TOOLS_DIR = process.env.CDP_TOOLS_DIR ?? '/home/felipe_arroyo/cdp_tools';

function runPythonTool(toolName: string, args: Record<string, unknown>): any {
  const scriptPath = resolve(CDP_TOOLS_DIR, `${toolName}.py`);
  const pyArgs = [scriptPath];
  for (const [key, value] of Object.entries(args)) {
    if (value === undefined || value === null) continue;
    pyArgs.push(`--${key}`);
    if (typeof value === 'boolean') {
      if (value) pyArgs.push('true');
    } else if (Array.isArray(value)) {
      pyArgs.push(value.join(','));
    } else {
      pyArgs.push(String(value));
    }
  }
  const result = execFileSync('python3', pyArgs, { encoding: 'utf-8', maxBuffer: 50 * 1024 * 1024 });
  // The standalone Python tools emit human-readable text on stdout, not JSON.
  // Try JSON.parse first; fall back to wrapping the raw text in a JSON payload.
  try {
    return JSON.parse(result);
  } catch {
    return { ok: true, data: { raw: result.trim() } };
  }
}

// ==========================================================================
// Tool 101 — Session Transition Correlator
// ==========================================================================

const t101 = defineTool({
  name: 'cdp_101_session_transition_correlator',
  id: 101,
  title: 'Session transition correlator',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Network', 'Storage', 'Runtime', 'DOM', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Correlate anonymous→authenticated session transitions via CDP: captures pre/post auth state (cookies, storage, window globals), detects session fixation, missing rotation, token-in-storage, and replay risk (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target login URL.'),
    loginAction: z.string().optional().describe('JS expression to trigger login (optional).'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    loginWaitMs: z.number().int().min(100).max(60000).default(5000).describe('Wait ms after login action.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_101_session_transition_correlator', async () => {
      const result = runPythonTool('cdp_101_session_transition_correlator', {
        target: args.target,
        login_action: args.loginAction,
        scope: args.scope,
        out_dir: args.outDir,
        login_wait_ms: args.loginWaitMs,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 102 — Secret Sifter
// ==========================================================================

const t102 = defineTool({
  name: 'cdp_102_secret_sifter',
  id: 102,
  title: 'Secret sifter',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime', 'Network', 'Page', 'IndexedDB', 'DOMStorage', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Sift browser artifacts for secrets: scans heap snapshots, network bodies, storage, and JS source with pattern matching, entropy gating, JWT analysis, decode-and-rescan, and HMAC-based redaction (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL to scan.'),
    apiPayloads: z.array(z.string()).optional().describe('cdp_02 API payload JSON files.'),
    trafficMirrors: z.array(z.string()).optional().describe('cdp_30 forensic mirror JSON files.'),
    heapSnapshots: z.array(z.string()).optional().describe('V8 heap snapshot JSON files.'),
    loginForms: z.array(z.string()).optional().describe('Login form HTML files.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.getResponseBody', 'cdp_102_secret_sifter', async () => {
      const result = runPythonTool('cdp_102_secret_sifter', {
        target: args.target,
        api_payloads: args.apiPayloads,
        traffic_mirrors: args.trafficMirrors,
        heap_snapshots: args.heapSnapshots,
        login_forms: args.loginForms,
        scope: args.scope,
        out_dir: args.outDir,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 103 — Origin Surface Mapper
// ==========================================================================

const t103 = defineTool({
  name: 'cdp_103_origin_surface_mapper',
  id: 103,
  title: 'Origin surface mapper',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Network', 'Target', 'DOM', 'Accessibility', 'Security', 'IndexedDB'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Map cross-origin attack surface: discovers subdomains/CDNs/third-party scripts/OOPiFs, enumerates endpoints/scripts/forms per origin, classifies origins, scores risk (takeover, CORS, third-party script) (read-only).',
  inputSchema: z.object({
    seed: z.string().describe('Seed URL to map.'),
    scope: z.array(z.string()).describe('In-scope origins (fail-closed).'),
    outDir: z.string().optional().describe('Output directory.'),
    watchMs: z.number().int().min(500).max(60000).default(5000).describe('Network watch window ms.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_103_origin_surface_mapper', async () => {
      const result = runPythonTool('cdp_103_origin_surface_mapper', {
        seed: args.seed,
        scope: args.scope,
        out_dir: args.outDir,
        watch_ms: args.watchMs,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 104 — Isolated World Session Hijack Detector
// ==========================================================================

const t104 = defineTool({
  name: 'cdp_104_isolated_world_session_hijack_detector',
  id: 104,
  title: 'Isolated world session hijack detector',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Network', 'Storage', 'Runtime', 'DOM', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Detect session fixation by comparing cookie/token state across isolated world and main world (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target login URL.'),
    loginAction: z.string().optional().describe('JS expression to trigger login (optional).'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    loginWaitMs: z.number().int().min(100).max(60000).default(5000).describe('Wait ms after login action.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_104_isolated_world_session_hijack_detector', async () => {
      const result = runPythonTool('cdp_104_isolated_world_session_hijack_detector', {
        target: args.target,
        login_action: args.loginAction,
        scope: args.scope,
        out_dir: args.outDir,
        login_wait_ms: args.loginWaitMs,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 105 — Isolated World DOM Clone Attack Surface
// ==========================================================================

const t105 = defineTool({
  name: 'cdp_105_isolated_world_dom_clone_attack_surface',
  id: 105,
  title: 'Isolated world DOM clone attack surface',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'DOM', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Clone DOM into isolated world, mutate freely, test XSS payloads without affecting the main page (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    maxPayloads: z.number().int().min(1).max(1000).default(20).describe('Maximum payloads to test.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_105_isolated_world_dom_clone_attack_surface', async () => {
      const result = runPythonTool('cdp_105_isolated_world_dom_clone_attack_surface', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        max_payloads: args.maxPayloads,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 106 — Isolated Worker Pool Manager
// ==========================================================================

const t106 = defineTool({
  name: 'cdp_106_isolated_worker_pool_manager',
  id: 106,
  title: 'Isolated worker pool manager',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Worker'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Spawn dedicated workers inside isolated worlds for background harvesting (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    poolSize: z.number().int().min(1).max(64).default(4).describe('Number of workers.'),
    selector: z.string().optional().describe('CSS selector for workers to enumerate.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_106_isolated_worker_pool_manager', async () => {
      const result = runPythonTool('cdp_106_isolated_worker_pool_manager', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        pool_size: args.poolSize,
        selector: args.selector,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 107 — Isolated World CSP Bypass Tester
// ==========================================================================

const t107 = defineTool({
  name: 'cdp_107_isolated_world_csp_bypass_tester',
  id: 107,
  title: 'Isolated world CSP bypass tester',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Network', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Test CSP bypasses in isolated world without polluting main page CSP state (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    maxVectors: z.number().int().min(1).max(1000).default(20).describe('Maximum CSP bypass vectors to test.'),
    noBypass: z.boolean().default(false).describe('Observe only, do not bypass CSP.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_107_isolated_world_csp_bypass_tester', async () => {
      const result = runPythonTool('cdp_107_isolated_world_csp_bypass_tester', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        max_vectors: args.maxVectors,
        no_bypass: args.noBypass,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 108 — Isolated World Credentials Harvester
// ==========================================================================

const t108 = defineTool({
  name: 'cdp_108_isolated_world_credentials_harvester',
  id: 108,
  title: 'Isolated world credentials harvester',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Network', 'Storage', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Extract credentials/tokens from isolated world without exposing to main page (read-only, values redacted).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    cookieDomains: z.array(z.string()).optional().describe('Cookie domains to harvest.'),
    noRedact: z.boolean().default(false).describe('Do not redact credential values (dangerous).'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_108_isolated_world_credentials_harvester', async () => {
      const result = runPythonTool('cdp_108_isolated_world_credentials_harvester', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        cookie_domains: args.cookieDomains,
        no_redact: args.noRedact,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 109 — Isolated World Time Dilation Oracle
// ==========================================================================

const t109 = defineTool({
  name: 'cdp_109_isolated_world_time_dilation_oracle',
  id: 109,
  title: 'Isolated world time dilation oracle',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Virtual time control per isolated world for testing time-based attacks (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    budgetMs: z.number().int().min(100).max(600000).default(5000).describe('Virtual time advance budget ms.'),
    maxProbes: z.number().int().min(1).max(100).default(10).describe('Maximum time probes.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_109_isolated_world_time_dilation_oracle', async () => {
      const result = runPythonTool('cdp_109_isolated_world_time_dilation_oracle', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        budget_ms: args.budgetMs,
        max_probes: args.maxProbes,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 110 — Isolated World Shadow DOM Buster
// ==========================================================================

const t110 = defineTool({
  name: 'cdp_110_isolated_world_shadow_dom_buster',
  id: 110,
  title: 'Isolated world shadow DOM buster',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'DOM', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Access closed shadow roots across origins via isolated world + grantUniversalAccess (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    maxShadowHosts: z.number().int().min(1).max(1000).default(50).describe('Maximum shadow hosts to enumerate.'),
    noCrossOrigin: z.boolean().default(false).describe('Do not traverse cross-origin shadow DOM.'),
    noClosed: z.boolean().default(false).describe('Do not include closed shadow roots.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_110_isolated_world_shadow_dom_buster', async () => {
      const result = runPythonTool('cdp_110_isolated_world_shadow_dom_buster', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        max_shadow_hosts: args.maxShadowHosts,
        no_cross_origin: args.noCrossOrigin,
        no_closed: args.noClosed,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 111 — Isolated World Worker Mediated Glance
// ==========================================================================

const t111 = defineTool({
  name: 'cdp_111_isolated_world_worker_mediated_glance',
  id: 111,
  title: 'Isolated world worker mediated glance',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Worker'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Worker-mediated offscreen capture from isolated world (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    width: z.number().int().min(64).max(4096).default(1280).describe('Canvas width.'),
    height: z.number().int().min(64).max(4096).default(720).describe('Canvas height.'),
    format: z.enum(['png', 'jpeg']).default('png').describe('Output format.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_111_isolated_world_worker_mediated_glance', async () => {
      const result = runPythonTool('cdp_111_isolated_world_worker_mediated_glance', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        width: args.width,
        height: args.height,
        format: args.format,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 112 — Isolated World Event Listener Topology
// ==========================================================================

const t112 = defineTool({
  name: 'cdp_112_isolated_world_event_listener_topology',
  id: 112,
  title: 'Isolated world event listener topology',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'DOM', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Enumerate event listeners in isolated world without page detection (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    selector: z.string().optional().describe('CSS selector for nodes to inspect.'),
    maxNodes: z.number().int().min(1).max(10000).default(100).describe('Maximum nodes to inspect.'),
    pierceShadow: z.boolean().default(false).describe('Pierce shadow roots for listener enumeration.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_112_isolated_world_event_listener_topology', async () => {
      const result = runPythonTool('cdp_112_isolated_world_event_listener_topology', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        selector: args.selector,
        max_nodes: args.maxNodes,
        pierce_shadow: args.pierceShadow,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 113 — Isolated World Heap Oracle
// ==========================================================================

const t113 = defineTool({
  name: 'cdp_113_isolated_world_heap_oracle',
  id: 113,
  title: 'Isolated world heap oracle',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Memory'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Heap oracle within isolated world to detect page-injected tracking without polluting main heap (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    limit: z.number().int().min(1).max(1000).default(50).describe('Maximum classes to report.'),
    matchMode: z.enum(['exact', 'substring']).default('substring').describe('Class match mode.'),
    budgetBytes: z.number().int().min(1024).max(100000000).default(1000000).describe('Heap snapshot budget bytes.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_113_isolated_world_heap_oracle', async () => {
      const result = runPythonTool('cdp_113_isolated_world_heap_oracle', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        limit: args.limit,
        match_mode: args.matchMode,
        budget_bytes: args.budgetBytes,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 114 — Isolated World Bridge Detector
// ==========================================================================

const t114 = defineTool({
  name: 'cdp_114_isolated_world_bridge_detector',
  id: 114,
  title: 'Isolated world bridge detector',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Worker'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Detect postMessage bridges between isolated world and main world (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    captureWindowMs: z.number().int().min(100).max(300000).default(8000).describe('Message capture window ms.'),
    maxMessages: z.number().int().min(1).max(10000).default(200).describe('Maximum messages to capture.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_114_isolated_world_bridge_detector', async () => {
      const result = runPythonTool('cdp_114_isolated_world_bridge_detector', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        capture_window_ms: args.captureWindowMs,
        max_messages: args.maxMessages,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 115 — Isolated World Stealth Manager
// ==========================================================================

const t115 = defineTool({
  name: 'cdp_115_isolated_world_stealth_manager',
  id: 115,
  title: 'Isolated world stealth manager',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Create isolated worlds with randomized names to avoid detection (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    rotationCount: z.number().int().min(1).max(100).default(3).describe('Number of worlds to create.'),
    namePrefix: z.string().default('iso').describe('World name prefix.'),
    nameHexLen: z.number().int().min(1).max(64).default(16).describe('Hex chars in random suffix.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_115_isolated_world_stealth_manager', async () => {
      const result = runPythonTool('cdp_115_isolated_world_stealth_manager', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        rotation_count: args.rotationCount,
        name_prefix: args.namePrefix,
        name_hex_len: args.nameHexLen,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 116 — SPA Hydration Oracle
// ==========================================================================

const t116 = defineTool({
  name: 'cdp_116_spa_hydration_oracle',
  id: 116,
  title: 'SPA hydration oracle',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'DOM'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Wait for SPA hydration before capturing DOM state (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    selector: z.string().optional().describe('CSS selector for hydration signal.'),
    minElements: z.number().int().min(1).max(10000).default(1).describe('Minimum matching elements.'),
    pollIntervalMs: z.number().int().min(50).max(10000).default(250).describe('Poll interval ms.'),
    timeoutMs: z.number().int().min(100).max(300000).default(15000).describe('Timeout ms.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_116_spa_hydration_oracle', async () => {
      const result = runPythonTool('cdp_116_spa_hydration_oracle', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        selector: args.selector,
        min_elements: args.minElements,
        poll_interval_ms: args.pollIntervalMs,
        timeout_ms: args.timeoutMs,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 117 — CDP Serialization Probe
// ==========================================================================

const t117 = defineTool({
  name: 'cdp_117_cdp_serialization_probe',
  id: 117,
  title: 'CDP serialization probe',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Detect CDP object-serialization side effects (getter triggers) (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    maxProbes: z.number().int().min(1).max(1000).default(10).describe('Maximum probes to run.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_117_cdp_serialization_probe', async () => {
      const result = runPythonTool('cdp_117_cdp_serialization_probe', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        max_probes: args.maxProbes,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 118 — Multi World Session Correlator
// ==========================================================================

const t118 = defineTool({
  name: 'cdp_118_multi_world_session_correlator',
  id: 118,
  title: 'Multi world session correlator',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Network', 'Storage', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Correlate session state across multiple isolated worlds (read-only).',
  inputSchema: z.object({
    target: z.string().describe('Target URL.'),
    scope: z.array(z.string()).optional().describe('In-scope origins.'),
    outDir: z.string().optional().describe('Output directory.'),
    worldCount: z.number().int().min(1).max(100).default(3).describe('Number of isolated worlds.'),
    loginAction: z.string().optional().describe('JS expression to trigger login (optional).'),
    loginWaitMs: z.number().int().min(100).max(60000).default(5000).describe('Wait ms after login action.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_118_multi_world_session_correlator', async () => {
      const result = runPythonTool('cdp_118_multi_world_session_correlator', {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        world_count: args.worldCount,
        login_action: args.loginAction,
        login_wait_ms: args.loginWaitMs,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 119 — Isolated World Orchestrator
// ==========================================================================

const t119 = defineTool({
  name: 'cdp_119_isolated_world_orchestrator',
  id: 119,
  title: 'Isolated world orchestrator',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Orchestrate N isolated worlds with state sharing and bridge detection. Creates, manages, and coordinates isolated worlds that share the DOM but have separate JavaScript heaps. Provides automated bridge detection between worlds and AX tree extraction per world.',
  inputSchema: z.object({
    world_count: z.number().int().min(1).max(50).describe('Number of isolated worlds to create (N)'),
    prefix: z.string().default('iso').describe('World name prefix (default: iso)'),
    out_dir: z.string().optional().describe('Output directory'),
    config: z.enum(['strict', 'passive', 'ci']).optional().describe('Alternative configuration'),
    bridge_window_ms: z.number().int().min(100).max(300000).default(8000).describe('Bridge capture window in ms (default: 8000)'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_119_isolated_world_orchestrator', async () => {
      const result = runPythonTool('cdp_119_isolated_world_orchestrator', {
        world_count: args.world_count,
        prefix: args.prefix,
        out_dir: args.out_dir,
        config: args.config,
        bridge_window_ms: args.bridge_window_ms,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 120 — Virtual Time Coordinated Capture
// ==========================================================================

const t120 = defineTool({
  name: 'cdp_120_virtual_time_coordinated_capture',
  id: 120,
  title: 'Virtual time coordinated capture',
  family: 10,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'Security'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    'Provide deterministic virtual time control across multiple pages. Drives the page clock with virtual time policy (advance, run_until, restore) and captures synchronized screenshots and DOM snapshots at the same clock instant. Supports cross-page coordination and per-page artifact export.',
  inputSchema: z.object({
    policy: z.enum(['advance', 'run_until', 'restore']).describe('Virtual time policy'),
    budget_ms: z.number().int().min(100).max(600000).default(1000).describe('Virtual time advance budget in ms (default: 1000)'),
    world_count: z.number().int().min(1).max(10).default(1).describe('Number of pages/worlds (default: 1)'),
    out_dir: z.string().optional().describe('Output directory'),
    screenshot_format: z.enum(['png', 'jpeg']).default('png').describe('Screenshot format (default: png)'),
    quality: z.number().int().min(1).max(100).default(80).describe('JPEG quality (default: 80, ignored for png)'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_120_virtual_time_coordinated_capture', async () => {
      const result = runPythonTool('cdp_120_virtual_time_coordinated_capture', {
        policy: args.policy,
        budget_ms: args.budget_ms,
        world_count: args.world_count,
        out_dir: args.out_dir,
        screenshot_format: args.screenshot_format,
        quality: args.quality,
      });
      return ok(result);
    }),
});

// ==========================================================================

const t121 = defineTool({
  name: "cdp_121_fleet_brain_session_correlator",
  id: 121,
  title: "Fleet brain session correlator",
  family: 10,
  tier: "L1",
  mode: "driver",
  domains: ["Page", "Runtime", "Security"],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    "Coordinate fleet-brain session correlation with exactly-once ledger. Evaluates a computation expression across N targets and requires quorum agreement before reporting success. Writes the committed fact to a Redis key with TTL for downstream consumers. Provides exactly-once guarantees: XACK only after Runtime.addBinding confirmation. Retains dissenting observations as evidence rather than discarding them.",
  inputSchema: z.object({
    target_ids: z.array(z.string()).describe("Target IDs to poll independently."),
    expression: z.string().describe("JS expression evaluated in each target."),
    k: z.number().int().min(1).max(9007199254740991).optional().describe("Required agreement. Defaults to a strict majority."),
    redis_key: z.string().optional().describe("When set and Redis is available, the committed fact is written here."),
    ttl_seconds: z.number().int().min(30).max(86400).default(3600).describe("TTL in seconds for Redis key (default: 3600)"),
  }),
  handler: (ctx, args) =>
    guard("Page", "Page.navigate", "cdp_121_fleet_brain_session_correlator", async () => {
      const result = runPythonTool("cdp_122_fleet_brain_session_correlator", {
        target_ids: args.target_ids,
        expression: args.expression,
        k: args.k,
        redis_key: args.redis_key,
        ttl_seconds: args.ttl_seconds,
      });
      return ok(result);
    }),
});

// ==========================================================================
// Tool 122 — Isolated World Stealth Manager (Phase 09)
// ==========================================================================

const t122 = defineTool({
  name: "cdp_122_isolated_world_stealth_manager",
  id: 122,
  title: "Isolated world stealth manager",
  family: 10,
  tier: "L1",
  mode: "driver",
  domains: ["Page", "Runtime", "Security"],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  description:
    "Create isolated worlds with randomized names to avoid detection (read-only). Supports controlled world rotation and name randomization for anti-detection testing. Provides per-world AX tree extraction and bridge detection between worlds.",
  inputSchema: z.object({
    target: z.string().describe("Target URL."),
    scope: z.array(z.string()).optional().describe("In-scope origins."),
    outDir: z.string().optional().describe("Output directory."),
    rotationCount: z.number().int().min(1).max(100).default(3).describe("Number of worlds to create."),
    namePrefix: z.string().default("iso").describe("World name prefix."),
    nameHexLen: z.number().int().min(1).max(64).default(16).describe("Hex chars in random suffix."),
  }),
  handler: (ctx, args) =>
    guard("Page", "Page.navigate", "cdp_122_isolated_world_stealth_manager", async () => {
      const result = runPythonTool("cdp_122_fleet_brain_session_correlator", {
        target: args.target,
        scope: args.scope,
        out_dir: args.outDir,
        rotation_count: args.rotationCount,
        name_prefix: args.namePrefix,
        name_hex_len: args.nameHexLen,
      });
      return ok(result);
    }),
});

export const family10 = [t101, t102, t103, t104, t105, t106, t107, t108, t109, t110, t111, t112, t113, t114, t115, t116, t117, t118, t119, t120, t121, t122];
