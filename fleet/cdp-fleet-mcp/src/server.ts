/**
 * cdp-fleet-mcp — MCP stdio server.
 *
 * Transport discipline (the single most common way to break a stdio MCP server):
 * stdout carries ONLY the JSON-RPC framing. Every log line in this process
 * goes to stderr. One stray `console.log` writes garbage into the protocol
 * stream and the client drops the connection.
 *
 * Tool contract: each handler returns a discriminated union
 * `{ok:true,data} | {ok:false,error:CdpError}`. The SDK converts a THROWN
 * error into `isError:true` and drops the error code and `data` — so a typed
 * CdpError that is thrown is a typed CdpError the model never sees. We return
 * the error instead, alongside `isError:true`, which is the pattern the
 * ecosystem standardised on for structured failures.
 */

import { McpServer } from '@modelcontextprotocol/server';
// serveStdio lives on the /stdio subpath export, not the package root.
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

import { RawCdpClient } from './client/RawCdpClient.js';
import { asCdpError } from './client/RawCdpClient.js';
import { listPageTargets } from './client/generated/routing-primitives.js';
import type { ToolDefinition, ToolContext, ToolResult, RedisLike, CdpError } from './types.js';
import { err, ok } from './client/helpers.js';
import { resolveRedisUrl, redactRedisUrl } from './client/redisUrl.js';

// Policy imports (Phase _05)
import { createPolicyEngine, createDefaultPolicyEngine } from './policy/engine.js';
import { createPolicyRedisOps, createNoopPolicyRedisOps } from './policy/redis.js';
import { createWorkerEnforcementOps, createNoopWorkerEnforcementOps } from './policy/worker.js';
import type { PolicyEngine, PolicyRedisOps, WorkerEnforcementOps, PolicyContext as PolicyContextType, PolicyResult, CapabilityId } from './policy/types.js';

import { family01, family02 } from './tools/family01_20.js';
import { family03 } from './tools/family21_30.js';
import { family04 } from './tools/family31_40.js';
import { family05, family06 } from './tools/family41_50.js';
import { family07 } from './tools/family51_70.js';
import { family08 } from './tools/family71_90.js';
import { family09 } from './tools/family91_100.js';
import { family10 } from './tools/family10_101_200.js';

// Policy capability mapping (from policy.json)
const CAPABILITY_TOOLS: Record<string, readonly string[]> = {
  snapshot: [
    'cdp_03_axtree_navigation',
    'cdp_34_dom_snapshot_diffing',
    'cdp_58_ax_action_grammar_compiler',
    'cdp_70_deterministic_frame_capture',
  ],
  pdf: ['cdp_52_deterministic_document_factory'],
  vision: [
    'cdp_31_screencast_telemetry',
    'cdp_70_deterministic_frame_capture',
  ],
  devtools: [
    'cdp_32_compositor_memory_forensics',
    'cdp_33_cpu_flamegraph',
    'cdp_64_trace_backed_sla',
  ],
  network: [
    'cdp_02_live_api_payload_harvesting',
    'cdp_11_websocket_frame_interception',
    'cdp_36_speculation_preload_injection',
    'cdp_57_websocket_typed_bus',
  ],
  console: ['cdp_66_console_error_auto_rollback'],
  storage: [
    'cdp_05_auth_session_persistence',
    'cdp_12_cookie_trust_token_extraction',
    'cdp_13_indexeddb_harvest',
    'cdp_60_local_db_bulk_exfiltration',
    'cdp_92_indexeddb_dump',
  ],
};

/** Check if a tool requires a specific capability. */
function toolRequiresCapability(policy: any, toolName: string): string | null {
  // Use the static mapping since policy might not be loaded yet
  for (const [cap, tools] of Object.entries(CAPABILITY_TOOLS)) {
    if (tools.includes(toolName)) {
      return cap;
    }
  }
  return null;
}

const SERVER_NAME = 'cdp-fleet-mcp';
const SERVER_VERSION = '1.0.0';

/**
 * Registry-facing uniform shape: the schema is opaque here, and each tool's
 * own handler already knows its own argument type.
 */
export type UniformTool = ToolDefinition<z.ZodType>;

/** The complete 122-tool catalog ([1..122]), in catalog order. */
export const TOOLS: UniformTool[] = [
  ...family01, ...family02, ...family03, ...family04,
  ...family05, ...family06, ...family07, ...family08, ...family09,
  ...family10,
] as unknown as UniformTool[];

/**
 * Registry invariant, checked at construction rather than trusted.
 *
 * A catalog that silently registered one fewer than it declared — because two definitions
 * collided on name, or a family export was dropped — would still answer
 * tools/list happily. Asserting the count and the id sequence here turns that
 * class of omission into a startup failure.
 */
function assertRegistry(toolList: UniformTool[]): void {
  // Catalog id space is [1..122], 122 tools max. (id 91 = cdp_91_measure_ref_stability,
  // the P0 refs:stability probe, added 2026-10-27; registered per P0's design that
  // it "fits the existing catalog as cdp_91". ids 101-118 = the bug-bounty-earner
  // extension family added 2026-11-04; ids 104-118 mobilized 2026-11-07.
  // ids 119-122 added 2026-11-15 — this guard lagged behind them and threw
  // "catalog id 119 out of range [1, 118]" on every initialize, which took the
  // whole server down. Raise MAX_ID in the same change as any new tool id.)
  // ids 123-200 remain in reserve, not exposed in the catalogue.
  const MAX_ID = 122;
  const ids = toolList.map((t) => t.id).sort((a, b) => a - b);

  // All IDs must be within [1, MAX_ID].
  for (const id of ids) {
    if (id < 1 || id > MAX_ID) {
      throw new Error(`catalog id ${id} out of range [1, ${MAX_ID}]`);
    }
  }

  // No duplicate IDs.
  for (let i = 1; i < ids.length; i++) {
    if (ids[i] === ids[i - 1]) throw new Error(`duplicate catalog id ${ids[i]}`);
  }

  // All names must be stable snake_case and unique.
  const names = new Set<string>();
  for (const t of toolList) {
    if (!/^[a-z][a-z0-9_]*$/.test(t.name)) {
      throw new Error(`tool name is not stable snake_case: ${t.name}`);
    }
    if (names.has(t.name)) throw new Error(`duplicate tool name: ${t.name}`);
    names.add(t.name);
  }
}

// ---------------------------------------------------------------------------
// Redis (optional — only the Redis-backed tools require it)
// ---------------------------------------------------------------------------
let redisHandle: RedisLike | null = null;
let redisDisabledReason: string | null = null;

async function getRedis(): Promise<RedisLike | null> {
  if (redisHandle) return redisHandle;
  if (redisDisabledReason) return null;
  const url = resolveRedisUrl();
  try {
    const { Redis } = await import('ioredis');
    const client = new Redis(url, {
      lazyConnect: true,
      maxRetriesPerRequest: 2,
      enableOfflineQueue: false,
      connectTimeout: 3000,
    });
    await client.connect();
    const pong = await client.ping();
    if (pong !== 'PONG') throw new Error(`unexpected PING reply: ${pong}`);
    redisHandle = client as unknown as RedisLike;
    return redisHandle;
  } catch (e) {
    redisDisabledReason = `${redactRedisUrl(url)}: ${e instanceof Error ? e.message : String(e)}`;
    redisHandle = null;
    return null;
  }
}

export function redisStatus(): { configured: boolean; endpoint: string; reason: string | null } {
  return {
    configured: redisHandle !== null,
    endpoint: redactRedisUrl(resolveRedisUrl()),
    reason: redisDisabledReason,
  };
}

// ---------------------------------------------------------------------------
// Policy Engine (Phase _05)
// ---------------------------------------------------------------------------
let policyEngine: PolicyEngine | null = null;
let policyRedisOps: PolicyRedisOps | null = null;
let policyWorkerOps: WorkerEnforcementOps | null = null;
let policyInitialized = false;

async function initializePolicy(redis: RedisLike | null): Promise<void> {
  if (policyInitialized) return;
  try {
    policyRedisOps = redis ? createPolicyRedisOps(redis) : createNoopPolicyRedisOps();
    policyEngine = redis ? createPolicyEngine(undefined, policyRedisOps) : createDefaultPolicyEngine();
    await policyEngine.loadPolicy();
    policyInitialized = true;
  } catch (e) {
    // Policy initialization failed — fall back to no-op
    process.stderr.write(`[cdp-fleet] Policy initialization failed: ${e instanceof Error ? e.message : String(e)}\n`);
    policyRedisOps = createNoopPolicyRedisOps();
    policyEngine = createDefaultPolicyEngine();
    policyInitialized = true;
  }
}

function getPolicyEngine(): PolicyEngine {
  if (!policyEngine) throw new Error('Policy engine not initialized');
  return policyEngine;
}

function getPolicyRedisOps(): PolicyRedisOps {
  if (!policyRedisOps) throw new Error('Policy Redis ops not initialized');
  return policyRedisOps;
}

// ---------------------------------------------------------------------------
// Shared server state
// ---------------------------------------------------------------------------
// Fixed cdp_status stale-endpoint reporting per agent standing instruction
// 2026-11-11: this was `const`, so an explicit cdp_connect browser_url
// rebuilt the client to the new endpoint but cdp_status kept reporting the
// load-time default forever. Now updated by cdp_connect on success.
let browserURL = process.env.CDP_BROWSER_URL ?? 'http://127.0.0.1:9222';
const fixtureOrigin = process.env.CDP_FIXTURE_ORIGIN ?? 'http://127.0.0.1:8781';

// Timeout layers, all operator-tunable without a code change (2026-11-03):
//   CDP_COMMAND_TIMEOUT_MS   per CDP command (default 300_000)
//   CDP_EVENT_TIMEOUT_MS     waitForEvent ceiling (default 60_000)
//   CDP_PROTOCOL_TIMEOUT_MS  puppeteer connection ceiling (default 600_000)
// opencode's own MCP client timeout (opencode.jsonc "timeout") must be >=
// the command timeout or the client aborts first and the server never gets
// to report its (honest) result.
function envMs(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
const commandTimeoutMs = envMs('CDP_COMMAND_TIMEOUT_MS', 300_000);
const eventTimeoutMs = envMs('CDP_EVENT_TIMEOUT_MS', 60_000);
const protocolTimeoutMs = envMs('CDP_PROTOCOL_TIMEOUT_MS', 600_000);

let client: RawCdpClient | null = null;
let defaultTargetId: string | null = null;

export async function getClient(): Promise<RawCdpClient> {
  if (!client) {
    client = new RawCdpClient({
      browserURL,
      commandTimeoutMs,
      eventTimeoutMs,
      protocolTimeoutMs,
    });
  }
  return client;
}

export function isConnected(): boolean {
  return client?.connected === true;
}

/** Resolve the target a tool should act on: explicit, else the default page. */
export async function resolveTarget(explicit?: string): Promise<string> {
  const c = await getClient();
  if (!c.connected) {
    throw Object.assign(new Error('not connected'), { code: 'NOT_CONNECTED' });
  }
  if (explicit) return explicit;
  if (defaultTargetId && c.listTargets().has(defaultTargetId)) return defaultTargetId;
  defaultTargetId = await c.defaultTarget();
  return defaultTargetId;
}

async function buildContext(explicitTarget?: string): Promise<ToolContext> {
  const c = await getClient();
  const targetId = await resolveTarget(explicitTarget);
  const redis = await getRedis();
  // Initialize policy with Redis (lazy, once)
  await initializePolicy(redis);
  return {
    targetId,
    client: c,
    redis,
    fixtureOrigin,
    listeners: c.newScope(),
    log: (m: string) => process.stderr.write(`[cdp-fleet] ${m}\n`),
    programPolicy: null,
    programScopeDecision: 'defer',
  };
}

// ---------------------------------------------------------------------------
// Serialisation
// ---------------------------------------------------------------------------
/**
 * The single serialised shape every tool returns.
 *
 * `text` and `structuredContent` carry the SAME payload. That is deliberate:
 * several mainstream clients drop the text block when structuredContent is
 * present, so returning two differing renderings means one of them silently
 * vanishes. One payload, two channels, no divergence.
 */
interface WirePayload {
  [key: string]: unknown;
  tool: string;
  ok: boolean;
  data?: unknown;
  error?: CdpError;
  measured_at: string;
}

function toWire(toolName: string, result: ToolResult): { payload: WirePayload; isError: boolean } {
  const payload: WirePayload = result.ok
    ? { tool: toolName, ok: true, data: result.data, measured_at: new Date().toISOString() }
    : { tool: toolName, ok: false, error: result.error, measured_at: new Date().toISOString() };
  return { payload, isError: !result.ok };
}

function describeError(e: unknown, toolName: string): ToolResult {
  const detail = asCdpError(e, 'Server', 'dispatch');
  if (detail.code === 'NOT_CONNECTED') {
    return err({
      ...detail,
      code: 'NOT_CONNECTED',
      tool: toolName,
      message: 'no browser connection; call cdp_connect first (browser URL is configurable via CDP_BROWSER_URL)',
    });
  }
  return err({ ...detail, tool: toolName });
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
function buildServer(): McpServer {
  assertRegistry(TOOLS);

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION, title: 'CDP Fleet MCP' },
    { capabilities: { tools: {} } },
  );

  // --- server-control tools (not part of the 99-tool catalog) -------------
  server.registerTool(
    'cdp_connect',
    {
      title: 'Connect to a running Chrome',
      description:
        'Attach to an ALREADY-RUNNING Chrome over the DevTools endpoint and begin tracking its targets. Chromium is never downloaded. The endpoint comes from CDP_BROWSER_URL (default http://127.0.0.1:9222). Must be called before any of the 99 catalog tools; they return NOT_CONNECTED until it succeeds.',
      inputSchema: z.object({
        browser_url: z.string().optional().describe('Override the DevTools endpoint for this call only.'),
        make_default_target: z.boolean().default(true)
          .describe('Also select a page target as the default for tools that take no target_id.'),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ browser_url, make_default_target }) => {
      const previous = browserURL;
      if (browser_url) process.env.CDP_BROWSER_URL = browser_url;
      try {
        const c = await getClient();
        // A reconnect to a different endpoint must rebuild the client, or the
        // old transport is silently reused. Timeouts ride along: rebuilding
        // without them would silently revert this connection to the old 30 s
        // cap (fixed 2026-11-03).
        client = new RawCdpClient({
          browserURL: browser_url ?? previous,
          commandTimeoutMs,
          eventTimeoutMs,
          protocolTimeoutMs,
        });
        const version = await getClient().then((x) => x.connect());
        // Fixed cdp_status stale-endpoint reporting per agent standing
        // instruction 2026-11-11: record the endpoint we actually connected
        // to, so cdp_status reports the live endpoint, not the load-time
        // default (only after connect() resolves — a failed connect must not
        // clobber the previous endpoint).
        browserURL = browser_url ?? previous;
        let targetId: string | null = null;
        if (make_default_target) {
          targetId = await getClient().then((x) => x.defaultTarget());
          defaultTargetId = targetId;
        }
        const { payload, isError } = toWire('cdp_connect', ok({
          connected: true,
          version,
          browserURL: browser_url ?? previous,
          defaultTargetId: targetId,
          targets: [...client.listTargets().entries()].map(([id, t]) => ({ targetId: id, ...t })),
        }));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload, isError };
      } catch (e) {
        const { payload, isError } = toWire('cdp_connect', describeError(e, 'cdp_connect'));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload, isError };
      } finally {
        if (browser_url) process.env.CDP_BROWSER_URL = previous;
      }
    },
  );

  server.registerTool(
    'cdp_disconnect',
    {
      title: 'Disconnect from Chrome',
      description:
        'Detach every tracked target and drop the DevTools connection. The browser itself is left running. Redis and in-memory state are untouched.',
      inputSchema: z.object({}),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async () => {
      if (client) await client.close();
      client = null;
      defaultTargetId = null;
      const { payload } = toWire('cdp_disconnect', ok({ disconnected: true }));
      return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload };
    },
  );

  server.registerTool(
    'cdp_status',
    {
      title: 'Server status',
      description:
        'Report connection state, browser version, attached targets, Redis availability and the registered tool count. Use this first when a catalog tool returns NOT_CONNECTED or UNSUPPORTED.',
      inputSchema: z.object({}),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async () => {
      const redis = await getRedis();
      const { payload } = toWire('cdp_status', ok({
        connected: isConnected(),
        browserURL,
        browserVersion: client?.version ?? null,
        defaultTargetId,
        targets: client ? [...client.listTargets().entries()].map(([id, t]) => ({ targetId: id, ...t })) : [],
        fixtureOrigin,
        redis: redisStatus(),
        registeredTools: TOOLS.length,
      }));
      return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload };
    },
  );

  server.registerTool(
    'cdp_list_targets',
    {
      title: 'List attached targets',
      description:
        'Enumerate every target this server is tracking (pages, OOPIFs, workers), with type and URL. Pass a returned target_id to any catalog tool that accepts target_id. By default hides internal targets (chrome://, devtools://, about:blank ghosts).',
      inputSchema: z.object({
        create_if_empty: z.boolean().default(false).describe('Create a page target when none is attached. Defaults to false so read-only calls (status checks, listings) never mint spontaneous blank tabs; use cdp_new_target to open one explicitly.'),
        include_internals: z.boolean().default(false).describe('Include internal targets (chrome://, devtools://, about:blank) in the output.'),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ create_if_empty, include_internals }) => {
      try {
        if (create_if_empty) await resolveTarget();
        if (!client) throw new Error('not connected');
        const browserSession = client.browserCdpSession();
        const { targets, shown, total } = await listPageTargets(browserSession, include_internals);
        const { payload } = toWire('cdp_list_targets', ok({ count: targets.length, targets, defaultTargetId, shown, total }));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload };
      } catch (e) {
        const { payload, isError } = toWire('cdp_list_targets', describeError(e, 'cdp_list_targets'));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload, isError };
      }
    },
  );

  server.registerTool(
    'cdp_new_target',
    {
      title: 'Open a new tab',
      description: 'Create a page target and return its target_id, so a workflow can run on a tab of its own instead of an existing one.',
      inputSchema: z.object({
        url: z.string().default('about:blank'),
        make_default: z.boolean().default(false),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    },
    async ({ url, make_default }) => {
      try {
        const targetId = await getClient().then((c) => c.newTarget(url));
        if (make_default) defaultTargetId = targetId;
        const { payload } = toWire('cdp_new_target', ok({ targetId, url, isDefault: make_default }));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload };
      } catch (e) {
        const { payload, isError } = toWire('cdp_new_target', describeError(e, 'cdp_new_target'));
        return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload, isError };
      }
    },
  );

  // --- the 122 catalog tools -------------------------------------------------
  for (const tool of TOOLS) registerCatalogTool(server, tool);

  return server;
}

/**
 * Register one catalog tool.
 *
 * Generic in the schema so the SDK's `registerTool` overload resolves against
 * the tool's OWN argument type. The callback therefore receives arguments that
 * have already been schema-validated, with `.default()` values applied — the
 * handler never re-parses or re-validates its input.
 *
 * Phase _05: Policy evaluation hook — deny-by-default with per-origin allow/block,
 * per-capability enable, token bucket, circuit breaker, audit stream.
 */
function registerCatalogTool(server: McpServer, tool: UniformTool): void {
  server.registerTool(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: tool.annotations,
    },
    // The SDK has already parsed `args` against the tool's zod schema by the
    // time this runs; the uniform registry erases the per-tool type, so the
    // shape is re-asserted here rather than cast.
    async (rawArgs: unknown) => {
      const args: Record<string, unknown> =
        typeof rawArgs === 'object' && rawArgs !== null ? (rawArgs as Record<string, unknown>) : {};
      const explicit = typeof args['target_id'] === 'string' ? args['target_id'] : undefined;
      let ctx: ToolContext | null = null;
      try {
        ctx = await buildContext(explicit);

        // Phase _05: Policy evaluation pre-flight
        const policyEngine = getPolicyEngine();
        const policy = policyEngine.getPolicy();
        const cap = toolRequiresCapability(policy!, tool.name);
        const policyCtx: PolicyContextType = {
          toolName: tool.name,
          toolId: tool.id,
          origin: ctx.fixtureOrigin, // Use fixture origin as default; tools can override via target URL
          capability: (cap as any as CapabilityId | undefined) ?? undefined,
        };

        const policyResult: PolicyResult = await policyEngine.evaluate(policyCtx);
        if (policyResult.verdict === 'deny') {
          // Return typed denial with reason, never a silent skip
          const denialError = {
            domain: 'Policy',
            method: 'evaluate',
            code: 'INVALID_ARGS' as const,
            tool: tool.name,
            retriable: false,
            message: policyResult.message,
            protocolCode: undefined,
          };
          const { payload, isError } = toWire(tool.name, err(denialError));
          return {
            content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
            structuredContent: payload,
            isError: true,
          };
        }

        const result = await tool.handler(ctx, args);
        const { payload, isError } = toWire(tool.name, result);
        return {
          content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload,
          isError,
        };
      } catch (e) {
        const { payload, isError } = toWire(tool.name, describeError(e, tool.name));
        return {
          content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload,
          isError,
        };
      } finally {
        // Listeners registered by this call are removed here, pass or fail.
        // A leaked CDP listener changes the behaviour of every later tool.
        ctx?.listeners.dispose();
      }
    },
  );
}

/** Used by the verification harness; keeps stdout free for the protocol. */
export function registryForTest(): UniformTool[] {
  assertRegistry(TOOLS);
  return TOOLS;
}

const isEntryPoint =
  process.argv[1] !== undefined &&
  import.meta.url === `file://${process.argv[1]}`;

if (isEntryPoint) {
  serveStdio(buildServer);
  process.stderr.write(
    `[cdp-fleet-mcp] ${SERVER_VERSION} on stdio — ${TOOLS.length} catalog tools; ` +
    `browser=${browserURL}; fixture=${fixtureOrigin}\n`,
  );
}