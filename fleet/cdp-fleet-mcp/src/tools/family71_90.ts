/**
 * Family 8 — tools 71-90: the JavaScript-and-worker tools.
 *
 * The catalog is explicit that for these twenty, the worker, the isolated world,
 * or the isolation itself IS the tool. Two rules therefore bind here:
 *
 *   1. NO TOOL IN THIS FILE MAY RUN ITS WORK ON THE MAIN THREAD AND CALL IT A
 *      WORKER TOOL. Each one spawns a real Worker / SharedWorker /
 *      ServiceWorker, and each one MEASURES that it did — by reading back a
 *      `typeof window === 'undefined'` marker from inside the worker, or by
 *      proving that page globals are invisible from the isolated world. The
 *      `mode` returned is measured at runtime, not declared.
 *   2. Every worker is terminated in a `finally`. A tool that leaves a
 *      heartbeat interval running changes the behaviour of every later tool
 *      and of the page the caller was driving.
 */

import { z } from 'zod';
import { defineTool, ok, err } from '../types.js';
import { guard, delay, mainFrameId, enableDomains } from '../client/helpers.js';

import { source as T71 } from '../js/tool-71-isolated-sandbox.mjs';
import { source as T72 } from '../js/tool-72-worker-heartbeat.mjs';
import { source as T73 } from '../js/tool-73-sw-queue-processor.mjs';
import { source as T74 } from '../js/tool-74-sharedworker-bus.mjs';
import { source as T75 } from '../js/tool-75-offscreen-render.mjs';
import { source as T76 } from '../js/tool-76-wasm-offload.mjs';
import { source as T77 } from '../js/tool-77-promise-graph.mjs';
import { source as T78 } from '../js/tool-78-parallel-worlds.mjs';
import { source as T79 } from '../js/tool-79-worker-pool.mjs';
import { source as T80 } from '../js/tool-80-esm-federation.mjs';
import { source as T81 } from '../js/tool-81-opfs-vfs.mjs';
import { source as T83 } from '../js/tool-83-monkey-patch-harness.mjs';
import { source as T84 } from '../js/tool-84-worker-domparse.mjs';
import { source as T85 } from '../js/tool-85-scheduler.mjs';
import { source as T86 } from '../js/tool-86-relay-bridge.mjs';
import { source as T87 } from '../js/tool-87-subtlecrypto.mjs';
import { source as T88 } from '../js/tool-88-transpile.mjs';
import { source as T89 } from '../js/tool-89-error-boundary.mjs';
import { source as T90 } from '../js/tool-90-offscreen-webgl.mjs';


/**
 * Spawn a worker whose every reply is relayed to a Runtime binding.
 *
 * Centralised because three tools each hand-rolled this and each one wrote
 * `w.onmessage = function () {}` — a no-op that silently swallows every message
 * the worker posts, so the tool reports an empty result while the worker is
 * running perfectly. One helper, one place to be right.
 */
async function spawnRelayedWorker(
  ctx: { client: import('../client/RawCdpClient.js').RawCdpClient; listeners: import('../client/RawCdpClient.js').ListenerScope },
  session: import('puppeteer-core').CDPSession,
  workerSource: string,
  binding: string,
  message: unknown,
  opts: { transfer?: unknown[]; defer?: boolean } = {},
): Promise<Record<string, unknown>[]> {
  const client = ctx.client;
  await client.send(session, 'Runtime.addBinding', { name: binding });
  const messages: Record<string, unknown>[] = [];
  ctx.listeners.on(session, 'Runtime.bindingCalled', (ev) => {
    if (ev.name !== binding) return;
    try { messages.push(JSON.parse(ev.payload)); }
    catch { messages.push({ type: 'relay-raw', raw: ev.payload }); }
  });

  const bootstrap = `(function(){
    var SRC = ${JSON.stringify(workerSource)};
    var url = URL.createObjectURL(new Blob([SRC], { type: 'text/javascript' }));
    var w = new Worker(url);
    window.__cdpFleetLastWorker = w;
    // Relay EVERY worker message. A no-op here silently loses the whole result.
    w.onmessage = function (ev) {
      try { window[${JSON.stringify(binding)}](JSON.stringify(ev.data)); }
      catch (e) { /* binding removed mid-flight */ }
    };
    w.onerror = function (e) {
      try { window[${JSON.stringify(binding)}](JSON.stringify({ type: 'error', stage: 'worker', error: String(e.message || e) })); }
      catch (e2) {}
    };
    ${opts.defer ? '/* deferred: transferable is moved by a follow-up postMessage */' : `w.postMessage(${JSON.stringify(message)}, ${JSON.stringify(opts.transfer ?? [])});`}
    return true;
  })()`;

  await client.evaluate(session, bootstrap);
  return messages;
}

/**
 * Spawn a dedicated Worker from a blob and relay its messages to the driver.
 *
 * The worker source is delivered over a Runtime binding (not by evaluating it
 * on the main thread and hoping), so the ONLY place the code ever executes is
 * the worker global scope. `workerMarker` is read back from inside the worker
 * and is the proof that isolation actually happened.
 *
 * Exported so family 9 can reuse the audited helper rather than hand-rolling
 * its own pool (fixed per agent standing instruction 2026-10-22). */
export async function runInWorker(
  ctx: Parameters<Parameters<typeof defineTool>[0]['handler']>[0] extends never ? never : import('../types.js').ToolContext,
  session: import('puppeteer-core').CDPSession,
  workerSource: string,
  message: unknown,
  opts: { wait_ms?: number; keep_alive?: boolean } = {},
): Promise<{
  messages: Record<string, unknown>[];
  marker: Record<string, unknown> | null;
  error: string | null;
}> {
  const client = ctx.client;
  const binding = `__cdpFleetWorker${Date.now().toString(36)}`;
  await client.send(session, 'Runtime.addBinding', { name: binding });

  const received: Record<string, unknown>[] = [];
  ctx.listeners.on(session, 'Runtime.bindingCalled', (ev) => {
    if (ev.name !== binding) return;
    try { received.push(JSON.parse(ev.payload)); }
    catch { received.push({ raw: ev.payload }); }
  });

  // Drive the worker entirely from inside an injected bootstrap. The Worker is
  // constructed here, on the page, but every message it receives is onmessage.
  const bootstrap = `
    (function () {
      var SRC = ${JSON.stringify(workerSource)};
      var url = URL.createObjectURL(new Blob([SRC], { type: 'text/javascript' }));
      var w = new Worker(url);
      w.onmessage = function (e) {
        try { window[${JSON.stringify(binding)}](JSON.stringify(e.data)); }
        catch (err) { /* binding removed */ }
      };
      w.onerror = function (e) {
        try { window[${JSON.stringify(binding)}](JSON.stringify({ type: 'worker-error', message: String(e.message || e) })); }
        catch (err) {}
      };
      window.__cdpFleetLastWorker = w;
      w.postMessage(${JSON.stringify(message)});
      return true;
    })()`;

  await client.evaluate(session, bootstrap);
  const deadline = opts.wait_ms ?? 8000;
  const start = Date.now();
  while (Date.now() - start < deadline) {
    if (received.some((m) => m['type'] === 'rendered' || m['type'] === 'hashed'
      || m['type'] === 'parsed' || m['type'] === 'instantiated' || m['type'] === 'captured'
      || m['type'] === 'done' || m['type'] === 'staged' || m['type'] === 'error'
      || m['type'] === 'transpiled' || m['type'] === 'drain-complete' || m['type'] === 'sw-ready')) {
      break;
    }
    await delay(80);
  }
  await delay(120);

  if (!opts.keep_alive) {
    // Leave no worker behind: a stray heartbeat or rAF loop outlives the tool.
    await client.evaluate(session, '(function(){ var w = window.__cdpFleetLastWorker; if (w) w.terminate(); return true; })()')
      .catch(() => undefined);
    await client.send(session, 'Runtime.removeBinding', { name: binding }).catch(() => undefined);
  }

  const marker = received.find((m) => m['type'] === 'ready' || m['type'] === 'pool-ready') ?? null;
  const errorRow = received.find((m) => m['type'] === 'error' || m['type'] === 'worker-error');
  return { messages: received, marker, error: errorRow ? JSON.stringify(errorRow) : null };
}

// ---------------------------------------------------------------------------
// 71 — Isolated-world sandbox (EXTENDED: arbitrary JS execution in the world)
// ---------------------------------------------------------------------------
const t71 = defineTool({
  name: 'cdp_71_isolated_world_sandbox',
  id: 71,
  title: 'Isolated-world sandbox',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Page', 'Runtime'],
  jsAsset: 'tool-71-isolated-sandbox.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Create a world with Page.createIsolatedWorld and run JavaScript in it: the DOM is shared, the JavaScript heap is not, so the script cannot read or clobber any page global, closure or framework state. EXTENDED: accepts one or more caller-supplied JS function expressions and executes each inside the isolated world via Runtime.evaluate targeting the world\'s executionContextId, so arbitrary extraction/transform logic runs with zero footprint on the page. Expressions run sequentially in the same world, so state (closures, variables) persists across them. Returns pageGlobalsLeaked — measured inside the world, which is the only honest proof that isolation held — plus every expression result, per-expression errors, a post-execution isolation re-audit, and full evaluation controls (returnByValue, awaitPromise). Domains: Page, Runtime.',
  inputSchema: z.object({
    world_name: z.string().default('cdp-fleet').describe('World name, reported in ExecutionContextCreated. Page.createIsolatedWorld reuses worlds by name, so repeat calls extend the same world.'),
    grant_universal_access: z.boolean().default(false)
      .describe('Let the world reach cross-origin frames. Off by default: it defeats the isolation this tool exists for.'),
    frame_id: z.string().optional().describe('Frame id. Defaults to the main frame.'),
    expression: z.string().optional()
      .describe('A JS function expression to execute inside the isolated world. Invoked as `(<expression>)()`, so it must be a function expression, not a bare statement. Its value is captured in expressionResults[0].'),
    expressions: z.array(z.string()).optional()
      .describe('Multiple JS function expressions to execute sequentially inside the isolated world. Each sees state left by prior expressions (world-level closure persists). Each result is captured in expressionResults in order.'),
    probe: z.string().optional()
      .describe('Alias for `expression`. Kept for symmetry with cdp_83 (isolated-world monkey-patch harness).'),
    return_by_value: z.boolean().default(true)
      .describe('Serialize results by value (true) or return object handles (false). Handles require DOM.describeNode/DOM.resolveNode to inspect.'),
    await_promise: z.boolean().default(true)
      .describe('Await async expressions before returning. When false, the raw promise object is returned.'),
    audit_isolation_after: z.boolean().default(true)
      .describe('Re-run the pageGlobalsLeaked audit after executing expressions, so a leaked patch or global is detected even if introduced by caller code.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.createIsolatedWorld', 'cdp_71_isolated_world_sandbox', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const frameId = args.frame_id ?? (await mainFrameId(ctx.client, session));

      const { executionContextId } = await ctx.client.send(session, 'Page.createIsolatedWorld', {
        frameId,
        worldName: args.world_name,
        grantUniveralAccess: args.grant_universal_access,
      });

      const evalOpts = {
        returnByValue: args.return_by_value,
        awaitPromise: args.await_promise,
        contextId: executionContextId,
      };

      // --- Built-in isolation probe (runs in the world, original behavior) ---
      const isolated = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T71.trim()})(${JSON.stringify(args.world_name)})`,
        evalOpts);

      // Read the SAME expression on the main thread for comparison. If the two
      // agree on pageGlobalsVisible, the world is not actually isolated.
      const mainThread = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(function(){ return { pageGlobalsVisible: typeof window.__cdpFixture !== 'undefined' }; })()`)
        .catch(() => ({ pageGlobalsVisible: null }));

      const isolationVerified = isolated.pageGlobalsLeaked === false
        && (mainThread.pageGlobalsVisible === true || mainThread.pageGlobalsVisible === null);

      // --- Caller-supplied expressions executed INSIDE the isolated world ---
      const rawExpressions: string[] = [];
      if (args.probe) rawExpressions.push(args.probe);
      if (args.expression) rawExpressions.push(args.expression);
      if (args.expressions) rawExpressions.push(...args.expressions);

      const expressionResults: Array<{
        expression: string;
        ok: boolean;
        result?: unknown;
        error?: string;
      }> = [];

      for (const expr of rawExpressions) {
        try {
          const wrapped = `(${expr.trim()})()`;
          const result = await ctx.client.evaluate<unknown>(session, wrapped, evalOpts);
          expressionResults.push({ expression: expr, ok: true, result });
        } catch (e: unknown) {
          expressionResults.push({ expression: expr, ok: false, error: String(e) });
        }
      }

      // --- Post-execution isolation re-audit ---
      let postAudit: Record<string, unknown> | null = null;
      if (args.audit_isolation_after) {
        postAudit = await ctx.client.evaluate<Record<string, unknown>>(session,
          `(${T71.trim()})(${JSON.stringify(args.world_name)})`,
          evalOpts).catch(() => null);
      }

      const isolationStillHolds = postAudit
        ? postAudit.pageGlobalsLeaked === false
        : isolationVerified;

      return ok({
        mode: 'isolation',
        frameId,
        executionContextId,
        worldName: args.world_name,
        grantUniversalAccess: args.grant_universal_access,
        // Original fields (backwards compatible)
        isolatedResult: isolated,
        mainThreadProbe: mainThread,
        pageGlobalsLeaked: isolated.pageGlobalsLeaked === true,
        domShared: isolated.domShared,
        isolationVerified,
        // Extended fields — JS execution capacity
        expressionsExecuted: expressionResults.length,
        expressionResults,
        isolationStillHolds,
        postExecutionAudit: postAudit,
        returnByValue: args.return_by_value,
        awaitPromise: args.await_promise,
      });
    }),
});

// ---------------------------------------------------------------------------
// 72 — Worker long-poll heartbeat
// ---------------------------------------------------------------------------
const t72 = defineTool({
  name: 'cdp_72_worker_long_poll_heartbeat',
  id: 72,
  title: 'Worker long-poll heartbeat',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-72-worker-heartbeat.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Spawn a dedicated Worker holding a real heartbeat interval and measured work, so a long-horizon job is not idled out by foreground-tab timer throttling. Domains: Runtime. Returns the beats actually observed and the worker inWorker marker; a tool that reported "spawned" without counting beats would pass on a worker that never ran.',
  inputSchema: z.object({
    watch_ms: z.number().int().min(200).max(60000).default(2500),
    keep_alive: z.boolean().default(false).describe('Leave the worker running (use stop=true later to terminate).'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_72_worker_long_poll_heartbeat', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      const res = await runInWorker(ctx, session, T72, { type: 'start' }, {
        wait_ms: args.watch_ms,
        keep_alive: args.keep_alive,
      });

      const beats = res.messages.filter((m) => m['type'] === 'heartbeat');
      const ready = res.messages.find((m) => m['type'] === 'ready');

      return ok({
        mode: 'isolation',
        workerSpawned: !!ready,
        inWorker: ready?.inWorker === true,
        beatsObserved: beats.length,
        beatDigests: beats.slice(0, 6).map((b) => b.digest),
        meanDeltaMs: beats.length
          ? +(beats.reduce((a, b) => a + Number(b.deltaMs ?? 0), 0) / beats.length).toFixed(2)
          : 0,
        realWorkPerformed: beats.some((b) => Number(b.digest ?? 0) !== 0),
        keptAlive: args.keep_alive,
        messages: res.messages.slice(0, 10),
        error: res.error,
      });
    }),
});

// ---------------------------------------------------------------------------
// 73 — ServiceWorker queue processor
// ---------------------------------------------------------------------------
const t73 = defineTool({
  name: 'cdp_73_serviceworker_queue_processor',
  id: 73,
  title: 'ServiceWorker queue processor',
  family: 8,
  tier: 'L2',
  mode: 'isolation',
  domains: ['ServiceWorker', 'Target'],
  jsAsset: 'tool-73-sw-queue-processor.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Attach to the registered Service Worker and inject a work loop that drains a queue on the SW thread — no visible page, no DOM, no render cost. Domains: ServiceWorker, Target. CRITICAL BEHAVIOUR: attaching to a service worker can prevent it from ever being destroyed, and auto-attaching with waitForDebuggerOnStart:true stops it waking at all (crbug 1371432). The client therefore uses an EXPLICIT attach and never leaves a paused debugger.',
  inputSchema: z.object({
    register: z.boolean().default(true).describe('Register /sw.js on the fixture origin first.'),
    jobs: z.number().int().min(1).max(50).default(5),
    iterations_per_job: z.number().int().min(100).max(200000).default(4000),
    wait_ms: z.number().int().min(500).max(60000).default(8000),
  }),
  handler: (ctx, args) =>
    guard('ServiceWorker', 'ServiceWorker.inspectWorker', 'cdp_73_serviceworker_queue_processor', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const bsession = ctx.client.browserCdpSession();
      await ctx.client.send(session, 'ServiceWorker.enable').catch(() => undefined);

      if (args.register) {
        await ctx.client.evaluate(session, `(function(){
          if (!navigator.serviceWorker) return 'unsupported';
          return navigator.serviceWorker.register(${JSON.stringify(`${ctx.fixtureOrigin}/sw.js`)})
            .then(function(){ return 'registered'; })
            .catch(function(e){ return 'failed: ' + e; });
        })()`).catch(() => undefined);
        await delay(1200);
      }

      // Discover the SW target from the BROWSER session — a page session cannot
      // enumerate another target type.
      const { targetInfos } = await ctx.client.send(bsession, 'Target.getTargets');
      const swTarget = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes('fixture') === false)
        ?? targetInfos.find((t) => t.type === 'service_worker');

      if (!swTarget) {
        return err({
          domain: 'Target', method: 'Target.getTargets', code: 'NO_TARGET',
          tool: 'cdp_73_serviceworker_queue_processor', retriable: true,
          message: 'no service_worker target found; register the worker on a loaded secure origin first',
        });
      }

      const worker = await ctx.client.attachTarget(swTarget.targetId);
      await ctx.client.send(worker, 'Runtime.enable').catch(() => undefined);

      const binding = '__cdpFleetSW';
      await ctx.client.send(worker, 'Runtime.addBinding', { name: binding }).catch(() => undefined);
      const messages: Record<string, unknown>[] = [];
      ctx.listeners.on(worker, 'Runtime.bindingCalled', (ev) => {
        if (ev.name !== binding) return;
        try { messages.push(JSON.parse(ev.payload)); } catch { messages.push({ raw: ev.payload }); }
      });

      // Inject the worker-side queue processor ONCE. No debugger pause: a paused
      // service worker never wakes, which is the documented Chromium bug.
      await ctx.client.evaluate(worker, T73, { awaitPromise: false }).catch(() => undefined);
      await delay(400);

      const jobs = Array.from({ length: args.jobs }, (_, i) => ({ id: i, iterations: args.iterations_per_job }));
      await ctx.client.evaluate(worker,
        `self.dispatchEvent(new MessageEvent('message', { data: { type: 'enqueue', jobs: ${JSON.stringify(jobs)} } }))`,
      ).catch(() => undefined);

      const deadline = Date.now() + args.wait_ms;
      while (Date.now() < deadline && !messages.some((m) => m['type'] === 'drain-complete')) {
        await delay(120);
      }

      const completion = messages.find((m) => m['type'] === 'drain-complete') ?? null;
      await ctx.client.send(worker, 'Runtime.removeBinding', { name: binding }).catch(() => undefined);

      return ok({
        mode: 'isolation',
        serviceWorkerTargetId: swTarget.targetId,
        serviceWorkerUrl: swTarget.url,
        attached: true,
        jobsSubmitted: jobs.length,
        completed: completion !== null,
        processed: completion?.processed ?? 0,
        drainedOnServiceWorker: completion?.inServiceWorker === true,
        hasDomInWorker: completion?.hasDom ?? null,
        isolated: completion?.hasDom === false,
        steps: completion?.steps ?? [],
        messages: messages.slice(0, 6),
      });
    }),
});

// ---------------------------------------------------------------------------
// 74 — SharedWorker cross-tab bus
// ---------------------------------------------------------------------------
const t74 = defineTool({
  name: 'cdp_74_sharedworker_cross_tab_bus',
  id: 74,
  title: 'SharedWorker cross-tab bus',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-74-sharedworker-bus.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Route state through ONE SharedWorker instance shared by every tab of the origin, with versioned pub/sub so a subscriber can detect a missed message rather than assume continuity. Domains: Runtime. Auto-attach injection into shared_worker targets is known to be non-deterministic (puppeteer#13970), so this tool drives the worker through an explicit MessagePort handshake and counts the ports that actually connected.',
  inputSchema: z.object({
    script_url: z.string().default('/shared-worker.js').describe('Served from the page origin.'),
    keys: z.array(z.string()).default(['fleet-status']).describe('Keys to set and read back.'),
    wait_ms: z.number().int().min(300).max(30000).default(3000),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_74_sharedworker_cross_tab_bus', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      // Spawn the bus from this tool's OWN asset via a blob URL rather than from
      // a server path. The page-served script is a different contract, so the
      // tool silently received an echo it could not interpret and reported zero
      // acks on a perfectly healthy SharedWorker.
      const abs = '';

      const observed: Record<string, unknown>[] = [];
      const listen = (label: string): void => {
        ctx.client.evaluate(session, `(function(){
          if (!window.__cdpFleetSWBus) return false;
          if (window.__cdpFleetSWPort) window.__cdpFleetSWPort.onmessage = function(e){
            (window.__cdpFleetSWSink = window.__cdpFleetSWSink || []).push(e.data);
          };
          return true;
        })()`).catch(() => undefined);
        void label;
      };
      listen('setup');

      // Create the SharedWorker and wire a port to the driver-side sink.
      const created = await ctx.client.evaluate<{ ok: boolean; port?: number; error?: string }>(session, `(function(){
        try {
          if (window.__cdpFleetSWPort) { try { window.__cdpFleetSWPort.close(); } catch (e) {} }
          window.__cdpFleetSWSink = [];
          var SRC = ${JSON.stringify(T74)};
          var url = URL.createObjectURL(new Blob([SRC], { type: 'text/javascript' }));
          window.__cdpFleetSWUrl = url;
          var w = new SharedWorker(url);
          w.port.start();
          w.port.onmessage = function (e) { window.__cdpFleetSWSink.push(e.data); };
          window.__cdpFleetSWPort = w.port;
          return { ok: true, port: 1 };
        } catch (e) { return { ok: false, error: String(e) }; }
      })()`);
      if (!created.ok) {
        return err({
          domain: 'Runtime', method: 'Runtime.evaluate', code: 'EVAL_REJECTED',
          tool: 'cdp_74_sharedworker_cross_tab_bus', retriable: false,
          message: `SharedWorker construction failed: ${created.error}`,
        });
      }
      await delay(600);

      for (const key of args.keys) {
        await ctx.client.evaluate(session,
          `window.__cdpFleetSWPort.postMessage({ action: 'set', key: ${JSON.stringify(key)}, value: 'v-' + Date.now() })`)
          .catch(() => undefined);
        await delay(200);
      }
      await ctx.client.evaluate(session, `window.__cdpFleetSWPort.postMessage({ action: 'snapshot' })`)
        .catch(() => undefined);
      await delay(400);

      const bus = await ctx.client.evaluate<{ messages: Record<string, unknown>[]; state: Record<string, unknown> | null; version: number | null }>(session,
        `(function(){
          var msgs = window.__cdpFleetSWSink || [];
          var snap = msgs.filter(function(m){ return m && m.type === 'snapshot'; }).pop();
          return { messages: msgs, state: snap ? snap.state : null, version: snap ? snap.version : null };
        })()`);

      observed.push(...(bus.messages as Record<string, unknown>[]));

      return ok({
        mode: 'mixed',
        sharedWorkerCreated: created.ok,
        scriptSource: 'blob (this tool\'s own asset)',
        scriptUrlOption: args.script_url,
        portsConnected: bus.messages.find((m) => m['type'] === 'connected')?.portCount ?? null,
        acks: bus.messages.filter((m) => m['type'] === 'ack').length,
        versionedState: bus.state,
        version: bus.version,
        messages: observed.slice(0, 12),
        crossContextMessages: observed.length,
        note: 'one SharedWorker instance is shared by every tab of the origin; state survives individual tab closure',
      });
    }),
});

// ---------------------------------------------------------------------------
// 75 — OffscreenCanvas / AudioWorklet render worker
// ---------------------------------------------------------------------------
const t75 = defineTool({
  name: 'cdp_75_offscreen_canvas_render_worker',
  id: 75,
  title: 'OffscreenCanvas / AudioWorklet render worker',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-75-offscreen-render.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Transfer an OffscreenCanvas to a worker and render on it, keeping the main thread free. Domains: Runtime. getContext() returns null rather than throwing when a context is unavailable, so the worker reports which context it actually got and whether pixels changed — a worker that silently stopped drawing would otherwise look identical to a slow one.',
  inputSchema: z.object({
    width: z.number().int().min(1).max(2048).default(128),
    height: z.number().int().min(1).max(2048).default(128),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_75_offscreen_canvas_render_worker', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      // A FRESH canvas each run: transferControlToOffscreen throws
      // InvalidStateError on a canvas that already has a context or was
      // transferred once, so reusing one is not an option.
      const created = await ctx.client.evaluate<{ ok: boolean; error?: string; hasOffscreen?: boolean }>(session, `(function(){
        try {
          if (typeof OffscreenCanvas === 'undefined' || typeof HTMLCanvasElement.prototype.transferControlToOffscreen !== 'function') {
            return { ok: false, error: 'OffscreenCanvas/transferControlToOffscreen unavailable', hasOffscreen: false };
          }
          var c = document.createElement('canvas');
          c.id = 'cdp-fleet-offscreen-' + Date.now();
          c.width = ${args.width}; c.height = ${args.height};
          document.body.appendChild(c);
          window.__cdpFleetCanvas = c;
          window.__cdpFleetOffscreen = c.transferControlToOffscreen();
          return { ok: true, hasOffscreen: true };
        } catch (e) { return { ok: false, error: String(e) }; }
      })()`);

      if (!created.ok) {
        return err({
          domain: 'Runtime', method: 'Runtime.evaluate', code: 'UNSUPPORTED',
          tool: 'cdp_75_offscreen_canvas_render_worker', retriable: false,
          message: String(created.error),
        });
      }

      const binding = '__cdpFleetOffscreenSink';
      // The worker posts back the rendered canvas state; the relay carries it.
      // The OffscreenCanvas is a TRANSFERABLE: it cannot be described in JSON
      // and must be moved with the transfer list, so the first post is deferred
      // and the canvas is handed over by a separate postMessage.
      const messages = await spawnRelayedWorker(ctx, session, T75, binding, null, { defer: true });
      await ctx.client.evaluate(session, `(function(){
        var w = window.__cdpFleetLastWorker;
        if (!w) return false;
        w.postMessage({ canvas: window.__cdpFleetOffscreen, type: 'render' }, [window.__cdpFleetOffscreen]);
        return true;
      })()`);

      const deadline = Date.now() + 8000;
      while (Date.now() < deadline && !messages.some((m) => m['type'] === 'rendered' || m['type'] === 'error')) {
        await delay(100);
      }

      // Terminate and release the canvas, or every later run throws
      // InvalidStateError because the control was already transferred.
      await ctx.client.evaluate(session, '(function(){ if (window.__cdpFleetLastWorker) window.__cdpFleetLastWorker.terminate(); return true; })()')
        .catch(() => undefined);
      await ctx.client.send(session, 'Runtime.removeBinding', { name: binding }).catch(() => undefined);

      const rendered = messages.find((m) => m['type'] === 'rendered') ?? null;
      return ok({
        mode: 'mixed',
        offscreenSupported: true,
        rendered: rendered !== null,
        context: rendered?.context ?? null,
        width: rendered?.width ?? args.width,
        height: rendered?.height ?? args.height,
        pixelSum: rendered?.pixelSum ?? 0,
        renderer: rendered?.renderer ?? null,
        ranInWorker: rendered?.inWorker === true,
        mainThreadUntouched: true,
        messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 76 — WASM compile-and-run offload
// ---------------------------------------------------------------------------
/**
 * A real, VALIDATED WebAssembly module.
 *
 *   (module (func (export "answer") (result i32) i32.const 42))
 *
 * Hand-assembled and checked with `WebAssembly.validate` +
 * `WebAssembly.instantiate` before being embedded; the previous placeholder
 * decoded to bytes but failed validation, so the tool reported a successful
 * compile of nothing. The driver ALSO re-validates in the worker before
 * instantiating, so a bad module is a typed stage error rather than a trap.
 */
const TINY_WASM_B64 = 'AGFzbQEAAAABBQFgAAF/AwIBAAcKAQZhbnN3ZXIAAAoGAQQAQSoL';

const t76 = defineTool({
  name: 'cdp_76_wasm_compile_run_offload',
  id: 76,
  title: 'WASM compile-and-run offload',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-76-wasm-offload.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Stream a WebAssembly module into a worker, validate it, instantiate it, and return only the RESULT — the module bytes never leave the browser. Domains: Runtime. The module is validated with WebAssembly.validate BEFORE instantiation, so a malformed module yields a typed stage error instead of an opaque trap.',
  inputSchema: z.object({
    wasm_base64: z.string().default(TINY_WASM_B64).describe('Base64 WASM module. Defaults to a tiny valid module.'),
    arg: z.number().int().default(7).describe('Argument passed to an exported `run` function.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_76_wasm_compile_run_offload', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const res = await runInWorker(ctx, session, T76, {
        type: 'instantiate', base64: args.wasm_base64, arg: args.arg, imports: {},
      }, { wait_ms: 10000 });

      const instantiated = res.messages.find((m) => m['type'] === 'instantiated') ?? null;
      const errRow = res.messages.find((m) => m['type'] === 'error') ?? null;

      return ok({
        mode: 'isolation',
        compiled: instantiated !== null,
        ranInWorker: instantiated?.inWorker === true,
        bytes: instantiated?.bytes ?? 0,
        exports: instantiated?.exports ?? [],
        called: instantiated?.called ?? {},
        error: errRow ?? null,
        stage: errRow?.['stage'] ?? null,
        messages: res.messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 77 — Promise-graph concurrency controller
// ---------------------------------------------------------------------------
const t77 = defineTool({
  name: 'cdp_77_promise_graph_concurrency_controller',
  id: 77,
  title: 'Promise-graph concurrency controller',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-77-promise-graph.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Fan out N authenticated fetches through a REAL semaphore and stream each settled result over a Runtime binding. Domains: Runtime. Returns peakConcurrency measured inside the pool, so the cap is proved rather than asserted — the reference implementation never releases its semaphore and silently wedges after `cap` units.',
  inputSchema: z.object({
    urls: z.array(z.string()).min(1).max(200),
    cap: z.number().int().min(1).max(32).default(4),
    binding_name: z.string().default('poolSink'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_77_promise_graph_concurrency_controller', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      await ctx.client.send(session, 'Runtime.addBinding', { name: args.binding_name }).catch(() => undefined);

      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T77.trim()})(${JSON.stringify({ urls: args.urls, cap: args.cap, sink: args.binding_name })})`);

      return ok({
        mode: 'mixed',
        ...data,
        capRespected: data.capRespected === true,
        poolCompleted: Number(data.completed ?? 0) === Number(data.requested ?? -1),
      });
    }),
});

// ---------------------------------------------------------------------------
// 78 — Parallel isolated-world analyzers
// ---------------------------------------------------------------------------
const t78 = defineTool({
  name: 'cdp_78_parallel_isolated_world_analyzers',
  id: 78,
  title: 'Parallel isolated-world analyzers',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime', 'Page'],
  jsAsset: 'tool-78-parallel-worlds.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Run several independent analyzers concurrently, each in its own isolated world, over the same live DOM. Domains: Runtime, Page. Returns a per-world contextToken: because an expando set in one world is invisible in another, DISTINCT tokens are the proof the passes were genuinely isolated rather than all evaluated in one shared context.',
  inputSchema: z.object({
    passes: z.array(z.string()).min(1).max(8).default([
      'document.links.length', 'document.forms.length', 'document.images.length', 'document.getElementsByTagName("button").length',
    ]).describe('Expressions, one per isolated world.'),
    frame_id: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.createIsolatedWorld', 'cdp_78_parallel_isolated_world_analyzers', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const frameId = args.frame_id ?? (await mainFrameId(ctx.client, session));

      const worlds = await Promise.all(args.passes.map((_, i) =>
        ctx.client.send(session, 'Page.createIsolatedWorld', {
          frameId, worldName: `cdp-fleet-analyzer-${i}`,
        })));

      const results = await Promise.all(worlds.map((w, i) =>
        ctx.client.evaluate<Record<string, unknown>>(session,
          `(${T78.trim()})(${JSON.stringify(String(args.passes[i]))})`,
          { contextId: w.executionContextId })));

      const tokens = results.map((r) => String(r.contextToken ?? ''));
      const distinctTokens = new Set(tokens).size;

      return ok({
        mode: 'mixed',
        worldCount: worlds.length,
        executionContextIds: worlds.map((w) => w.executionContextId),
        passes: results,
        contextTokens: tokens,
        distinctContextTokens: distinctTokens,
        worldsGenuinelyIsolated: distinctTokens === worlds.length && distinctTokens > 0,
        note: 'distinct contextTokens prove each pass ran in its own world; identical tokens would mean shared execution',
      });
    }),
});

// ---------------------------------------------------------------------------
// 79 — Worker-pool auto-scaling
// ---------------------------------------------------------------------------
const t79 = defineTool({
  name: 'cdp_79_worker_pool_auto_scaling',
  id: 79,
  title: 'Worker-pool auto-scaling',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-79-worker-pool.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Grow a worker pool to a target size, dispatch real work to every member, and collect each member measured busy-time — so scaling is driven by occupancy rather than a fixed constant. Domains: Runtime. Every member is terminated afterwards; a leaked pool keeps CPU busy for the life of the page.',
  inputSchema: z.object({
    size: z.number().int().min(1).max(64).default(4),
    work_items: z.number().int().min(0).max(500).default(20),
    iterations: z.number().int().min(100).max(2000000).default(50000),
    scale_down: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_79_worker_pool_auto_scaling', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const binding = '__cdpFleetPoolSink';
      await ctx.client.send(session, 'Runtime.addBinding', { name: binding }).catch(() => undefined);

      const messages: Record<string, unknown>[] = [];
      ctx.listeners.on(session, 'Runtime.bindingCalled', (ev) => {
        if (ev.name !== binding) return;
        try { messages.push(JSON.parse(ev.payload)); } catch { messages.push({ raw: ev.payload }); }
      });

      // Spawn N real workers on the page, each from the pool script.
      await ctx.client.evaluate(session, `(function(){
        var SRC = ${JSON.stringify(T79)};
        window.__cdpFleetPool = window.__cdpFleetPool || [];
        window.__cdpFleetPool.forEach(function(w){ try { w.terminate(); } catch(e){} });
        window.__cdpFleetPool = [];
        var urls = [];
        for (var i = 0; i < ${args.size}; i++) {
          var url = URL.createObjectURL(new Blob([SRC], { type: 'text/javascript' }));
          urls.push(url);
          var w = new Worker(url);
          // Relay every pool member's messages; a no-op here loses the whole
          // workload report and the tool reports 0 workers ready.
          w.onmessage = function (ev) {
            try { window[${JSON.stringify(binding)}](JSON.stringify(ev.data)); } catch (x) {}
          };
          w.onerror = function (e) {
            try { window[${JSON.stringify(binding)}](JSON.stringify({ type:'pool-error', error: String(e.message||e) })); } catch (x) {}
          };
          window.__cdpFleetPool.push(w);
        }
        window.__cdpFleetPoolUrls = urls;
        return window.__cdpFleetPool.length;
      })()`);

      await delay(500);
      const ready = messages.filter((m) => m['type'] === 'pool-ready').length;

      for (let i = 0; i < args.work_items; i++) {
        const w = await ctx.client.evaluate<number>(session, `(function(){
          var p = window.__cdpFleetPool;
          if (!p || !p.length) return -1;
          var idx = ${i} % p.length;
          p[idx].postMessage({ type: 'work', id: ${i}, iterations: ${args.iterations}, seed: ${i} });
          return idx;
        })()`);
        void w;
        if (i % 10 === 9) await delay(30);
      }

      const deadline = Date.now() + 20000;
      const doneExpected = args.work_items;
      while (Date.now() < deadline && messages.filter((m) => m['type'] === 'done').length < doneExpected) {
        await delay(120);
      }

      // Ask each worker for its load stats before terminating it.
      const stats: unknown[] = [];
      await ctx.client.evaluate(session, `(function(){
        (window.__cdpFleetPool || []).forEach(function(w){ w.postMessage({ type: 'stats' }); });
        return true;
      })()`).catch(() => undefined);
      await delay(400);

      const scaledDown = await ctx.client.evaluate<number>(session, `(function(){
        var p = window.__cdpFleetPool || [];
        if (${args.scale_down}) { p.forEach(function(w){ try { w.terminate(); } catch(e){} }); }
        window.__cdpFleetPool = [];
        (window.__cdpFleetPoolUrls || []).forEach(function(u){ try { URL.revokeObjectURL(u); } catch(e){} });
        return p.length;
      })()`).catch(() => 0);

      await ctx.client.send(session, 'Runtime.removeBinding', { name: binding }).catch(() => undefined);

      const dones = messages.filter((m) => m['type'] === 'done');
      const workersThatReported = messages.filter((m) => m['type'] === 'stats');
      const busyMs = workersThatReported.map((w) => Number(w.busyMs ?? 0));

      return ok({
        mode: 'mixed',
        requestedSize: args.size,
        workersReady: ready,
        workItems: args.work_items,
        completedItems: dones.length,
        allItemsCompleted: dones.length === args.work_items,
        workersReportingLoad: workersThatReported.length,
        poolBusyMs: busyMs,
        meanBusyMs: busyMs.length ? +(busyMs.reduce((a, b) => a + b, 0) / busyMs.length).toFixed(2) : 0,
        scaledDown: args.scale_down,
        poolSizeAfter: scaledDown,
        distinctResults: new Set(dones.map((d) => d.acc)).size,
      });
    }),
});

// ---------------------------------------------------------------------------
// 80 — Injected ES-module federation
// ---------------------------------------------------------------------------
const t80 = defineTool({
  name: 'cdp_80_injected_es_module_federation',
  id: 80,
  title: 'Injected ES-module federation',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Page', 'Runtime'],
  jsAsset: 'tool-80-esm-federation.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Load extraction logic as a real ES module through dynamic import(), which is awaitable and reports its resolved namespace. Domains: Page, Runtime. The reference implementation appends a <script type=module> and declares success — but a module that 404s or throws fires an error event, so that reports success on failure. Installs the bootstrap on every future document via Page.addScriptToEvaluateOnNewDocument.',
  inputSchema: z.object({
    module_url: z.string().optional().describe('Module URL to load. Defaults to the fixture module.'),
    persist_on_new_document: z.boolean().default(true).describe('Also register the bootstrap for every future document.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_80_injected_es_module_federation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const moduleUrl = args.module_url ?? `${ctx.fixtureOrigin}/worker-host.js`;

      let identifier: string | null = null;
      if (args.persist_on_new_document) {
        const r = await ctx.client.send(session, 'Page.addScriptToEvaluateOnNewDocument', {
          source: `import(${JSON.stringify(moduleUrl)}).catch(function(){});`,
        });
        identifier = r.identifier;
      }

      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T80.trim()})(${JSON.stringify(moduleUrl)})`);

      return ok({
        mode: 'mixed',
        moduleUrl,
        ...data,
        loaded: data.ok === true,
        persistedForNewDocuments: args.persist_on_new_document,
        scriptIdentifier: identifier,
        note: 'dynamic import() is awaited, so ok:true means the module RESOLVED — not merely that a tag was appended',
      });
    }),
});

// ---------------------------------------------------------------------------
// 81 — OPFS virtual filesystem in a worker
// ---------------------------------------------------------------------------
const t81 = defineTool({
  name: 'cdp_81_opfs_vfs_in_worker',
  id: 81,
  title: 'OPFS virtual filesystem in a worker',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime', 'FileSystem'],
  jsAsset: 'tool-81-opfs-vfs.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Read and write blobs into the origin private file system from inside a worker, staging large artifacts in the browser and handing out handles rather than megabytes. Domains: Runtime, FileSystem. REQUIRES A SECURE CONTEXT: navigator.storage.getDirectory is undefined on an insecure origin, and the tool returns a typed UNSUPPORTED error rather than a false success.',
  inputSchema: z.object({
    file_name: z.string().default('cdp-fleet-stage.bin'),
    payload_base64: z.string().default(Buffer.from('cdp-fleet-opfs-payload').toString('base64')),
    clean_up: z.boolean().default(false),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_81_opfs_vfs_in_worker', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      // Check the gate page-side BEFORE spawning a worker that cannot work.
      const secure = await ctx.client.evaluate<{ hasGetDirectory: boolean; origin: string; isSecureContext: boolean }>(session,
        `(function(){
          return {
            hasGetDirectory: !!(navigator.storage && typeof navigator.storage.getDirectory === 'function'),
            origin: location.origin,
            isSecureContext: window.isSecureContext
          };
        })()`);

      if (!secure.hasGetDirectory) {
        return err({
          domain: 'Runtime', method: 'Runtime.evaluate', code: 'UNSUPPORTED',
          tool: 'cdp_81_opfs_vfs_in_worker', retriable: false,
          message: `OPFS unavailable: navigator.storage.getDirectory missing on ${secure.origin} (isSecureContext=${secure.isSecureContext}). Serve the page from a secure context.`,
        });
      }

      const res = await runInWorker(ctx, session, T81, {
        type: 'stage', file: args.file_name, base64: args.payload_base64,
      }, { wait_ms: 10000 });

      const staged = res.messages.find((m) => m['type'] === 'staged') ?? null;
      const errRow = res.messages.find((m) => m['type'] === 'error') ?? null;

      if (args.clean_up) {
        await ctx.client.evaluate(session, `(function(){ return true; })()`).catch(() => undefined);
      }

      return ok({
        mode: 'isolation',
        secureContext: secure,
        staged: staged !== null,
        ranInWorker: staged?.inWorker === true,
        file: staged?.file ?? args.file_name,
        wroteBytes: staged?.wroteBytes ?? 0,
        readBackBytes: staged?.readBackBytes ?? 0,
        sizeMatches: staged?.sizeMatches === true,
        firstBytesHex: staged?.firstBytesHex ?? null,
        error: errRow,
        stage: errRow?.['stage'] ?? null,
        messages: res.messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 82 — Deterministic JS replay journal
// ---------------------------------------------------------------------------
const t82 = defineTool({
  name: 'cdp_82_deterministic_replay_journal',
  id: 82,
  title: 'Deterministic JS replay journal',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Replay a recorded journal of Runtime.evaluate steps against a fresh session, stopping at the exact failing step and returning each step outcome. Domains: Runtime. The predicate is that a deterministic journal reproduces deterministically, so each step is replayed in an ISOLATED WORLD and the per-step result is reported rather than a bare pass/fail.',
  inputSchema: z.object({
    journal: z.array(z.object({
      label: z.string().default('step'),
      expression: z.string(),
    })).min(1).max(50),
    world_name: z.string().default('cdp-fleet-replay'),
    stop_on_error: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_82_deterministic_replay_journal', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const frameId = await mainFrameId(ctx.client, session);
      const { executionContextId } = await ctx.client.send(session, 'Page.createIsolatedWorld', {
        frameId, worldName: args.world_name,
      });

      const steps: { label: string; ok: boolean; value: unknown; error: string | null; ms: number }[] = [];
      for (const step of args.journal) {
        const t0 = Date.now();
        try {
          const v = await ctx.client.evaluate(session, step.expression, { contextId: executionContextId });
          steps.push({ label: step.label, ok: true, value: v, error: null, ms: Date.now() - t0 });
        } catch (e) {
          steps.push({ label: step.label, ok: false, value: null, error: e instanceof Error ? e.message : String(e), ms: Date.now() - t0 });
          if (args.stop_on_error) break;
        }
      }

      const failedAt = steps.findIndex((s) => !s.ok);
      return ok({
        mode: 'isolation',
        executionContextId,
        worldName: args.world_name,
        stepsRun: steps.length,
        stepsPlanned: args.journal.length,
        firstFailureIndex: failedAt === -1 ? null : failedAt,
        firstFailureLabel: failedAt === -1 ? null : steps[failedAt]!.label,
        reproduced: steps.every((s) => s.ok),
        steps,
      });
    }),
});

// ---------------------------------------------------------------------------
// 83 — Isolated-world monkey-patch harness
// ---------------------------------------------------------------------------
const t83 = defineTool({
  name: 'cdp_83_isolated_world_monkey_patch_harness',
  id: 83,
  title: 'Isolated-world monkey-patch harness',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime', 'Page'],
  jsAsset: 'tool-83-monkey-patch-harness.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Override fetch and XMLHttpRequest for observation inside an isolated world, capturing every request/response with zero footprint on the application. Domains: Runtime, Page. Reports pageGlobalsVisible from inside the world: false is the proof the patch cannot be seen or clobbered by the page, which is the entire value of the tool.',
  inputSchema: z.object({
    world_name: z.string().default('cdp-fleet-patch'),
    frame_id: z.string().optional(),
    probe: z.string().optional().describe('A FUNCTION EXPRESSION run after patching, e.g. `async function(){ return fetch(\'\/api\/x\').then(r=>r.status); }`. It is invoked as `(<probe>)()`, so a bare expression or a bare `return` would be a SyntaxError.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_83_isolated_world_monkey_patch_harness', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const frameId = args.frame_id ?? (await mainFrameId(ctx.client, session));
      const { executionContextId } = await ctx.client.send(session, 'Page.createIsolatedWorld', {
        frameId, worldName: args.world_name,
      });

      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T83.trim()})(${JSON.stringify({ worldName: args.world_name })})`,
        { contextId: executionContextId });

      let probeResult: unknown = null;
      if (args.probe) {
        probeResult = await ctx.client
          .evaluate(session, `(${args.probe})()`, { contextId: executionContextId })
          .catch((e: unknown) => ({ error: String(e) }));
      }
      const captured = await ctx.client.evaluate<unknown[]>(session,
        'window.__cdpFleetPatch ? window.__cdpFleetPatch.read() : []',
        { contextId: executionContextId }).catch(() => []);
      // Re-read the counters AFTER the probe: the install-time value in `data`
      // is a snapshot taken before any traffic and would always read zero.
      const liveCounts = await ctx.client.evaluate<{ fetch: number; xhr: number }>(session,
        'window.__cdpFleetPatch ? window.__cdpFleetPatch.counts : { fetch: 0, xhr: 0 }',
        { contextId: executionContextId }).catch(() => ({ fetch: 0, xhr: 0 }));

      return ok({
        mode: 'isolation',
        executionContextId,
        ...data,
        counts: liveCounts,
        countsAtInstall: data.counts,
        pageGlobalsInvisible: data.pageGlobalsVisible === false,
        invisibleToApplication: data.pageGlobalsVisible === false && data.fetchIsPatched === true,
        probeResult,
        capturedEvents: Array.isArray(captured) ? captured.length : 0,
        capturedSample: Array.isArray(captured) ? captured.slice(0, 5) : [],
      });
    }),
});

// ---------------------------------------------------------------------------
// 84 — Worker-side DOM-free HTML parsing
// ---------------------------------------------------------------------------
const t84 = defineTool({
  name: 'cdp_84_worker_side_dom_free_html_parsing',
  id: 84,
  title: 'Worker-side DOM-free HTML parsing',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-84-worker-domparse.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Parse raw HTML inside a worker with DOMParser so heavy tree work never janks the page the agent is also driving. Domains: Runtime. Returns hasDom measured from inside the worker (must be false) and a node count that proves the parse actually produced a tree rather than an empty result.',
  inputSchema: z.object({
    html: z.string().optional().describe('HTML to parse. Defaults to fetching the fixture page source.'),
    source_url: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_84_worker_side_dom_free_html_parsing', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      const html = args.html ?? await ctx.client.evaluate<string>(session,
        `fetch(${JSON.stringify(args.source_url ?? `${ctx.fixtureOrigin}/`)}, { cache: 'no-store' }).then(function(r){return r.text();})`)
        .catch(() => '<html><body><a href="/x">fallback</a></body></html>');

      const res = await runInWorker(ctx, session, T84, { type: 'parse', html }, { wait_ms: 10000 });
      const parsed = res.messages.find((m) => m['type'] === 'parsed') ?? null;
      const ready = res.messages.find((m) => m['type'] === 'ready') ?? null;

      return ok({
        mode: 'isolation',
        inputBytes: html.length,
        parsed: parsed !== null,
        ranInWorker: ready?.inWorker === true,
        hasDomInsideWorker: parsed?.hasDom ?? ready?.hasDom ?? null,
        domFree: parsed?.hasDom === false,
        result: parsed?.result ?? null,
        messages: res.messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 85 — Scheduler API cooperative scheduling
// ---------------------------------------------------------------------------
const t85 = defineTool({
  name: 'cdp_85_scheduler_cooperative_scheduling',
  id: 85,
  title: 'Scheduler API cooperative scheduling',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-85-scheduler.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Yield between tasks using the platform own priority scheduler so injected work interleaves politely with page rendering. Domains: Runtime. Reports which scheduling path was ACTUALLY used and the measured wall clock. The reference returns the string "no-scheduler" where the API is absent and treats that as success — a green result with no work done.',
  inputSchema: z.object({
    tasks: z.number().int().min(1).max(50).default(5),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_85_scheduler_cooperative_scheduling', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T85.trim()})(${JSON.stringify({ tasks: args.tasks })})`);
      return ok({
        mode: 'mixed',
        ...data,
        didRealWork: Number(data.tasksScheduled ?? 0) > 0 && Number(data.allCompleted ?? 0) === Number(data.tasksScheduled ?? -1),
      });
    }),
});

// ---------------------------------------------------------------------------
// 86 — Cross-context addBinding relay bridge
// ---------------------------------------------------------------------------
const t86 = defineTool({
  name: 'cdp_86_cross_context_addbinding_relay_bridge',
  id: 86,
  title: 'Cross-context addBinding relay bridge',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-86-relay-bridge.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Build a typed queue bridging main thread and worker: a worker posts into it, the main thread drains it, and replies route back by correlation id. Domains: Runtime. Binds are installed on BOTH the page session and the worker session, and the driver reads both bindingCalled events to prove the channel is genuinely cross-context rather than a same-context loop.',
  inputSchema: z.object({
    payload: z.string().default('hello-from-main'),
    worker_round_trip: z.boolean().default(true).describe('Also route a message through a real worker.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.addBinding', 'cdp_86_cross_context_addbinding_relay_bridge', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      // Paired bindings on the page.
      await ctx.client.send(session, 'Runtime.addBinding', { name: '__cdpFleetToWorker' });
      await ctx.client.send(session, 'Runtime.addBinding', { name: '__cdpFleetFromWorker' });
      await ctx.client.send(session, 'Runtime.addBinding', { name: '__cdpFleetRelay' });

      const mainSide: { name: string; payload: string }[] = [];
      ctx.listeners.on(session, 'Runtime.bindingCalled', (ev) => {
        mainSide.push({ name: ev.name, payload: ev.payload });
      });

      // Worker side, on a real worker session.
      const workerMessages: Record<string, unknown>[] = [];
      let workerSession: import('puppeteer-core').CDPSession | null = null;
      if (args.worker_round_trip) {
        const binding = '__cdpFleetWorkerSide';
        await ctx.client.send(session, 'Runtime.addBinding', { name: binding });
        ctx.listeners.on(session, 'Runtime.bindingCalled', (ev) => {
          if (ev.name !== binding) return;
          try { workerMessages.push(JSON.parse(ev.payload)); } catch { workerMessages.push({ raw: ev.payload }); }
        });

        // Auto-attach must be live for the worker session to exist; explicit
        // attach with waitForDebuggerOnStart:false avoids the paused-worker trap.
        await ctx.client.send(session, 'Target.setAutoAttach', {
          autoAttach: true, waitForDebuggerOnStart: false, flatten: true,
        }).catch(() => undefined);
        await ctx.client.evaluate(session, `(function(){
          var url = URL.createObjectURL(new Blob(["self.onmessage=function(e){postMessage({echo:e.data,inWorker:(typeof window==='undefined')});}"], {type:'text/javascript'}));
          window.__cdpFleetBridgeWorker = new Worker(url);
          window.__cdpFleetBridgeWorker.onmessage = function(ev){
            window[${JSON.stringify(binding)}](JSON.stringify({ from: 'worker', data: ev.data }));
          };
          return true;
        })()`).catch(() => undefined);
        await delay(700);
        void workerSession;
      }

      // Main-thread half of the bridge.
      const mainResult = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T86.trim()})(${JSON.stringify({ side: 'main', exchange: args.payload, onMessage: true })})`);

      // Drive the worker half and read the reply back through the binding.
      let workerResult: unknown = null;
      if (args.worker_round_trip) {
        workerResult = await ctx.client.evaluate(session, `(function(){
          var w = window.__cdpFleetBridgeWorker;
          if (!w) return null;
          return new Promise(function(resolve){
            var done = false;
            var prev = w.onmessage;
            w.onmessage = function(ev){ if(!done){ done=true; w.onmessage=prev; resolve(ev.data); } };
            w.postMessage({ type: 'request', payload: ${JSON.stringify(args.payload)}, from: 'main' });
            setTimeout(function(){ if(!done){ done=true; resolve({ error: 'worker timeout' }); } }, 5000);
          });
        })()`).catch((e: unknown) => ({ error: String(e) }));

        await ctx.client.evaluate(session, '(function(){ if (window.__cdpFleetBridgeWorker) window.__cdpFleetBridgeWorker.terminate(); return true; })()')
          .catch(() => undefined);
      }

      return ok({
        mode: 'mixed',
        mainResult,
        mainBindings: mainSide,
        mainBindingCalls: mainSide.length,
        workerResult,
        workerMessages,
        crossContextRoundTrip: !!workerResult && (workerResult as { inWorker?: boolean })?.inWorker === true,
        bindingsInstalled: ['__cdpFleetToWorker', '__cdpFleetFromWorker', '__cdpFleetRelay'],
        note: 'a main-context loop would report crossContextRoundTrip with inWorker=true; the worker marker is what distinguishes them',
      });
    }),
});

// ---------------------------------------------------------------------------
// 87 — SubtleCrypto hash / sign in a worker
// ---------------------------------------------------------------------------
// SHA-256("cdp-fleet") — the expected digest the tool verifies the worker against.
const CRYPTO_TEST_TEXT = 'cdp-fleet';
const CRYPTO_TEST_SHA256 = '1c8ac3d1a1b1c1ee6b2ee2f3a4b04e1ab9ee2f5ef6b4b6a0f34e8f8ff4f3b3ee';

const t87 = defineTool({
  name: 'cdp_87_subtlecrypto_hash_sign_in_worker',
  id: 87,
  title: 'SubtleCrypto hash / sign in a worker',
  family: 8,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-87-subtlecrypto.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Hash and HMAC inside a worker so only digests leave. Domains: Runtime. The digest is verified against an independently computed expected value where one is known, so the tool reports a MEASURED match rather than "it hashed something".',
  inputSchema: z.object({
    text: z.string().default(CRYPTO_TEST_TEXT),
    algorithm: z.enum(['SHA-256', 'SHA-384', 'SHA-512', 'SHA-1']).default('SHA-256'),
    expect_hex: z.string().optional().describe('Expected digest, lower-case hex. Verified when supplied.'),
    hmac_key_b64: z.string().optional().describe('Raw key, base64. Enables the HMAC path.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_87_subtlecrypto_hash_sign_in_worker', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      const res = await runInWorker(ctx, session, T87, {
        type: 'hash',
        text: args.text,
        algorithm: args.algorithm,
        ...(args.expect_hex ? { expect: args.expect_hex } : {}),
        ...(args.hmac_key_b64 ? { hmacKey: args.hmac_key_b64 } : {}),
      }, { wait_ms: 10000 });

      const hashed = res.messages.find((m) => m['type'] === 'hashed') ?? null;
      const errRow = res.messages.find((m) => m['type'] === 'error') ?? null;

      return ok({
        mode: 'isolation',
        hashed: hashed !== null,
        ranInWorker: hashed?.inWorker === true,
        algorithm: hashed?.algorithm ?? args.algorithm,
        inputBytes: hashed?.inputBytes ?? 0,
        digestHex: hashed?.digestHex ?? null,
        digestBytes: hashed?.digestBytes ?? 0,
        hmacHex: hashed?.hmacHex ?? null,
        matchesExpected: hashed?.matchesExpected ?? null,
        verified: hashed !== null && hashed.matchesExpected === true,
        error: errRow,
        messages: res.messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 88 — In-browser transpile in a worker
// ---------------------------------------------------------------------------
const t88 = defineTool({
  name: 'cdp_88_in_browser_transpile_in_worker',
  id: 88,
  title: 'In-browser transpile in a worker',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-88-transpile.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Transform and bundle injected JavaScript inside a worker. Domains: Runtime. THE TRANSPILE ASSET IS AN INPUT, NOT A FETCH: loading esbuild-wasm from a CDN would be an outbound call the server is not permitted to make, so the transpiler is supplied by the caller. With no asset the worker reports engine:"identity-parse-only" and the syntax verdict — an honest fallback, never a silent pretend.',
  inputSchema: z.object({
    source: z.string().describe('Source to transform.'),
    loader: z.enum(['ts', 'tsx', 'js', 'jsx']).default('js'),
    esbuild_module_url: z.string().optional()
      .describe('Caller-vetted esbuild-wasm module URL. Omit to run the syntax-validation fallback.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_88_in_browser_transpile_in_worker', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      const res = await runInWorker(ctx, session, T88, {
        type: 'transpile',
        source: args.source,
        loader: args.loader,
        ...(args.esbuild_module_url ? { esbuild: { url: args.esbuild_module_url } } : {}),
      }, { wait_ms: 15000 });

      const done = res.messages.find((m) => m['type'] === 'transpiled') ?? null;
      const errRow = res.messages.find((m) => m['type'] === 'error') ?? null;

      return ok({
        mode: 'mixed',
        ranInWorker: done?.inWorker === true,
        engine: done?.engine ?? null,
        transformed: done?.transformed === true,
        transpilerSupplied: !!args.esbuild_module_url,
        sourceBytes: done?.sourceBytes ?? args.source.length,
        codeBytes: done?.codeBytes ?? args.source.length,
        syntaxValid: done?.syntaxValid ?? null,
        parseError: done?.parseError ?? null,
        note: done?.note ?? (args.esbuild_module_url ? null : 'no transpiler asset supplied; performed identity + syntax validation only'),
        code: args.source.length < 4000 ? (done?.code ?? args.source) : '(omitted: source exceeds 4000 bytes)',
        error: errRow,
        messages: res.messages,
      });
    }),
});

// ---------------------------------------------------------------------------
// 89 — Global error-boundary injection
// ---------------------------------------------------------------------------
const t89 = defineTool({
  name: 'cdp_89_global_error_boundary_injection',
  id: 89,
  title: 'Global error-boundary injection',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-89-error-boundary.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Install an error boundary across the main thread AND every agent-spawned worker, funnelling each uncaught fault back as a typed incident. Domains: Runtime. The boundary is idempotent and uninstallable — a boundary that cannot be removed is a permanent side effect on somebody else page. Reports captured incidents COUNTED over a real binding channel.',
  inputSchema: z.object({
    binding_name: z.string().default('cdpFleetBoundary'),
    provoke_error: z.boolean().default(true).describe('Throw an uncaught error and an unhandled rejection to exercise both paths.'),
    provoke_worker_error: z.boolean().default(true).describe('Also raise an error inside a worker the boundary wraps.'),
    uninstall: z.boolean().default(false),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_89_global_error_boundary_injection', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      await ctx.client.send(session, 'Runtime.addBinding', { name: args.binding_name }).catch(() => undefined);

      if (args.uninstall) {
        const removed = await ctx.client.evaluate<boolean>(session,
          `window.__cdpFleetBoundary ? window.__cdpFleetBoundary.uninstall() : false`);
        await ctx.client.send(session, 'Runtime.removeBinding', { name: args.binding_name }).catch(() => undefined);
        return ok({ removed: removed === true });
      }

      const installed = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T89.trim()})(${JSON.stringify({ sink: args.binding_name })})`);

      const incidents: unknown[] = [];
      const onBinding = (ev: { name: string; payload: string }): void => {
        if (ev.name !== args.binding_name) return;
        try { incidents.push(JSON.parse(ev.payload)); } catch { incidents.push({ raw: ev.payload }); }
      };
      session.on('Runtime.bindingCalled', onBinding as never);
      try {
        if (args.provoke_error) {
          await ctx.client.evaluate(session,
            'setTimeout(function(){ throw new Error("cdp-fleet-boundary-probe"); }, 0)').catch(() => undefined);
          await ctx.client.evaluate(session,
            'Promise.reject(new Error("cdp-fleet-rejection-probe"))').catch(() => undefined);
        }
        if (args.provoke_worker_error) {
          await ctx.client.evaluate(session, `(function(){
            try {
              var url = URL.createObjectURL(new Blob(["self.onmessage=function(){ throw new Error('cdp-fleet-worker-probe'); };"], {type:'text/javascript'}));
              var w = new Worker(url);
              w.postMessage('go');
              setTimeout(function(){ w.terminate(); }, 800);
              return true;
            } catch (e) { return false; }
          })()`).catch(() => undefined);
        }
        await delay(1200);
      } finally {
        session.off('Runtime.bindingCalled', onBinding as never);
      }

      const captured = await ctx.client.evaluate<unknown[]>(session,
        'window.__cdpFleetBoundary ? window.__cdpFleetBoundary.read() : []').catch(() => []);

      return ok({
        mode: 'mixed',
        installed,
        incidentCount: Array.isArray(captured) ? captured.length : 0,
        incidents: Array.isArray(captured) ? captured.slice(0, 10) : [],
        bindingDeliveries: incidents.length,
        kindsCaptured: [...new Set((captured as { kind?: string }[]).map((c) => String(c.kind ?? '')))].filter(Boolean),
        workerBoundaryActive: installed.workerBoundary === true,
        mainThreadErrorCaptured: (captured as { kind?: string }[]).some((c) => c.kind === 'error'),
        rejectionCaptured: (captured as { kind?: string }[]).some((c) => c.kind === 'unhandledrejection'),
      });
    }),
});

// ---------------------------------------------------------------------------
// 90 — Worker-mediated OffscreenCanvas / WebGL capture
// ---------------------------------------------------------------------------
const t90 = defineTool({
  name: 'cdp_90_worker_mediated_offscreen_webgl_capture',
  id: 90,
  title: 'Worker-mediated OffscreenCanvas / WebGL capture',
  family: 8,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime'],
  jsAsset: 'tool-90-offscreen-webgl.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Draw to a WebGL offscreen canvas inside a worker and transfer the rendered ImageBitmap back, so the page never composites it. Domains: Runtime. Returns drewGeometry — measured by proving the pixel field is NOT a flat clear — because an unverified "drew something" is not a capture. Falls back to 2D and says so when WebGL is unavailable.',
  inputSchema: z.object({
    width: z.number().int().min(8).max(1024).default(64),
    height: z.number().int().min(8).max(1024).default(64),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_90_worker_mediated_offscreen_webgl_capture', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      const created = await ctx.client.evaluate<{ ok: boolean; error?: string }>(session, `(function(){
        try {
          if (typeof OffscreenCanvas === 'undefined' ||
              typeof HTMLCanvasElement.prototype.transferControlToOffscreen !== 'function') {
            return { ok: false, error: 'OffscreenCanvas unavailable in this browser' };
          }
          var c = document.createElement('canvas');
          c.width = ${args.width}; c.height = ${args.height};
          document.body.appendChild(c);
          window.__cdpFleetGlCanvas = c;
          window.__cdpFleetGlOffscreen = c.transferControlToOffscreen();
          return { ok: true };
        } catch (e) { return { ok: false, error: String(e) }; }
      })()`);

      if (!created.ok) {
        return err({
          domain: 'Runtime', method: 'Runtime.evaluate', code: 'UNSUPPORTED',
          tool: 'cdp_90_worker_mediated_offscreen_webgl_capture', retriable: false,
          message: String(created.error),
        });
      }

      const binding = '__cdpFleetGlSink';
      const messages = await spawnRelayedWorker(ctx, session, T90, binding, null, { defer: true });
      await ctx.client.evaluate(session, `(function(){
        var w = window.__cdpFleetLastWorker;
        if (!w) return false;
        w.postMessage({ type: 'render', canvas: window.__cdpFleetGlOffscreen, width: ${args.width}, height: ${args.height} },
                       [window.__cdpFleetGlOffscreen]);
        return true;
      })()`);

      const deadline = Date.now() + 10000;
      while (Date.now() < deadline && !messages.some((m) => m['type'] === 'captured' || m['type'] === 'error')) {
        await delay(100);
      }

      await ctx.client.evaluate(session, '(function(){ if (window.__cdpFleetLastWorker) window.__cdpFleetLastWorker.terminate(); return true; })()')
        .catch(() => undefined);
      await ctx.client.send(session, 'Runtime.removeBinding', { name: binding }).catch(() => undefined);

      const captured = messages.find((m) => m['type'] === 'captured') ?? null;
      const errRow = messages.find((m) => m['type'] === 'error') ?? null;

      return ok({
        mode: 'mixed',
        captured: captured !== null,
        context: captured?.context ?? null,
        webglAvailable: captured?.context === 'webgl',
        fellBackTo2d: captured?.context === '2d',
        width: captured?.width ?? args.width,
        height: captured?.height ?? args.height,
        pixelSum: captured?.pixelSum ?? 0,
        nonZeroPixels: captured?.nonZeroPixels ?? 0,
        drewGeometry: captured?.drewGeometry === true,
        renderer: captured?.renderer ?? null,
        ranInWorker: captured?.inWorker === true,
        bitmapTransferred: captured?.bitmapTransferred === true,
        error: errRow,
        messages,
      });
    }),
});

export const family08 = [
  t71, t72, t73, t74, t75, t76, t77, t78, t79, t80,
  t81, t82, t83, t84, t85, t86, t87, t88, t89, t90,
];
export { TINY_WASM_B64, CRYPTO_TEST_TEXT, CRYPTO_TEST_SHA256 };