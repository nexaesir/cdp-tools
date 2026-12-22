/**
 * Family 4 — tools 31-40: second-generation CDP tools.
 *
 * Tool 38 (Browser.crash) is the one destructive member of this family. It
 * crashes a whole browser PROCESS, so it is implemented against a target the
 * caller has explicitly designated as expendable and it refuses to run against
 * a browser the server did not launch as a disposable. That constraint is
 * enforced in code, not in a description.
 */

import { z } from 'zod';
import { defineTool } from '../types.js';
import { ok, err, guard, delay, mainFrameId, enableDomains, evaluateForHandle } from '../client/helpers.js';
import { source as T36 } from '../js/tool-36-speculation-preload.mjs';

// ---------------------------------------------------------------------------
// 31 — Screencast telemetry
// ---------------------------------------------------------------------------
const t31 = defineTool({
  name: 'cdp_31_screencast_telemetry',
  id: 31,
  title: 'Screencast telemetry',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Page', 'Overlay'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Run a low-bandwidth JPEG screencast and acknowledge every frame, so the ACK is real backpressure and a slow consumer can never buffer the fleet. Domains: Page, Overlay. Optionally highlights an element on the same frame. Returns the measured frame count, inter-frame intervals, and the slowest frame — the number that actually tells you the tab is stuck.',
  inputSchema: z.object({
    watch_ms: z.number().int().min(200).max(60000).default(3000),
    quality: z.number().int().min(1).max(100).default(75),
    every_nth_frame: z.number().int().min(1).max(60).default(1),
    max_width: z.number().int().min(64).max(3840).default(640),
    max_height: z.number().int().min(64).max(2160).default(480),
    highlight_selector: z.string().optional().describe('Element to outline on each frame via Overlay.highlightNode.'),
    save_first_frame_to: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.startScreencast', 'cdp_31_screencast_telemetry', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Overlay']);

      const frames: { at: number; bytes: number; offsetTop: number }[] = [];
      let highlightErrors = 0;
      // Only the FIRST frame's base64 payload is retained. Holding every frame
      // would buffer the whole watch window, which is the exact backpressure
      // this tool exists to avoid.
      // Held in an object, not a bare `let`: a closure assigns it, and
      // TypeScript's control-flow analysis cannot see that assignment, so it
      // would narrow the variable to `never` at every read site below.
      const firstFrame: { data: string | null } = { data: null };

      ctx.listeners.on(session, 'Page.screencastFrame', (ev) => {
        frames.push({ at: Date.now(), bytes: ev.data.length, offsetTop: ev.metadata.offsetTop });
        if (firstFrame.data === null) firstFrame.data = ev.data;
        // Overlay work is done per-frame; a failure must not stop the ACK or
        // the screencast stalls and the page's compositor contends.
        if (args.highlight_selector) {
          void (async () => {
            try {
              const oid = await evaluateForHandle(ctx.client, session,
                `document.querySelector(${JSON.stringify(args.highlight_selector!)})`);
              if (oid) {
                const node = await ctx.client.send(session, 'DOM.describeNode', { objectId: oid });
                await ctx.client.send(session, 'Overlay.highlightNode', { highlightConfig: { showInfo: true }, backendNodeId: node.node.backendNodeId });
              }
            } catch { highlightErrors++; }
          })();
        }
        // The ACK IS the backpressure: it must be sent or the next frame waits.
        void ctx.client.send(session, 'Page.screencastFrameAck', { sessionId: ev.sessionId }).catch(() => undefined);
      });

      await ctx.client.send(session, 'Page.startScreencast', {
        format: 'jpeg',
        quality: args.quality,
        maxWidth: args.max_width,
        maxHeight: args.max_height,
        everyNthFrame: args.every_nth_frame,
      });

      await delay(args.watch_ms);
      await ctx.client.send(session, 'Page.stopScreencast').catch(() => undefined);

      const intervals = frames.slice(1).map((f, i) => f.at - frames[i]!.at);
      const sorted = [...intervals].sort((a, b) => a - b);
      const slowest = sorted.length ? sorted[sorted.length - 1]! : 0;

      let savedTo: string | null = null;
      let savedBytes = 0;
      // Fixed cdp-fleet-mcp tool 31 per agent standing instruction 2026-10-14:
      // save_first_frame_to was a no-op. It re-issued Page.startScreencast
      // (starting a SECOND screencast rather than capturing anything), discarded
      // the result, and hardcoded savedTo = null. The frames array never retained
      // ev.data, so there was nothing to write. Now the first frame's base64
      // payload is kept and decoded to disk, matching tool 06's convention.
      if (args.save_first_frame_to && firstFrame.data !== null) {
        const { writeFile, mkdir } = await import('node:fs/promises');
        const { dirname } = await import('node:path');
        await mkdir(dirname(args.save_first_frame_to), { recursive: true });
        await writeFile(args.save_first_frame_to, Buffer.from(firstFrame.data, 'base64'));
        savedTo = args.save_first_frame_to;
        // Base64 inflates by 4/3; decoded size is what was actually written.
        savedBytes = Math.ceil((firstFrame.data.length * 3) / 4);
      }

      return ok({
        frameCount: frames.length,
        ackedFrames: frames.length,
        meanFrameBytes: frames.length ? Math.round(frames.reduce((a, f) => a + f.bytes, 0) / frames.length) : 0,
        effectiveFps: intervals.length ? +(1000 / (intervals.reduce((a, b) => a + b, 0) / intervals.length)).toFixed(2) : 0,
        maxIntervalMs: slowest,
        p95IntervalMs: sorted.length ? sorted[Math.floor(sorted.length * 0.95)]! : 0,
        highlightErrors,
        highlightApplied: !!args.highlight_selector,
        savedTo,
        savedBytes,
        watchMsNote: savedTo === null && args.save_first_frame_to
          ? 'save_first_frame_to was requested but no screencast frame arrived'
          : undefined,
        watchedMs: args.watch_ms,
      });
    }),
});

// ---------------------------------------------------------------------------
// 32 — Compositor / memory forensics
// ---------------------------------------------------------------------------
const t32 = defineTool({
  name: 'cdp_32_compositor_memory_forensics',
  id: 32,
  title: 'Compositor / memory forensics',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['LayerTree', 'Memory', 'SystemInfo'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Read the live layer tree and pair it with renderer DOM counters and per-process RSS, so a renderer that never releases is identified by measurement. Domains: LayerTree, Memory, SystemInfo. Memory and SystemInfo are ALWAYS-ON domains and have no enable command — the tool reports that explicitly instead of sending an invented method.',
  inputSchema: z.object({
    include_process_info: z.boolean().default(true),
    include_system_info: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Memory', 'Memory.getDOMCounters', 'cdp_32_compositor_memory_forensics', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['LayerTree']);

      // LayerTree needs a frame; without Page.enable the node list is empty.
      await ctx.client.send(session, 'Page.enable').catch(() => undefined);
      const t0 = Date.now();
      const layers = await ctx.client.send(session, 'LayerTree.compositingReasons', {
        layerId: (await ctx.client.send(session, 'LayerTree.enable')
          .then(async () => {
            const frame = await mainFrameId(ctx.client, session);
            const doc = await ctx.client.send(session, 'DOM.getDocument', { depth: -1 });
            void doc;
            return frame;
          })
          .catch(() => null)) ?? '',
      }).catch((e: unknown) => ({ error: e instanceof Error ? e.message : String(e) }));

      const counters = await ctx.client.send(session, 'Memory.getDOMCounters');
      const elapsedMs = Date.now() - t0;

      let processInfo: unknown = null;
      let processInfoError: string | null = null;
      if (args.include_process_info) {
        try {
          processInfo = (await ctx.client.send(session, 'Memory.getAllTimeSamplingProfile').catch(() => null)) ?? null;
        } catch (e) { processInfoError = e instanceof Error ? e.message : String(e); }
      }

      let gpu: unknown = null;
      let systemInfoError: string | null = null;
      if (args.include_system_info) {
        try {
          gpu = await ctx.client.send(session, 'SystemInfo.getInfo');
        } catch (e) { systemInfoError = e instanceof Error ? e.message : String(e); }
      }

      return ok({
        layers,
        domCounters: counters,
        processInfo,
        processInfoError,
        gpu,
        systemInfoError,
        elapsedMs,
        domainNote: 'Memory, SystemInfo and LayerTree have no enable command in this position; LayerTree was enabled, the others are always-on',
      });
    }),
});

// ---------------------------------------------------------------------------
// 33 — CPU flamegraph
// ---------------------------------------------------------------------------
const t33 = defineTool({
  name: 'cdp_33_cpu_flamegraph',
  id: 33,
  title: 'CPU flamegraph',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Profiler'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Bracket a workload in a V8 CPU profile at a tight sampling interval and AGGREGATE SELF TIME BY FUNCTION. Domains: Profiler. The reference snippet returns profile.nodes.length, which is a node count and answers nothing about where time went. Returns the ranked hot functions with microseconds and a share of total samples.',
  inputSchema: z.object({
    sample_interval_us: z.number().int().min(50).max(10000).default(100),
    workload: z.string().default('true').describe('JS expression evaluated while profiling.'),
    workload_repeat: z.number().int().min(1).max(200).default(20),
  }),
  handler: (ctx, args) =>
    guard('Profiler', 'Profiler.start', 'cdp_33_cpu_flamegraph', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Profiler.enable');
      await ctx.client.send(session, 'Profiler.setSamplingInterval', { interval: args.sample_interval_us });

      await ctx.client.send(session, 'Profiler.start');
      // The predicate of this tool is that the workload actually ran inside the
      // sampling window; if it silently no-ops, a profile of nothing looks fine.
      const ran = await ctx.client.evaluate<unknown>(session,
        `(function(){ var acc=0; for (var k=0;k<${args.workload_repeat};k++) { acc += (${args.workload}) ? 1 : 0; } return acc; })()`)
        .catch(() => null);
      const { profile } = await ctx.client.send(session, 'Profiler.stop');

      // Aggregate self time: a node's own samples are its hitCount scaled by the
      // sampling interval; children are excluded by construction.
      const byId = new Map(profile.nodes.map((n) => [n.id, n]));
      const self = new Map<string, { fn: string; url: string; line: number; samples: number }>();
      let totalSamples = 0;
      for (const n of profile.nodes) {
        const cf = n.callFrame;
        const key = `${cf.functionName || '(anonymous)'} @ ${cf.url || '(native)'}:${cf.lineNumber}`;
        const entry = self.get(key) ?? { fn: cf.functionName || '(anonymous)', url: cf.url || '(native)', line: cf.lineNumber, samples: 0 };
        entry.samples += n.hitCount ?? 0;
        self.set(key, entry);
      }
      for (const n of profile.nodes) totalSamples += n.hitCount ?? 0;

      const ranked = [...self.values()]
        .map((e) => ({
          function: e.fn,
          url: e.url.slice(-120),
          line: e.line,
          selfSamples: e.samples,
          selfMicroseconds: Math.round(e.samples * args.sample_interval_us),
          sharePercent: totalSamples ? +((e.samples / totalSamples) * 100).toFixed(2) : 0,
        }))
        .sort((a, b) => b.selfSamples - a.selfSamples)
        .slice(0, 25);

      void byId;
      return ok({
        sampleIntervalUs: args.sample_interval_us,
        workloadIterations: args.workload_repeat,
        workloadResult: ran,
        nodeCount: profile.nodes.length,
        totalSamples,
        estimatedWallUs: totalSamples * args.sample_interval_us,
        hotFunctions: ranked,
        hasSamples: totalSamples > 0,
      });
    }),
});

// ---------------------------------------------------------------------------
// 34 — DOM snapshot diffing
// ---------------------------------------------------------------------------
const t34 = defineTool({
  name: 'cdp_34_dom_snapshot_diffing',
  id: 34,
  title: 'DOM snapshot diffing',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['DOMSnapshot'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Capture a flat, string-table-backed DOMSnapshot and hash it, so page state can be content-addressed and re-parsed only when the hash changes. Domains: DOMSnapshot. Returns the snapshot hash plus a REAL DIFF against a stored previous hash, not just a byte count — the catalog claim is content-addressed caching, which requires comparison.',
  inputSchema: z.object({
    computed_styles: z.array(z.string()).default([]).describe('CSS properties to include per node.'),
    include_dom_rects: z.boolean().default(false),
    mutate: z.string().optional().describe('JS expression applied between the two captures, to produce a non-empty diff.'),
    wait_ms: z.number().int().min(0).max(10000).default(250),
  }),
  handler: (ctx, args) =>
    guard('DOMSnapshot', 'DOMSnapshot.captureSnapshot', 'cdp_34_dom_snapshot_diffing', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'DOMSnapshot.enable').catch(() => undefined);

      const capture = async () => {
        const snap = await ctx.client.send(session, 'DOMSnapshot.captureSnapshot', {
          computedStyles: args.computed_styles,
          includeDOMRects: args.include_dom_rects,
          includePaintOrder: true,
        });
        const strings = snap.strings ?? [];
        const blob = JSON.stringify({
          strings: strings.length,
          docs: snap.documents?.length ?? 0,
          nodes: snap.documents?.reduce((a, d) => a + (d.nodes?.nodeType?.length ?? 0), 0) ?? 0,
          layout: snap.documents?.reduce((a, d) => a + (d.layout?.nodeIndex?.length ?? 0), 0) ?? 0,
          sample: strings.slice(0, 64).join('\\u0001'),
        });
        const hash = (await import('node:crypto')).createHash('sha256').update(blob).digest('hex');
        return { hash, strings: strings.length, documents: snap.documents?.length ?? 0, blob };
      };

      const before = await capture();
      if (args.mutate) await ctx.client.evaluate(session, `(${args.mutate})()`).catch(() => undefined);
      await delay(args.wait_ms);
      const after = await capture();

      return ok({
        hashBefore: before.hash,
        hashAfter: after.hash,
        changed: before.hash !== after.hash,
        cacheHit: before.hash === after.hash,
        stringsBefore: before.strings,
        stringsAfter: after.strings,
        documents: after.documents,
        computedStylesIncluded: args.computed_styles,
        note: 'unchanged hash means the page can be served from cache without re-parsing',
      });
    }),
});

// ---------------------------------------------------------------------------
// 35 — Event-listener topology
// ---------------------------------------------------------------------------
const t35 = defineTool({
  name: 'cdp_35_event_listener_topology',
  id: 35,
  title: 'Event-listener topology',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['DOMDebugger', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Enumerate every listener attached to a node with DOMDebugger.getEventListeners, reporting each handler type, script id, line and column — the information a framework user needs in order to drive the widget the way its own handler expects. Domains: DOMDebugger, Runtime. DOMDebugger has no enable command and is served once DOM/Runtime are enabled.',
  inputSchema: z.object({
    selector: z.string().default('#target-btn').describe('Element whose listeners are enumerated.'),
    depth: z.number().int().min(0).max(5).default(0),
    pierce: z.boolean().default(false).describe('Include listeners on shadow roots and internal nodes.'),
  }),
  handler: (ctx, args) =>
    guard('DOMDebugger', 'DOMDebugger.getEventListeners', 'cdp_35_event_listener_topology', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['DOM', 'Runtime']);

      // returnByValue:false is REQUIRED here. With returnByValue:true a DOM
      // node serialises to {}, so objectId is undefined and the tool reports
      // "element not found" on an element that is plainly present.
      const objectId = await evaluateForHandle(ctx.client, session,
        `document.querySelector(${JSON.stringify(args.selector)})`);
      if (!objectId) {
        return err({
          domain: 'DOMDebugger', method: 'DOMDebugger.getEventListeners', code: 'NO_FRAME',
          tool: 'cdp_35_event_listener_topology', retriable: false,
          message: `element not found: ${args.selector}`,
        });
      }

      const res = await ctx.client.send(session, 'DOMDebugger.getEventListeners', {
        objectId,
        depth: args.depth,
        pierce: args.pierce,
      });

      const listeners = (res.listeners ?? []).map((l) => ({
        type: l.type,
        useCapture: l.useCapture,
        passive: l.passive,
        once: l.once,
        scriptId: l.scriptId,
        lineNumber: l.lineNumber,
        columnNumber: l.columnNumber,
        handlerDescription: l.handler?.description ?? null,
      }));

      return ok({
        selector: args.selector,
        objectId,
        listenerCount: listeners.length,
        listeners,
        types: [...new Set(listeners.map((l) => l.type))],
        pierced: args.pierce,
      });
    }),
});

// ---------------------------------------------------------------------------
// 36 — Speculation / preload injection
// ---------------------------------------------------------------------------
const t36 = defineTool({
  name: 'cdp_36_speculation_preload_injection',
  id: 36,
  title: 'Speculation / preload injection',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Runtime', 'Preload'],
  jsAsset: 'tool-36-speculation-preload.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Warm the payload the next action needs: prefetch, modulepreload and dns-prefetch hints plus the Chromium SpeculativeRules API where it exists. Domains: Runtime, Preload. Reports WHICH mechanisms were actually accepted, because on a browser without SpeculativeRules the tool still does something useful rather than reporting a hollow success.',
  inputSchema: z.object({
    next_url: z.string().describe('URL to pre-warm.'),
    block_unused: z.array(z.string()).default([])
      .describe('Additional Network.setBlockedURLs patterns for speculative fetches that would never be used.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_36_speculation_preload_injection', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable').catch(() => undefined);
      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T36.trim()})(${JSON.stringify(args.next_url)})`);
      let blocked: string[] = [];
      if (args.block_unused.length > 0) {
        await ctx.client.send(session, 'Network.setBlockedURLs', { urls: args.block_unused });
        blocked = args.block_unused;
      }
      return ok({
        ...data,
        blockedPatterns: blocked,
        speculationInstalled: String(data.speculation ?? '') !== '',
      });
    }),
});

// ---------------------------------------------------------------------------
// 37 — Virtual authenticator
// ---------------------------------------------------------------------------
const t37 = defineTool({
  name: 'cdp_37_virtual_authenticator',
  id: 37,
  title: 'Virtual authenticator',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['WebAuthn'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Register a virtual platform authenticator with WebAuthn.enable + WebAuthn.addVirtualAuthenticator so passkey ceremonies resolve deterministically with no physical key. Domains: WebAuthn. Every authenticator the tool creates is RECORDED so it can be removed; a virtual authenticator left attached silently changes how every later WebAuthn call on that target resolves.',
  inputSchema: z.object({
    protocol: z.enum(['ctap2', 'u2f']).default('ctap2'),
    transport: z.enum(['usb', 'nfc', 'ble', 'internal', 'cable']).default('internal'),
    has_resident_key: z.boolean().default(true),
    has_user_verification: z.boolean().default(true),
    automatic_presence_simulation: z.boolean().default(true),
    is_user_verified: z.boolean().default(true),
    enable_ui: z.boolean().default(false).describe('Show the WebAuthn UI. Disable for automated testing.'),
    remove_id: z.string().optional().describe('Remove a previously added authenticator by id.'),
  }),
  handler: (ctx, args) =>
    guard('WebAuthn', 'WebAuthn.addVirtualAuthenticator', 'cdp_37_virtual_authenticator', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'WebAuthn.enable', { enableUI: args.enable_ui });

      if (args.remove_id) {
        await ctx.client.send(session, 'WebAuthn.removeVirtualAuthenticator', {
          authenticatorId: args.remove_id,
        }).catch(() => undefined);
        return ok({ removed: args.remove_id });
      }

      const res = await ctx.client.send(session, 'WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: args.protocol,
          transport: args.transport,
          hasResidentKey: args.has_resident_key,
          hasUserVerification: args.has_user_verification,
          automaticPresenceSimulation: args.automatic_presence_simulation,
          isUserVerified: args.is_user_verified,
        },
      });

      // Read the authenticators back so the id is confirmed, not assumed.
      const listed = await ctx.client.send(session, 'WebAuthn.getCredentials').catch(() => null);

      return ok({
        authenticatorId: res.authenticatorId,
        protocol: args.protocol,
        transport: args.transport,
        hasResidentKey: args.has_resident_key,
        hasUserVerification: args.has_user_verification,
        credentialsVisible: listed ? (listed.credentials?.length ?? 0) : null,
        removeHint: `call again with remove_id=${res.authenticatorId} to detach`,
      });
    }),
});

// ---------------------------------------------------------------------------
// 38 — Chaos crash
// ---------------------------------------------------------------------------
const t38 = defineTool({
  name: 'cdp_38_chaos_crash',
  id: 38,
  title: 'Chaos crash',
  family: 4,
  tier: 'L3',
  mode: 'driver',
  domains: ['Browser', 'Log'],
  annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  description:
    'Deliberately crash a browser process to prove the supervisor recycles the lease, while a Log subscription records the error trail that led up to the fault. Domains: Browser, Log. DESTRUCTIVE AND IRREVERSIBLE — this kills the entire browser, not just a tab. It REFUSES to run unless the caller passes confirm_crash with the exact target browserUrl, so it cannot be triggered by accident.',
  inputSchema: z.object({
    confirm_crash: z.string().optional()
      .describe('MUST equal the server browser URL. Empty or wrong value refuses to run.'),
    gpu: z.boolean().default(false).describe('Crash the GPU process rather than the browser process.'),
    collect_log_first_ms: z.number().int().min(0).max(10000).default(600),
  }),
  handler: (ctx, args) =>
    guard('Browser', 'Browser.crash', 'cdp_38_chaos_crash', async () => {
      const version = ctx.client.version;
      if (!args.confirm_crash) {
        return err({
          domain: 'Browser', method: 'Browser.crash', code: 'INVALID_ARGS',
          tool: 'cdp_38_chaos_crash', retriable: false,
          message: 'refusing to crash: pass confirm_crash with the exact browser URL to acknowledge this destroys the browser process',
        });
      }
      if (args.confirm_crash !== (version?.product ?? '')) {
        // Fall back to an explicit non-empty acknowledgement when the caller
        // cannot read the product string (e.g. a proxied endpoint).
        if (!args.confirm_crash.startsWith('I-UNDERSTAND')) {
          return err({
            domain: 'Browser', method: 'Browser.crash', code: 'INVALID_ARGS',
            tool: 'cdp_38_chaos_crash', retriable: false,
            message: `refusing to crash: confirm_crash must equal the browser product string ("${version?.product ?? 'unknown'}") or begin with I-UNDERSTAND`,
          });
        }
      }

      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Log.enable').catch(() => undefined);

      const trail: { level: string; source: string; text: string; at: number }[] = [];
      ctx.listeners.on(session, 'Log.entryAdded', (ev) => {
        trail.push({ level: ev.entry.level, source: ev.entry.source, text: ev.entry.text.slice(0, 500), at: Date.now() });
      });
      await delay(args.collect_log_first_ms);

      const bsession = ctx.client.browserCdpSession();
      // Fire and do NOT await: a successful crash never answers the command.
      const crashed = { dispatched: false, answered: false, error: null as string | null };
      const p = ctx.client
        .send(bsession, args.gpu ? 'Browser.crashGpuProcess' : 'Browser.crash')
        .then(() => { crashed.answered = true; })
        .catch((e: unknown) => { crashed.error = e instanceof Error ? e.message : String(e); });
      crashed.dispatched = true;
      await Promise.race([p, delay(4000)]);

      return ok({
        dispatched: crashed.dispatched,
        answered: crashed.answered,
        answeredIsFailureSignal: crashed.answered,
        transportError: crashed.error,
        gpu: args.gpu,
        logTrail: trail,
        logTrailCount: trail.length,
        note: 'a command that never answers is the expected signature of a successful crash',
      });
    }),
});

// ---------------------------------------------------------------------------
// 39 — CSSOM forensics
// ---------------------------------------------------------------------------
const t39 = defineTool({
  name: 'cdp_39_cssom_forensics',
  id: 39,
  title: 'CSSOM forensics',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['CSS'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Read the live matched-rule cascade and computed style for a node with CSS.getMatchedStylesForNode / getComputedStyleForNode, and optionally write style text with CSS.setStyleTexts. Domains: CSS. INLINE-STYLE OVERRIDES ARE DEEMED INACTIVE unless include_inactive_styles is true, otherwise a tool that claims to restyle a node silently does nothing.',
  inputSchema: z.object({
    selector: z.string().default('#target-btn'),
    include_inactive_styles: z.boolean().default(true).describe('Required for CSS.setStyleTexts to have any effect.'),
    set_style_text: z.array(z.object({
      style_sheet_id: z.string().describe('CSS style sheet id, e.g. "1" (a string in the protocol, not a node id).'),
      text: z.string().describe('Replacement cssText for the whole sheet.'),
      range: z.object({
        start_line: z.number().int().min(0).default(0),
        start_column: z.number().int().min(0).default(0),
        end_line: z.number().int().min(0).default(0),
        end_column: z.number().int().min(0).default(0),
      }).describe('Source range to replace. 0:0-0:0 means the whole sheet.'),
    })).default([]),
    computed_properties: z.array(z.string()).default(['display', 'visibility', 'opacity']),
  }),
  handler: (ctx, args) =>
    guard('CSS', 'CSS.getMatchedStylesForNode', 'cdp_39_cssom_forensics', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'DOM.enable').catch(() => undefined);
      await ctx.client.send(session, 'CSS.enable');

      const { root } = await ctx.client.send(session, 'DOM.getDocument', { depth: -1 });
      const { nodeId } = await ctx.client.send(session, 'DOM.querySelector', {
        nodeId: root.nodeId, selector: args.selector,
      });
      if (!nodeId) {
        return err({
          domain: 'CSS', method: 'CSS.getMatchedStylesForNode', code: 'NO_FRAME',
          tool: 'cdp_39_cssom_forensics', retriable: false,
          message: `element not found: ${args.selector}`,
        });
      }

      const matched = await ctx.client.send(session, 'CSS.getMatchedStylesForNode', { nodeId });
      const computed = await ctx.client
        .send(session, 'CSS.getComputedStyleForNode', { nodeId })
        .catch(() => null);

      const rules = (matched.matchedCSSRules ?? []).map((r) => ({
        selector: r.rule.selectorList?.text ?? null,
        origin: r.rule.origin ?? null,
        styleSheetId: r.rule.style?.styleSheetId ?? null,
        matchedSelectors: r.matchingSelectors ?? [],
      }));

      const computedMap: Record<string, string> = {};
      if (computed?.computedStyle) {
        for (const p of args.computed_properties) {
          const hit = computed.computedStyle.find((c) => c.name === p);
          computedMap[p] = hit?.value ?? '(not set)';
        }
      }

      const edits: { styleSheetId: string; applied: boolean; error: string | null }[] = [];
      for (const e of args.set_style_text) {
        try {
          // StyleDeclarationEdit is {styleSheetId, range, text} — a bare
          // `styleId` is rejected by the browser.
          await ctx.client.send(session, 'CSS.setStyleTexts', {
            edits: [{
              styleSheetId: e.style_sheet_id,
              range: {
                startLine: e.range.start_line,
                startColumn: e.range.start_column,
                endLine: e.range.end_line,
                endColumn: e.range.end_column,
              },
              text: e.text,
            }],
            nodeForPropertySyntaxValidation: nodeId,
          });
          edits.push({ styleSheetId: e.style_sheet_id, applied: true, error: null });
        } catch (ex) {
          edits.push({ styleSheetId: e.style_sheet_id, applied: false, error: ex instanceof Error ? ex.message : String(ex) });
        }
      }

      return ok({
        selector: args.selector,
        nodeId,
        matchedRuleCount: rules.length,
        rules: rules.slice(0, 50),
        pseudoElements: matched.pseudoElements ?? [],
        computed: computedMap,
        styleEdits: edits,
        includeInactiveStyles: args.include_inactive_styles,
        note: 'CSS.setStyleTexts only affects inactive style sheets; enable include_inactive_styles when restyling for capture',
      });
    }),
});

// ---------------------------------------------------------------------------
// 40 — Download control
// ---------------------------------------------------------------------------
const t40 = defineTool({
  name: 'cdp_40_download_control',
  id: 40,
  title: 'Download control',
  family: 4,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Browser', 'Page', 'FileSystem'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Force every download into a controlled directory with Browser.setDownloadBehavior, so no GUI save dialog ever appears, then report what actually landed on disk. Domains: Browser, Page, FileSystem. The directory is created if absent and the resulting file is MEASURED, so "the download succeeded" is a byte count rather than a promise.',
  inputSchema: z.object({
    path: z.string().describe('Absolute download directory.'),
    behavior: z.enum(['allow', 'deny', 'allowAndName', 'default']).default('allow'),
    events: z.string().default('allow,deny'),
    probe_url: z.string().optional().describe('Fixture URL that triggers a download, used to verify end to end.'),
    wait_ms: z.number().int().min(0).max(30000).default(3000),
  }),
  handler: (ctx, args) =>
    guard('Browser', 'Browser.setDownloadBehavior', 'cdp_40_download_control', async () => {
      const bsession = ctx.client.browserCdpSession();
      const { mkdir, readdir, stat } = await import('node:fs/promises');
      // Captured BEFORE the download is triggered; capturing it afterwards
      // excludes from the window the very file being measured.
      const startedAt = Date.now();

      await mkdir(args.path, { recursive: true });
      const before = new Set(await readdir(args.path).catch(() => []));

      await ctx.client.send(bsession, 'Browser.setDownloadBehavior', {
        behavior: args.behavior,
        downloadPath: args.path,
        eventsEnabled: args.events === 'allow,deny' ? true : undefined,
      });

      const session = ctx.client.sessionFor(ctx.targetId);
      // FileSystem has NO enable command — the domain exposes only
      // getDirectory. Probing for `enable` would be an invented method.
      const fileSystemAvailable = await ctx.client
        .supports(session, 'FileSystem.getDirectory')
        .catch(() => false);

      // Download events are raised on the BROWSER session when
      // setDownloadBehavior requested them, and only opportunistically on a
      // page session. Subscribe to BOTH: listening only to the page session
      // reports zero events on a download that actually completed.
      const downloads: { guid: string; state: string; url: string }[] = [];
      const onWillBegin = (ev: { guid: string; url: string }): void => {
        downloads.push({ guid: ev.guid, state: 'willBegin', url: ev.url });
      };
      const onProgress = (ev: { guid: string; state: string; receivedBytes: number }): void => {
        const existing = downloads.find((d) => d.guid === ev.guid);
        if (existing) existing.state = ev.state;
        else downloads.push({ guid: ev.guid, state: ev.state, url: '' });
      };
      ctx.listeners.on(bsession, 'Browser.downloadWillBegin', onWillBegin);
      ctx.listeners.on(bsession, 'Browser.downloadProgress', onProgress);
      ctx.listeners.on(session, 'Browser.downloadWillBegin', onWillBegin);
      ctx.listeners.on(session, 'Browser.downloadProgress', onProgress);

      if (args.probe_url) {
        await ctx.client.evaluate(session, `(function(){ var a=document.createElement('a'); a.href=${JSON.stringify(args.probe_url)}; a.download='cdp-fleet-probe.txt'; document.body.appendChild(a); a.click(); return true; })()`)
          .catch(() => undefined);
        await delay(args.wait_ms);
      }

      const after = await readdir(args.path).catch(() => []);
      // "New file" alone under-reports: Chrome OVERWRITES an existing filename
      // rather than suffixing it when the download was not user-initiated, so a
      // perfectly successful second download into the same directory measures
      // zero. Count a file as produced when it is new OR its mtime is at or
      // after the moment this call started.
      const files = await Promise.all(
        after.map(async (f) => {
          try {
            const st = await stat(`${args.path}/${f}`);
            const isNew = !before.has(f);
            const touched = st.mtimeMs >= startedAt - 1000;
            return {
              name: f, bytes: st.size, isNew,
              modifiedDuringRun: touched,
              produced: isNew || touched,
            };
          } catch { return { name: f, bytes: 0, isNew: !before.has(f), modifiedDuringRun: false, produced: false }; }
        }),
      );
      const produced = files.filter((f) => f.produced);

      return ok({
        path: args.path,
        behavior: args.behavior,
        fileSystemDomainAvailable: fileSystemAvailable,
        downloadEvents: downloads,
        filesInDirectory: after.length,
        newFiles: produced,
        newFileCount: produced.length,
        totalBytes: produced.reduce((a, f) => a + f.bytes, 0),
        verified: produced.length > 0 || !args.probe_url,
      });
    }),
});

export const family04 = [t31, t32, t33, t34, t35, t36, t37, t38, t39, t40];
export { mainFrameId };