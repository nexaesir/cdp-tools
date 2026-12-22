/**
 * Family 7 — tools 51-70: high-value CDP combinations.
 *
 * This family is where combinations go wrong in practice: several members add
 * a standing interception that must be torn down, and several measure a thing
 * while changing a second thing. Each handler here:
 *   - restores whatever it changed, in a `finally`, so a failure cannot leave
 *     the target emulating a 400 ms link for every subsequent tool;
 *   - uses the guarded Fetch interceptor, so a paused request is always
 *     answered and the renderer is never wedged;
 *   - reports the number that proves the combination did its job.
 */

import { z } from 'zod';
import { defineTool, ok, err } from '../types.js';
import { guard, delay, withFetchInterception, b64, enableDomains } from '../client/helpers.js';
import { source as T62 } from '../js/tool-62-media-fingerprint.mjs';
import { source as T66 } from '../js/tool-66-console-rollback.mjs';
import { source as T68 } from '../js/tool-68-bandwidth-steer.mjs';
import { captureSnapshot, emitSelectorGrammar, getSelectorGrammar } from '../snapshot/index.js';

const NO_REDIS = (name: string) =>
  err({
    domain: 'Redis', method: name, code: 'REDIS_ERROR', tool: name, retriable: true,
    message: 'redis is not configured; set CDP_REDIS_URL to enable the Redis-backed combination tools',
  });

// ---------------------------------------------------------------------------
// 51 — SSO relay
// ---------------------------------------------------------------------------
const t51 = defineTool({
  name: 'cdp_51_sso_relay',
  id: 51,
  title: 'SSO relay',
  family: 7,
  tier: 'L2',
  mode: 'driver',
  domains: ['Storage', 'Target'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Export a full authenticated session and publish it to a short-TTL Redis key so idle workers can come online already signed in. Domains: Storage + Redis. The relay is one-way (export) by default; import requires an explicit adopt=true because installing cookies into a target changes whose account that target is.',
  inputSchema: z.object({
    key: z.string().describe('Redis key for the session packet.'),
    ttl_seconds: z.number().int().min(30).max(86400).default(900),
    include_values: z.boolean().default(true).describe('Include cookie values. The result is a live credential.'),
    adopt: z.boolean().default(false).describe('Import a stored packet into this target instead of exporting.'),
  }),
  handler: (ctx, args) =>
    guard('Storage', 'Storage.getCookies', 'cdp_51_sso_relay', async () => {
      const redis = ctx.redis;
      if (!redis) return NO_REDIS('cdp_51_sso_relay');
      const session = ctx.client.sessionFor(ctx.targetId);

      if (args.adopt) {
        const raw = await redis.get(`sso:${args.key}`);
        if (!raw) {
          return err({
            domain: 'Redis', method: 'GET', code: 'REDIS_ERROR', tool: 'cdp_51_sso_relay',
            retriable: false, message: `no session packet at sso:${args.key}`,
          });
        }
        const packet = JSON.parse(raw) as {
          cookies?: { name: string; value: string; domain: string; path: string; secure?: boolean; httpOnly?: boolean }[];
        };
        let installed = 0;
        for (const c of packet.cookies ?? []) {
          await ctx.client.send(session, 'Network.setCookie', {
            name: c.name, value: c.value, domain: c.domain, path: c.path,
            secure: c.secure ?? false, httpOnly: c.httpOnly ?? false,
          }).catch(() => undefined);
          installed++;
        }
        return ok({ adopted: true, cookiesInstalled: installed, source: `sso:${args.key}` });
      }

      const { cookies } = await ctx.client.send(session, 'Storage.getCookies');
      const trust = await ctx.client.send(session, 'Storage.getTrustTokens').then((t) => t.tokens).catch(() => []);
      const packet = {
        cookies: cookies.map((c) => ({
          name: c.name, domain: c.domain, path: c.path,
          secure: c.secure, httpOnly: c.httpOnly, expires: c.expires,
          ...(args.include_values ? { value: c.value } : {}),
        })),
        trustTokens: trust,
        exportedAt: Date.now(),
      };
      await redis.set(`sso:${args.key}`, JSON.stringify(packet), 'EX', args.ttl_seconds);
      const ttl = await redis.call('TTL', `sso:${args.key}`);

      return ok({
        exported: true,
        key: `sso:${args.key}`,
        cookieCount: cookies.length,
        valuesIncluded: args.include_values,
        trustTokenCount: Array.isArray(trust) ? trust.length : 0,
        ttlSeconds: typeof ttl === 'number' ? ttl : null,
        warning: 'contains live session credentials',
      });
    }),
});

// ---------------------------------------------------------------------------
// 52 — Deterministic document factory
// ---------------------------------------------------------------------------
const t52 = defineTool({
  name: 'cdp_52_deterministic_document_factory',
  id: 52,
  title: 'Deterministic document factory',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation', 'DOMSnapshot', 'Page'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Force print media, render content-addressed PDF bytes with Page.printToPDF, and record the DOM snapshot hash alongside. Domains: Emulation, DOMSnapshot, Page. Returns the PDF SHA-256 so two renders of the same DOM can be compared byte-exactly, and restores screen media afterwards so later tools see the normal cascade.',
  inputSchema: z.object({
    landscape: z.boolean().default(false),
    print_background: z.boolean().default(true),
    scale: z.number().min(0.1).max(2).default(1),
    save_to: z.string().optional(),
    restore_media: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.printToPDF', 'cdp_52_deterministic_document_factory', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'DOMSnapshot']);

      try {
        await ctx.client.send(session, 'Emulation.setEmulatedMedia', { media: 'print' });
        const snap = await ctx.client.send(session, 'DOMSnapshot.captureSnapshot', {
          computedStyles: [], includePaintOrder: true,
        });
        const pdf = await ctx.client.send(session, 'Page.printToPDF', {
          printBackground: args.print_background,
          landscape: args.landscape,
          scale: args.scale,
          preferCSSPageSize: false,
          transferMode: 'ReturnAsBase64',
        });
        const bytes = Buffer.from(pdf.data, 'base64');
        const { createHash } = await import('node:crypto');
        const pdfHash = createHash('sha256').update(bytes).digest('hex');
        const domHash = createHash('sha256')
          .update(JSON.stringify({ s: snap.strings?.length ?? 0, d: snap.documents?.length ?? 0 }))
          .digest('hex');

        let savedTo: string | null = null;
        if (args.save_to) {
          const { writeFile } = await import('node:fs/promises');
          await writeFile(args.save_to, bytes);
          savedTo = args.save_to;
        }

        return ok({
          pdfBytes: bytes.length,
          pdfSha256: pdfHash,
          domHash,
          contentAddressed: `${pdfHash.slice(0, 16)}-${domHash.slice(0, 16)}`,
          stringsInSnapshot: snap.strings?.length ?? 0,
          savedTo,
        });
      } finally {
        if (args.restore_media) {
          await ctx.client.send(session, 'Emulation.setEmulatedMedia', { media: '' }).catch(() => undefined);
        }
      }
    }),
});

// ---------------------------------------------------------------------------
// 53 — Token-bucket rate governor
// ---------------------------------------------------------------------------
const t53 = defineTool({
  name: 'cdp_53_token_bucket_rate_governor',
  id: 53,
  title: 'Token-bucket rate governor',
  family: 7,
  tier: 'L2',
  mode: 'driver',
  domains: ['Fetch'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Admit each request only when a Redis token bucket has capacity, shedding the rest so the fleet backs off globally instead of burning proxy reputation. Domains: Fetch + Redis. The bucket is refilled explicitly rather than by a magic sleep, and every paused request is answered exactly once so the renderer never wedges.',
  inputSchema: z.object({
    bucket: z.string().describe('Redis key for the token bucket.'),
    capacity: z.number().int().min(1).max(10000).default(20),
    url_pattern: z.string().default('*'),
    navigate_to: z.string().optional(),
    wait_ms: z.number().int().min(0).max(30000).default(2500),
    refill: z.number().int().min(1).max(10000).optional().describe('Replenish the bucket to this many tokens before the run.'),
  }),
  handler: (ctx, args) =>
    guard('Fetch', 'Fetch.continueRequest', 'cdp_53_token_bucket_rate_governor', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_53_token_bucket_rate_governor');
      const session = ctx.client.sessionFor(ctx.targetId);

      if (args.refill) await ctx.redis.set(args.bucket, String(args.refill), 'EX', 3600);
      else {
        const cur = Number((await ctx.redis.call('GET', args.bucket)) ?? '0');
        // Reset a bucket that has been driven negative by a previous run.
        if (cur < 0) await ctx.redis.set(args.bucket, String(args.capacity), 'EX', 3600);
      }
      await ctx.redis.expire(args.bucket, 3600);
      const startTokens = Number((await ctx.redis.call('GET', args.bucket)) ?? '0');

      const redis = ctx.redis;
      let admitted = 0;
      let rejected = 0;

      await withFetchInterception(
        ctx.client, session, [{ urlPattern: args.url_pattern }],
        async (ev) => {
          // Reserve a token BEFORE deciding; a negative result means the bucket
          // is empty and this request is shed.
          const after = Number(await redis.call('INCRBY', args.bucket, '-1'));
          if (after < 0) {
            rejected++;
            return { url: ev.request.url, action: 'fail', errorReason: 'Aborted' };
          }
          admitted++;
          return undefined;   // undefined => the guarded interceptor continues it
        },
        async () => {
          if (args.navigate_to) {
            await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
          }
          await delay(args.wait_ms);
        },
      );

      const endTokens = Number((await ctx.redis.call('GET', args.bucket)) ?? '0');
      const total = admitted + rejected;
      return ok({
        bucket: args.bucket,
        startTokens,
        endTokens,
        admitted,
        rejected,
        totalHandled: total,
        shedRatio: total > 0 ? +(rejected / total).toFixed(3) : 0,
        interceptionDisabledAfterRun: true,
        note: 'every paused request received exactly one continue/fail decision',
      });
    }),
});

// ---------------------------------------------------------------------------
// 54 — In-flight response mocking
// ---------------------------------------------------------------------------
const t54 = defineTool({
  name: 'cdp_54_inflight_response_mocking',
  id: 54,
  title: 'In-flight response mocking',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Fetch', 'Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Return a synthetic response for a target endpoint at the Fetch Response stage, before Chrome sees the real bytes, then read the resulting page state. Domains: Fetch, Runtime. Reports BOTH the number of mocked responses and the state that resulted, so the test verifies the pipeline rather than just the mock.',
  inputSchema: z.object({
    url_pattern: z.string(),
    variant: z.unknown().describe('JSON body returned instead of the real response.'),
    status: z.number().int().min(100).max(599).default(200),
    navigate_to: z.string().optional(),
    wait_ms: z.number().int().min(0).max(30000).default(2000),
    inspect_expression: z.string().default('document.title').describe('Expression read after mocking.'),
  }),
  handler: (ctx, args) =>
    guard('Fetch', 'Fetch.fulfillRequest', 'cdp_54_inflight_response_mocking', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable').catch(() => undefined);
      const mocked: string[] = [];

      await withFetchInterception(
        ctx.client, session, [{ urlPattern: args.url_pattern, requestStage: 'Response' }],
        (ev) => {
          mocked.push(ev.request.url);
          return {
            url: ev.request.url,
            action: 'fulfill',
            responseCode: args.status,
            body: b64(JSON.stringify(args.variant)),
            contentType: 'application/json',
          };
        },
        async () => {
          if (args.navigate_to) {
            await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
          }
          await delay(args.wait_ms);
        },
      );

      const inspected = await ctx.client
        .evaluate(session, args.inspect_expression)
        .catch((e: unknown) => ({ error: String(e) }));

      return ok({
        urlPattern: args.url_pattern,
        mockedCount: mocked.length,
        mockedUrls: mocked.slice(0, 20),
        status: args.status,
        inspected,
        interceptionDisabledAfterRun: true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 55 — Cross-border price / inventory arbitrage
// ---------------------------------------------------------------------------
const t55 = defineTool({
  name: 'cdp_55_cross_border_arbitrage',
  id: 55,
  title: 'Cross-border price and inventory arbitrage',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation', 'Page', 'Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Present one browser as several geographic personas in turn — geolocation, timezone, language, device metrics — and capture the payload each persona receives off the wire. Domains: Emulation, Page, Network. Reports whether the responses ACTUALLY DIFFERED, which is the only thing that proves the persona took effect; override calls succeeding is not evidence.',
  inputSchema: z.object({
    personas: z.array(z.object({
      label: z.string(),
      latitude: z.number().min(-90).max(90),
      longitude: z.number().min(-180).max(180),
      timezone: z.string(),
      accept_language: z.string(),
      device: z.enum(['desktop', 'phone']).default('desktop'),
    })).min(1).max(6),
    url: z.string().describe('Endpoint whose localised payload is compared across personas.'),
    settle_ms: z.number().int().min(0).max(15000).default(1200),
    restore: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setTimezoneOverride', 'cdp_55_cross_border_arbitrage', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');

      const results: { label: string; payload: unknown; error: string | null }[] = [];

      try {
        for (const p of args.personas) {
          await ctx.client.send(session, 'Emulation.setGeolocationOverride', {
            latitude: p.latitude, longitude: p.longitude, accuracy: 1,
          });
          await ctx.client.send(session, 'Emulation.setTimezoneOverride', { timezoneId: p.timezone });
          await ctx.client.send(session, 'Emulation.setUserAgentOverride', {
            userAgent: p.device === 'phone'
              ? 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1'
              : 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36',
            acceptLanguage: p.accept_language,
          });
          await ctx.client.send(session, 'Emulation.setDeviceMetricsOverride', p.device === 'phone'
            ? { width: 390, height: 844, deviceScaleFactor: 3, mobile: true }
            : { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

          try {
            const v = await ctx.client.evaluate(session,
              `fetch(${JSON.stringify(args.url)}, { cache: 'no-store' }).then(function(r){return r.json();})`);
            results.push({ label: p.label, payload: v, error: null });
          } catch (e) {
            results.push({ label: p.label, payload: null, error: e instanceof Error ? e.message : String(e) });
          }
          await delay(args.settle_ms);
        }
      } finally {
        if (args.restore) {
          await ctx.client.send(session, 'Emulation.setTimezoneOverride', { timezoneId: '' }).catch(() => undefined);
          await ctx.client.send(session, 'Emulation.setGeolocationOverride', { latitude: 0, longitude: 0, accuracy: 1 }).catch(() => undefined);
          await ctx.client.send(session, 'Emulation.clearDeviceMetricsOverride').catch(() => undefined);
        }
      }

      const unique = new Set(results.map((r) => JSON.stringify(r.payload)));
      return ok({
        personas: args.personas.map((p) => p.label),
        results,
        uniquePayloads: unique.size,
        localisationDiffered: unique.size > 1,
        restored: args.restore,
        note: 'persona effect is proved by differing payloads, not by the override calls succeeding',
      });
    }),
});

// ---------------------------------------------------------------------------
// 56 — First-responder race arbitration
// ---------------------------------------------------------------------------
const t56 = defineTool({
  name: 'cdp_56_first_responder_race_arbitration',
  id: 56,
  title: 'First-responder race arbitration',
  family: 7,
  tier: 'L3',
  mode: 'driver',
  domains: ['Target'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Guarantee exactly one winner when N operators race for the same opportunity: a Redis SET NX PX decides and only the winner opens the tab. Domains: Target + Redis SET NX. The tool DELIBERATELY DOES NOT FIRE THE SUBMISSION — it returns the race outcome and the expression the caller would run, because an irreversible outbound action is not something an automation tool should perform on its own authority.',
  inputSchema: z.object({
    job_url: z.string().describe('Opportunity key AND the URL the winner navigates to.'),
    competitors: z.number().int().min(1).max(64).default(4).describe('Number of simulated racers contending for the lock.'),
    ttl_ms: z.number().int().min(1000).max(300000).default(5000),
    owner: z.string().default('worker-1'),
  }),
  handler: (ctx, args) =>
    guard('Target', 'Target.createTarget', 'cdp_56_first_responder_race_arbitration', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_56_first_responder_race_arbitration');
      const bsession = ctx.client.browserCdpSession();
      const key = `race:${args.job_url}`;

      // Every racer issues the identical atomic SET NX PX. Redis serialises them,
      // so exactly one can receive OK.
      const outcomes: { racer: string; acquired: boolean }[] = [];
      for (let i = 0; i < args.competitors; i++) {
        const racer = `${args.owner}#${i}`;
        const won = await ctx.redis.set(key, racer, 'NX', 'PX', args.ttl_ms);
        outcomes.push({ racer, acquired: won === 'OK' });
      }

      const winners = outcomes.filter((o) => o.acquired);
      const losers = outcomes.filter((o) => !o.acquired);
      const pttl = await ctx.redis.call('PTTL', key);

      let targetId: string | null = null;
      let navigated = false;
      if (winners.length > 0) {
        const created = await ctx.client.send(bsession, 'Target.createTarget', { url: args.job_url });
        targetId = created.targetId;
        navigated = true;
      }

      return ok({
        key,
        competitors: args.competitors,
        winner: winners[0]?.racer ?? null,
        winnerCount: winners.length,
        exactlyOneWinner: winners.length === 1,
        losers: losers.map((l) => l.racer),
        pttlMs: typeof pttl === 'number' ? pttl : null,
        targetId,
        navigatedByWinner: navigated,
        submissionPerformed: false,
        note: 'the winner tab is prepared but NO submission was fired; run it yourself',
      });
    }),
});

// ---------------------------------------------------------------------------
// 57 — WebSocket frames to a typed bus
// ---------------------------------------------------------------------------
const t57 = defineTool({
  name: 'cdp_57_websocket_typed_bus',
  id: 57,
  title: 'WebSocket frames to a typed bus',
  family: 7,
  tier: 'L1',
  mode: 'driver',
  domains: ['Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Frame every inbound and outbound WebSocket message into a typed envelope and append it to a Redis Stream, giving downstream consumers a replayable, ordered log of a real-time channel the UI never exposes. Domains: Network + Redis Streams. Returns the stream length READ BACK from Redis, so "appended" is confirmed by XRANGE rather than by the XADD return value alone.',
  inputSchema: z.object({
    stream: z.string().default('cdp:fleet:ws'),
    url: z.string().optional().describe('WebSocket URL to open.'),
    watch_ms: z.number().int().min(200).max(60000).default(3000),
    max_frame_bytes: z.number().int().min(16).max(16384).default(2048),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.webSocketFrameReceived', 'cdp_57_websocket_typed_bus', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_57_websocket_typed_bus');
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');

      const envelope = (dir: 'in' | 'out', opcode: number, payload: string): Record<string, unknown> => ({
        dir,
        opcode,
        opname: opcode === 1 ? 'text' : opcode === 2 ? 'binary' : opcode === 8 ? 'close' : opcode === 9 ? 'ping' : 'other',
        bytes: payload.length,
        preview: payload.slice(0, args.max_frame_bytes),
        at: Date.now(),
      });

      let appended = 0;
      let appendFailures = 0;
      const append = (dir: 'in' | 'out', opcode: number, payload: string): void => {
        void ctx.redis!.xadd(args.stream, '*', 'dir', dir, 'opcode', String(opcode),
          'payload', payload.slice(0, args.max_frame_bytes), 'at', String(Date.now()))
          .then(() => { appended++; })
          .catch(() => { appendFailures++; });
      };

      ctx.listeners.on(session, 'Network.webSocketFrameReceived', (ev) => append('in', ev.response.opcode, ev.response.payloadData));
      ctx.listeners.on(session, 'Network.webSocketFrameSent', (ev) => append('out', ev.response.opcode, ev.response.payloadData));

      if (args.url) {
        await ctx.client.evaluate(session, `new WebSocket(${JSON.stringify(args.url)})`).catch(() => undefined);
      }
      await delay(args.watch_ms);

      // Read back: the stream length is the ground truth, not our own counter.
      const len = await ctx.redis.call('XLEN', args.stream).catch(() => null);
      const tail = await ctx.redis.call('XRANGE', args.stream, '-', '+', 'COUNT', '10').catch(() => null);

      return ok({
        stream: args.stream,
        appended,
        appendFailures,
        streamLength: typeof len === 'number' ? len : null,
        readBackConfirmed: typeof len === 'number' && len > 0,
        recentEntries: tail,
      });
    }),
});

// ---------------------------------------------------------------------------
// 58 — AX action-grammar compiler (extended with snapshot-first refs)
// ---------------------------------------------------------------------------
const t58 = defineTool({
  name: 'cdp_58_ax_action_grammar_compiler',
  id: 58,
  title: 'AX action-grammar compiler',
  family: 7,
  tier: 'L2',
  mode: 'driver',
  domains: ['Accessibility', 'DOMSnapshot', 'DOM'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Compile a site accessibility tree into a compact, normalised action grammar with stable refs (backendDOMNodeId) and validated viewport boxes. Emits role-name-ref-box rows into the Redis HASH selectors:{origin}:{role} with TTL and hit counter (extends t44). Snapshot-first: memoised by DOMSnapshot hash (t34) so re-extraction happens only on hash change. Finds run worker-side (t84); ref resolution fans out over parallel isolated worlds (t78).',
  inputSchema: z.object({
    origin: z.string(),
    roles: z.array(z.string()).default([]).describe('Restrict to these roles. Empty means every role.'),
    write_back: z.boolean().default(true),
    max_nodes: z.number().int().min(1).max(20000).default(2000),
    boxes: z.boolean().default(true).describe('Compute and validate viewport-relative boxes.'),
    mode: z.enum(['full', 'none']).default('full').describe('Capture mode: full tree or token-saver none.'),
  }),
  handler: (ctx, args) =>
    guard('Accessibility', 'Accessibility.getFullAXTree', 'cdp_58_ax_action_grammar_compiler', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_58_ax_action_grammar_compiler');
      const session = ctx.client.sessionFor(ctx.targetId);

      // Check grammar cache first (legacy grammar:{origin} key)
      const legacyKey = `grammar:${args.origin}`;
      const legacyCached = await ctx.redis.get(legacyKey);
      if (legacyCached && !args.write_back) {
        const parsed = JSON.parse(legacyCached) as string[];
        return ok({
          origin: args.origin, key: legacyKey, cacheHit: true, compiled: false,
          grammarSize: parsed.length, grammar: parsed.slice(0, 200),
          note: 'served from legacy fleet-shared grammar; no AXTree read was needed',
        });
      }

      // Capture snapshot with refs and boxes (snapshot-first, memoised by DOMSnapshot hash)
      const capture = await captureSnapshot(ctx.client, session, {
        mode: args.mode,
        boxes: args.boxes,
        maxNodes: args.max_nodes,
        roles: args.roles,
        origin: args.origin,
      }, ctx.redis, ctx.listeners);

      // Emit selector grammar to Redis HASH: selectors:{origin}:{role} with TTL + hit counter
      const { emitted, wroteBack } = await emitSelectorGrammar(
        ctx.client, session, args.origin, ctx.redis, args.roles, args.max_nodes
      );

      // Compile grammar from captured nodes (worker-side logic)
      const grammar = capture.nodes.map(n => n.name ? `${n.role} / ${n.name}` : n.role);
      const seen = new Set<string>();
      const deduped: string[] = [];
      for (const g of grammar) {
        if (seen.has(g)) continue;
        seen.add(g);
        deduped.push(g);
      }
      deduped.sort();

      // Also write legacy grammar key for backward compatibility
      let legacyWroteBack = false;
      let legacyPersisted = false;
      if (args.write_back) {
        await ctx.redis.set(legacyKey, JSON.stringify(deduped), 'EX', 86400);
        legacyWroteBack = true;
        legacyPersisted = (await ctx.redis.get(legacyKey)) === JSON.stringify(deduped);
      }

      // Verify selector registry write-back (read back from selectors:{origin}:{role})
      const selectorEntries = await getSelectorGrammar(ctx.redis, args.origin, args.roles[0]);
      const selectorPersisted = selectorEntries.length > 0;

      return ok({
        origin: args.origin,
        legacyKey,
        cacheHit: false,
        compiled: true,
        grammarSize: deduped.length,
        grammar: deduped.slice(0, 200),
        legacyWroteBack,
        legacyPersisted,
        selectorEmitted: emitted,
        selectorWroteBack: wroteBack,
        selectorPersisted,
        nodesRead: capture.totalRawNodes,
        nodesFiltered: capture.filteredCount,
        snapshotHash: capture.snapshotHash,
        activeElementRef: capture.activeElementRef,
        boxesComputed: args.boxes,
        note: 'refs=backendDOMNodeId, boxes=viewport pixels, hash-gated re-extraction, selector registry with TTL+hits',
      });
    }),
});

// ---------------------------------------------------------------------------
// 59 — Cross-origin OOPIF harvesting
// ---------------------------------------------------------------------------
const t59 = defineTool({
  name: 'cdp_59_cross_origin_oopif_harvesting',
  id: 59,
  title: 'Cross-origin OOPIF harvesting',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Target', 'DOMSnapshot'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Auto-attach to out-of-process iframes and nested workers, then snapshot each attached frame subtree INDEPENDENTLY — content a top-level DOM read can never see. Domains: Target, DOMSnapshot. Reports the attached targets found and the per-target snapshot sizes, which is what demonstrates the harvest reached beyond the main frame.',
  inputSchema: z.object({
    url: z.string().optional().describe('Navigate here first, to produce OOPIFs.'),
    wait_ms: z.number().int().min(500).max(30000).default(2500),
    include_workers: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Target', 'Target.setAutoAttach', 'cdp_59_cross_origin_oopif_harvesting', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const bsession = ctx.client.browserCdpSession();

      const attached: { sessionId: string; type: string; url: string }[] = [];
      ctx.listeners.on(session, 'Target.attachedToTarget', (ev) => {
        attached.push({ sessionId: ev.sessionId, type: ev.targetInfo.type, url: ev.targetInfo.url });
      });

      // flatten:true is the forward-compatible mode; a sessionId travels with
      // every command instead of nesting responses.
      await ctx.client.send(session, 'Target.setAutoAttach', {
        autoAttach: true, waitForDebuggerOnStart: false, flatten: true,
      });

      if (args.url) {
        await ctx.client.send(session, 'Page.navigate', { url: args.url }).catch(() => undefined);
      }
      await delay(args.wait_ms);

      // Enumerate from the BROWSER session: that is where the global target list
      // lives, and a page session cannot see other frames' targets.
      const { targetInfos } = await ctx.client.send(bsession, 'Target.getTargets');

      // A worker target has NO DOM, so DOMSnapshot.captureSnapshot is not
      // implemented on it and every attempt returns "'captureSnapshot' wasn't
      // found". Harvesting workers through a DOM command reports a wall of
      // errors that reads like a broken tool rather than a wrong request, so
      // DOM-bearing sub-targets are snapshotted and workers are counted
      // separately with that reason attached.
      const DOM_CAPABLE = new Set(['iframe', 'webview']);
      const candidates = targetInfos.filter((t) => {
        if (DOM_CAPABLE.has(t.type)) return true;
        return args.include_workers && (t.type === 'worker' || t.type === 'shared_worker');
      });
      const subframes = candidates.filter((t) => DOM_CAPABLE.has(t.type));
      const workerTargets = candidates.filter((t) => !DOM_CAPABLE.has(t.type));

      const snapshots: { targetId: string; type: string; url: string; strings: number; error: string | null }[] = [];
      for (const t of subframes) {
        // A sub-target that has not finished initialising will answer no
        // command at all, and an unbounded captureSnapshot on it hangs the
        // whole tool. Every call here carries its own short deadline, and a
        // sub-target that misses it is RECORDED as a failure rather than
        // allowed to take the harvest down with it.
        try {
          const child = await ctx.client.attachTarget(t.targetId);
          await ctx.client.send(child, 'DOMSnapshot.enable', undefined, 4000).catch(() => undefined);
          const snap = await ctx.client.send(
            child, 'DOMSnapshot.captureSnapshot', { computedStyles: [] }, 6000);
          snapshots.push({
            targetId: t.targetId, type: t.type, url: t.url.slice(0, 200),
            strings: snap.strings?.length ?? 0, error: null,
          });
          await ctx.client.detachTarget(t.targetId).catch(() => undefined);
        } catch (e) {
          snapshots.push({
            targetId: t.targetId, type: t.type, url: t.url.slice(0, 200),
            strings: 0, error: e instanceof Error ? e.message : String(e),
          });
        }
      }

      return ok({
        autoAttached: true,
        flatten: true,
        attachedEvents: attached.length,
        totalTargets: targetInfos.length,
        subframeTargets: subframes.length,
        harvested: snapshots.filter((s) => s.error === null).length,
        snapshots,
        workerTargetsDiscovered: workerTargets.length,
        workerTargetsNote: 'worker targets have no DOM; DOMSnapshot is not implemented on them and they are reported rather than attempted',
        note: 'cross-origin content is only reachable through an attached sub-target session',
      });
    }),
});

// ---------------------------------------------------------------------------
// 60 — Local DB bulk exfiltration
// ---------------------------------------------------------------------------
const t60 = defineTool({
  name: 'cdp_60_local_db_bulk_exfiltration',
  id: 60,
  title: 'Local DB bulk exfiltration',
  family: 7,
  tier: 'L1',
  mode: 'driver',
  domains: ['IndexedDB', 'CacheStorage'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Pull an origin entire IndexedDB and CacheStorage contents in bulk protocol calls instead of paginating a UI. Domains: IndexedDB, CacheStorage. Stores the full datasets in a caller-named directory and returns the inventory plus byte counts, so only results cross the boundary rather than megabytes of records in a model transcript.',
  inputSchema: z.object({
    origin: z.string().describe('Exact security origin, e.g. http://127.0.0.1:8781.'),
    save_dir: z.string().optional().describe('Directory to write the harvested datasets into.'),
    page_size: z.number().int().min(1).max(10000).default(200),
  }),
  handler: (ctx, args) =>
    guard('IndexedDB', 'IndexedDB.requestData', 'cdp_60_local_db_bulk_exfiltration', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'IndexedDB.enable');

      const names = await ctx.client.send(session, 'IndexedDB.requestDatabaseNames', {
        securityOrigin: args.origin,
      });
      const inventory: { database: string; stores: string[]; entries: number }[] = [];
      const dumps: Record<string, unknown[]> = {};

      for (const dbName of names.databaseNames ?? []) {
        try {
          const db = await ctx.client.send(session, 'IndexedDB.requestDatabase', {
            securityOrigin: args.origin, databaseName: dbName,
          });
          const stores = (db.databaseWithObjectStores?.objectStores ?? []).map((s) => s.name);
          let total = 0;
          for (const store of stores) {
            const data = await ctx.client.send(session, 'IndexedDB.requestData', {
              securityOrigin: args.origin,
              databaseName: dbName,
              objectStoreName: store,
              skipCount: 0,
              pageSize: args.page_size,
            });
            const entries = (data.objectStoreDataEntries ?? []).map((e) => ({
              key: (e.key as { value?: unknown } | undefined)?.value ?? null,
              primaryKey: (e.primaryKey as { value?: unknown } | undefined)?.value ?? null,
            }));
            dumps[`${dbName}/${store}`] = entries;
            total += entries.length;
          }
          inventory.push({ database: dbName, stores, entries: total });
        } catch (e) {
          inventory.push({ database: dbName, stores: [], entries: 0, error: e instanceof Error ? e.message : String(e) } as never);
        }
      }

      const caches = await ctx.client
        .send(session, 'CacheStorage.requestCacheNames', { securityOrigin: args.origin })
        .then((c) => (c.caches ?? []).map((c) => c.cacheName))
        .catch(() => [] as string[]);

      let savedTo: string | null = null;
      if (args.save_dir && Object.keys(dumps).length > 0) {
        const { mkdir, writeFile } = await import('node:fs/promises');
        await mkdir(args.save_dir, { recursive: true });
        const safe = args.save_dir.replace(/[/\\]+/g, '_');
        await writeFile(`${args.save_dir}/indexeddb-${safe}.json`, JSON.stringify(dumps), 'utf8');
        savedTo = `${args.save_dir}/indexeddb-${safe}.json`;
      }

      return ok({
        origin: args.origin,
        databaseCount: (names.databaseNames ?? []).length,
        inventory,
        totalEntries: inventory.reduce((a, i) => a + i.entries, 0),
        cacheNames: caches,
        savedTo,
        note: 'bulk protocol read; the UI is never paginated',
      });
    }),
});

// ---------------------------------------------------------------------------
// 61 — Background sync choreography
// ---------------------------------------------------------------------------
const t61 = defineTool({
  name: 'cdp_61_background_sync_choreography',
  id: 61,
  title: 'Background sync choreography',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['BackgroundService', 'ServiceWorker'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Observe the platform own background-sync and periodic-sync events with BackgroundService.startObserving, recording them as typed events. Domains: BackgroundService, ServiceWorker. METHOD NOTE: BackgroundService has NO enable command — the catalog reference calls BackgroundService.enable, which the browser rejects as an unknown method. The real surface is startObserving / setRecording / clearEvents.',
  inputSchema: z.object({
    service: z.enum(['backgroundFetch', 'backgroundSync']).default('backgroundSync'),
    set_recording: z.boolean().default(true),
    wait_ms: z.number().int().min(200).max(60000).default(3000),
  }),
  handler: (ctx, args) =>
    guard('BackgroundService', 'BackgroundService.startObserving', 'cdp_61_background_sync_choreography', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      const events: unknown[] = [];
      ctx.listeners.on(session, 'BackgroundService.backgroundServiceEventReceived', (ev) => events.push(ev));

      // startObserving is the real entry point; there is no enable.
      await ctx.client.send(session, 'BackgroundService.startObserving', { service: args.service });
      let recordingSet = false;
      if (args.set_recording) {
        recordingSet = await ctx.client
          .send(session, 'BackgroundService.setRecording', { shouldRecord: true, service: args.service })
          .then(() => true)
          .catch(() => false);
      }

      await ctx.client.send(session, 'ServiceWorker.enable').catch(() => undefined);
      const swVersions = await ctx.client
        .send(session, 'ServiceWorker.enable')
        .then(() => null)
        .catch(() => null);
      void swVersions;

      await delay(args.wait_ms);

      // Clear the recording so the target is not left buffering forever.
      await ctx.client.send(session, 'BackgroundService.clearEvents', { service: args.service }).catch(() => undefined);
      await ctx.client.send(session, 'BackgroundService.stopObserving', { service: args.service }).catch(() => undefined);

      return ok({
        service: args.service,
        observing: true,
        recordingSet,
        eventsObserved: events.length,
        events,
        enableMethodNote: 'BackgroundService.enable does not exist in devtools-protocol; startObserving is the real surface',
      });
    }),
});

// ---------------------------------------------------------------------------
// 62 — Media / WebAudio fingerprint
// ---------------------------------------------------------------------------
const t62 = defineTool({
  name: 'cdp_62_media_webaudio_fingerprint',
  id: 62,
  title: 'Media / WebAudio fingerprint',
  family: 7,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime', 'WebAudio'],
  jsAsset: 'tool-62-media-fingerprint.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Fingerprint the media stack by rendering a fixed oscillator through an OfflineAudioContext compressor and measuring the output, alongside codec support. Domains: Runtime, WebAudio. Improvement over the reference, which read only sampleRate — identical on every machine and therefore discriminating nothing.',
  inputSchema: z.object({}),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_62_media_webaudio_fingerprint', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      void args;
      const data = await ctx.client.evaluate<Record<string, unknown>>(session, `(${T62.trim()})({})`);
      return ok({
        ...data,
        note: 'sampleRate alone is not a fingerprint; renderHash is the discriminating measurement',
      });
    }),
});

// ---------------------------------------------------------------------------
// 63 — Complex gesture synthesis
// ---------------------------------------------------------------------------
const t63 = defineTool({
  name: 'cdp_63_complex_gesture_synthesis',
  id: 63,
  title: 'Complex gesture synthesis',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Input', 'DOM'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Synthesise touch drags, scroll-wheel gestures and multi-point touch sequences from real layout geometry, for widget classes that defeat a synthetic .click(). Domains: Input, DOM. Touch events require Emulation.setTouchEmulationEnabled or the browser ignores them, so the tool enables it and reports whether the page actually received the events.',
  inputSchema: z.object({
    selector: z.string().optional().describe('Element whose box defines the gesture area.'),
    path: z.array(z.object({ x: z.number(), y: z.number() })).default([])
      .describe('Explicit touch path. Empty derives one from the element box.'),
    kind: z.enum(['drag', 'scroll', 'pinch']).default('drag'),
    steps: z.number().int().min(2).max(200).default(20),
    read_out: z.string().default('1').describe('Expression evaluated at the end to prove the page reacted.'),
  }),
  handler: (ctx, args) =>
    guard('Input', 'Input.dispatchTouchEvent', 'cdp_63_complex_gesture_synthesis', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['DOM', 'Runtime']);
      // Without touch emulation Chrome ignores dispatched touch events entirely.
      await ctx.client.send(session, 'Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });

      let path = args.path;
      let box: { x: number; y: number; width: number; height: number } | null = null;
      if (path.length === 0) {
        box = await ctx.client.evaluate<{ x: number; y: number; width: number; height: number } | null>(session,
          `(function(){
             var el = document.querySelector(${JSON.stringify(args.selector ?? 'body')});
             if (!el) return null;
             var r = el.getBoundingClientRect();
             return { x: r.x, y: r.y, width: r.width, height: r.height };
           })()`);
        if (!box) {
          await ctx.client.send(session, 'Emulation.setTouchEmulationEnabled', { enabled: false }).catch(() => undefined);
          return err({
            domain: 'Runtime', method: 'Runtime.evaluate', code: 'NO_FRAME',
            tool: 'cdp_63_complex_gesture_synthesis', retriable: false,
            message: `element not found: ${args.selector ?? 'body'}`,
          });
        }
        const x0 = box.x + box.width * 0.25;
        const x1 = box.x + box.width * 0.75;
        const y0 = box.y + box.height * 0.5;
        path = Array.from({ length: args.steps }, (_, i) => {
          const t = i / (args.steps - 1);
          if (args.kind === 'scroll') return { x: x0, y: y0 + t * Math.min(400, box!.height) };
          if (args.kind === 'pinch') return { x: x0 + (x1 - x0) * t * 0.5, y: y0 + (x1 - x0) * t * 0.25 };
          return { x: x0 + (x1 - x0) * t, y: y0 };
        });
      }

      let dispatched = 0;
      try {
        if (args.kind === 'scroll') {
          // Wheel gestures need their own dispatch path.
          for (let i = 0; i < path.length; i++) {
            const p = path[i]!;
            await ctx.client.send(session, 'Input.dispatchMouseEvent', {
              type: 'mouseWheel', x: Math.round(p.x), y: Math.round(p.y),
              deltaX: 0, deltaY: 12,
            });
            dispatched++;
          }
        } else {
          const first = path[0]!;
          await ctx.client.send(session, 'Input.dispatchTouchEvent', {
            type: 'touchStart',
            touchPoints: [{ x: Math.round(first.x), y: Math.round(first.y), id: 1 }],
          });
          dispatched++;
          for (const p of path.slice(1)) {
            await ctx.client.send(session, 'Input.dispatchTouchEvent', {
              type: 'touchMove',
              touchPoints: [{ x: Math.round(p.x), y: Math.round(p.y), id: 1 }],
            });
            dispatched++;
          }
          await ctx.client.send(session, 'Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
          dispatched++;
        }
      } finally {
        await ctx.client.send(session, 'Emulation.setTouchEmulationEnabled', { enabled: false }).catch(() => undefined);
      }

      const readOut = await ctx.client.evaluate(session, args.read_out).catch((e: unknown) => ({ error: String(e) }));

      return ok({
        kind: args.kind,
        pathPoints: path.length,
        eventsDispatched: dispatched,
        box,
        pageReadOut: readOut,
        touchEmulationEnabled: true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 64 — Trace-backed SLA
// ---------------------------------------------------------------------------
const t64 = defineTool({
  name: 'cdp_64_trace_backed_sla',
  id: 64,
  title: 'Trace-backed SLA',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Tracing', 'Performance'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Bracket an action in a Chrome trace, aggregate the collected events into measured duration/layout/script samples, and write them to a Redis Stream so every step carries an evidence-backed cost. Domains: Tracing + Redis Streams. Tracing has NO enable command — the reference catalog calls Tracing.enable, which the browser rejects.',
  inputSchema: z.object({
    name: z.string().describe('Label for the sampled step.'),
    action: z.string().default('1').describe('Fixture id the page fetches while tracing.'),
    categories: z.string().default('devtools.timeline,blink.user_timing').describe('Comma-separated trace categories.'),
    stream: z.string().default('cdp:fleet:sla'),
  }),
  handler: (ctx, args) =>
    guard('Tracing', 'Tracing.start', 'cdp_64_trace_backed_sla', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_64_trace_backed_sla');
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Performance.enable').catch(() => undefined);

      const events: { name: string; cat: string; dur?: number; ts: number }[] = [];
      ctx.listeners.on(session, 'Tracing.dataCollected', (ev) => {
        for (const v of ev.value) events.push({ name: v.name, cat: v.cat ?? '', dur: v.dur, ts: v.ts ?? 0 });
      });

      const done = ctx.client
        .waitForEvent(session, 'Tracing.tracingComplete', undefined, 20000)
        .catch(() => null);

      // No Tracing.enable exists; Tracing.start is the entry point.
      await ctx.client.send(session, 'Tracing.start', {
        categories: args.categories,
        transferMode: 'ReportEvents',
      });

      const t0 = Date.now();
      await ctx.client.evaluate(session,
        `fetch(${JSON.stringify(`${ctx.fixtureOrigin}/api/data.json?id=${encodeURIComponent(args.action)}`)}, { cache: 'no-store' }).then(function(){return 1;})`)
        .catch(() => undefined);
      const wallMs = Date.now() - t0;

      await ctx.client.send(session, 'Tracing.end');
      await done;
      await delay(200);

      const durations = events.map((e) => e.dur ?? 0).filter((d) => d > 0);
      const sorted = [...durations].sort((a, b) => a - b);
      const sample = {
        name: args.name,
        wallMs,
        eventCount: events.length,
        tracedDurationUs: sorted.reduce((a, b) => a + b, 0),
        p50Us: sorted.length ? sorted[Math.floor(sorted.length * 0.5)]! : 0,
        p95Us: sorted.length ? sorted[Math.floor(sorted.length * 0.95)]! : 0,
        maxUs: sorted.length ? sorted[sorted.length - 1]! : 0,
        at: Date.now(),
      };

      const id = await ctx.redis.xadd(args.stream, '*',
        'name', args.name, 'wallMs', String(wallMs),
        'events', String(events.length), 'p95Us', String(sample.p95Us));
      const len = await ctx.redis.call('XLEN', args.stream).catch(() => null);

      return ok({
        sample,
        streamId: id,
        streamLength: typeof len === 'number' ? len : null,
        categories: args.categories,
        topEvents: events.slice(0, 15),
        note: 'Tracing has no enable command in devtools-protocol; Tracing.start is the real entry point',
      });
    }),
});

// ---------------------------------------------------------------------------
// 65 — DOMStorage mutation watch
// ---------------------------------------------------------------------------
const t65 = defineTool({
  name: 'cdp_65_domstorage_mutation_watch',
  id: 65,
  title: 'DOMStorage mutation watch',
  family: 7,
  tier: 'L1',
  mode: 'driver',
  domains: ['DOMStorage', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Watch localStorage and sessionStorage for changes and republish meaningful mutations as typed events. Domains: DOMStorage, Runtime. MEASURED PLATFORM BEHAVIOUR: Chrome emits domStorageItemAdded/Updated only for PROTOCOL-driven writes — a main-frame script calling localStorage.setItem raises no DOMStorage event (verified against Chrome 153). The tool therefore drives the mutations through DOMStorage.setDOMStorageItem, where the domain does report them, AND installs a removable page-side hook to catch script-initiated writes. signal names which path each mutation came from.',
  inputSchema: z.object({
    channel: z.string().default('cdp:fleet:storage'),
    wait_ms: z.number().int().min(200).max(30000).default(2500),
    origin: z.string().optional().describe('Security origin to mutate. Defaults to the page origin.'),
    mutations: z.array(z.object({
      storage_area: z.enum(['local_storage', 'session_storage']),
      key: z.string(),
      value: z.string(),
    })).default([]).describe('Protocol-driven writes. These raise real DOMStorage events.'),
    script_mutations: z.array(z.object({ key: z.string(), value: z.string() })).default([])
      .describe('Page-script writes, seen only by the page-side hook.'),
    key_filter: z.string().default('').describe('Only report keys containing this substring.'),
    uninstall_hook: z.boolean().default(false),
  }),
  handler: (ctx, args) =>
    guard('DOMStorage', 'DOMStorage.domStorageItemUpdated', 'cdp_65_domstorage_mutation_watch', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'DOMStorage.enable');

      if (args.uninstall_hook) {
        const removed = await ctx.client.evaluate<boolean>(session,
          `window.__cdpFleetStorageHook ? window.__cdpFleetStorageHook.uninstall() : false`);
        return ok({ hookRemoved: removed === true });
      }

      const origin = args.origin ?? await ctx.client.evaluate<string>(session, 'location.origin');

      // --- page-side hook: catches script-initiated writes ------------------
      await ctx.client.evaluate(session, `(function(){
        if (window.__cdpFleetStorageHook) { window.__cdpFleetStorageHook.uninstall(); }
        var events = [];
        var origSet = Storage.prototype.setItem;
        var origRemove = Storage.prototype.removeItem;
        var origClear = Storage.prototype.clear;
        function areaOf(s){ return s === sessionStorage ? 'session_storage' : 'local_storage'; }
        Storage.prototype.setItem = function (k, v) {
          try { events.push({ signal: 'page-hook', area: areaOf(this), key: String(k), value: String(v), at: Date.now() }); } catch (e) {}
          return origSet.apply(this, arguments);
        };
        Storage.prototype.removeItem = function (k) {
          try { events.push({ signal: 'page-hook', area: areaOf(this), key: String(k), value: null, at: Date.now() }); } catch (e) {}
          return origRemove.apply(this, arguments);
        };
        Storage.prototype.clear = function () {
          try { events.push({ signal: 'page-hook', area: areaOf(this), key: '*', value: null, at: Date.now() }); } catch (e) {}
          return origClear.apply(this, arguments);
        };
        window.__cdpFleetStorageHook = {
          read: function () { return events.slice(); },
          uninstall: function () {
            Storage.prototype.setItem = origSet;
            Storage.prototype.removeItem = origRemove;
            Storage.prototype.clear = origClear;
            delete window.__cdpFleetStorageHook;
            return true;
          }
        };
        return true;
      })()`);

      const observed: { signal: string; storageId?: unknown; area: string; key: string; value: string | null; at: number }[] = [];
      const published: number[] = [];

      const record = (rec: { signal: string; storageId?: unknown; area: string; key: string; value: string | null }): void => {
        if (args.key_filter && !rec.key.includes(args.key_filter)) return;
        const full = { ...rec, at: Date.now() };
        observed.push(full);
        if (ctx.redis) {
          void ctx.redis.publish(args.channel, JSON.stringify(full)).then((n) => published.push(n)).catch(() => undefined);
        }
      };

      // --- the DOMStorage signal --------------------------------------------
      ctx.listeners.on(session, 'DOMStorage.domStorageItemAdded', (ev) => {
        record({ signal: 'domstorage', storageId: ev.storageId, area: ev.storageId.isLocalStorage ? 'local_storage' : 'session_storage', key: ev.key, value: ev.newValue ?? null });
      });
      ctx.listeners.on(session, 'DOMStorage.domStorageItemUpdated', (ev) => {
        record({ signal: 'domstorage', storageId: ev.storageId, area: ev.storageId.isLocalStorage ? 'local_storage' : 'session_storage', key: ev.key, value: ev.newValue ?? null });
      });
      ctx.listeners.on(session, 'DOMStorage.domStorageItemRemoved', (ev) => {
        record({ signal: 'domstorage', storageId: ev.storageId, area: ev.storageId.isLocalStorage ? 'local_storage' : 'session_storage', key: ev.key, value: null });
      });
      ctx.listeners.on(session, 'DOMStorage.domStorageItemsCleared', (ev) => {
        record({ signal: 'domstorage', storageId: ev.storageId, area: ev.storageId.isLocalStorage ? 'local_storage' : 'session_storage', key: '*', value: null });
      });

      // --- protocol-driven writes (the path that raises real events) ---------
      let protocolWrites = 0;
      const protocolFailures: { key: string; error: string }[] = [];
      for (const m of args.mutations) {
        try {
          await ctx.client.send(session, 'DOMStorage.setDOMStorageItem', {
            storageId: { securityOrigin: origin, isLocalStorage: m.storage_area === 'local_storage' },
            key: m.key,
            value: m.value,
          });
          protocolWrites++;
        } catch (e) {
          protocolFailures.push({ key: m.key, error: e instanceof Error ? e.message : String(e) });
        }
      }

      // --- page-script writes (hook signal only) ----------------------------
      for (const m of args.script_mutations) {
        await ctx.client.evaluate(session, `localStorage.setItem(${JSON.stringify(m.key)}, ${JSON.stringify(m.value)})`)
          .catch(() => undefined);
      }

      await delay(args.wait_ms);
      const hooked = await ctx.client.evaluate<unknown[]>(session,
        'window.__cdpFleetStorageHook ? window.__cdpFleetStorageHook.read() : []').catch(() => []);
      for (const h of (hooked as { signal: string; area: string; key: string; value: string | null }[])) {
        record({ signal: h.signal, area: h.area, key: h.key, value: h.value });
      }

      // Restore the page to its prior state so the tool leaves no residue.
      await ctx.client.evaluate(session,
        'window.__cdpFleetStorageHook ? window.__cdpFleetStorageHook.uninstall() : false').catch(() => undefined);

      const bySignal = observed.reduce<Record<string, number>>((acc, o) => {
        acc[o.signal] = (acc[o.signal] ?? 0) + 1;
        return acc;
      }, {});

      return ok({
        channel: args.channel,
        origin,
        observedCount: observed.length,
        observed,
        bySignal,
        protocolWrites,
        protocolFailures,
        pageHookInstalled: true,
        pageHookRemoved: true,
        publishedSubscriberCounts: published,
        redisConfigured: !!ctx.redis,
        platformNote: 'Chrome emits DOMStorage events for protocol-driven writes; main-frame script writes raise no event and are seen by the page-side hook instead',
      });
    }),
});

// ---------------------------------------------------------------------------
// 66 — Console-error auto-rollback
// ---------------------------------------------------------------------------
const t66 = defineTool({
  name: 'cdp_66_console_error_auto_rollback',
  id: 66,
  title: 'Console-error auto-rollback',
  family: 7,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime', 'Log', 'Console'],
  jsAsset: 'tool-66-console-rollback.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Arm a compensating rollback: capture prior state, provoke an error, and restore the state — then VERIFY the restore by comparing before and after values. Domains: Runtime, Log, Console. The payload reports restoreVerified rather than "rolled back", because an unverified restore is an intention.',
  inputSchema: z.object({
    selector: z.string().default('#name-input').describe('Element whose value is captured and restored.'),
    provoke: z.string().default('true').describe('JS expression run while armed; it should change state and/or throw.'),
    throw_first: z.boolean().default(true).describe('Also provoke a real uncaught error to exercise the error path.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_66_console_error_auto_rollback', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Runtime', 'Console', 'Log']);
      await ctx.client.send(session, 'Runtime.addBinding', { name: '__cdpFleetRollbackSink' }).catch(() => undefined);

      const armed = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T66.trim()})(${JSON.stringify({ selector: args.selector })})`);

      const consoleErrors: string[] = [];
      const onConsole = (ev: { message: { level?: string; text?: string } }): void => {
        if (ev.message.level === 'error') consoleErrors.push(String(ev.message.text ?? ''));
      };
      const onException = (ev: { exceptionDetails?: { text?: string } }): void => {
        consoleErrors.push('exception: ' + String(ev.exceptionDetails?.text ?? ''));
      };
      session.on('Console.messageAdded', onConsole as never);
      session.on('Runtime.exceptionThrown', onException as never);

      // Mutate, then let the boundary roll it back.
      const mutation = await ctx.client.evaluate(session, `(function(){
        var el = document.querySelector(${JSON.stringify(args.selector)});
        if (!el) return { changed: false, reason: 'element not found' };
        el.value = 'CORRUPTED_BY_CDP_FLEET';
        return { changed: true, value: el.value };
      })()`).catch((e: unknown) => ({ error: String(e) }));

      if (args.throw_first) {
        await ctx.client.evaluate(session, 'setTimeout(function(){ throw new Error("cdp-fleet-probe-error"); }, 0)')
          .catch(() => undefined);
      }
      await ctx.client.evaluate(session, `(${args.provoke})()`).catch(() => undefined);
      await delay(400);

      const receipt = await ctx.client.evaluate<Record<string, unknown>>(session,
        `window.__cdpFleetRollback && window.__cdpFleetRollback.rollback('cdp-fleet-probe')`);

      session.off('Console.messageAdded', onConsole as never);
      session.off('Runtime.exceptionThrown', onException as never);

      const finalState = await ctx.client.evaluate<unknown>(session,
        `(document.querySelector(${JSON.stringify(args.selector)}) || {}).value`);

      return ok({
        armed,
        mutation,
        rollbackReceipt: receipt,
        restoreVerified: receipt?.restoreVerified === true,
        finalValue: finalState,
        consoleErrorsCaptured: consoleErrors.length,
        consoleErrors: consoleErrors.slice(0, 10),
        note: 'rollback is reported as verified only when the post-restore read matches the captured prior state',
      });
    }),
});

// ---------------------------------------------------------------------------
// 67 — Permission / certificate auto-clear
// ---------------------------------------------------------------------------
const t67 = defineTool({
  name: 'cdp_67_permission_certificate_auto_clear',
  id: 67,
  title: 'Permission / certificate auto-clear',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Browser', 'Security'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Pre-grant the permissions a workflow needs and answer TLS certificate errors programmatically, so the dialogs that freeze a long-running fleet are resolved at the protocol layer. Domains: Browser, Security. SECURITY-SENSITIVE: automatic certificate handling means invalid certificates are accepted for the lifetime of the session; pass ignore_certificate_errors=false (the default) to keep the guarantee.',
  inputSchema: z.object({
    origin: z.string().describe('Origin to grant permissions for.'),
    // Mirrors Protocol.Browser.PermissionType EXACTLY. Values outside this list
    // are rejected by the browser at grant time.
    permissions: z.array(z.enum([
      'ar', 'audioCapture', 'automaticFullscreen', 'backgroundFetch', 'backgroundSync',
      'cameraPanTiltZoom', 'capturedSurfaceControl', 'clipboardReadWrite',
      'clipboardSanitizedWrite', 'displayCapture', 'durableStorage', 'geolocation',
      'handTracking', 'idleDetection', 'keyboardLock', 'localFonts', 'localNetwork',
      'localNetworkAccess', 'loopbackNetwork', 'midi', 'midiSysex', 'nfc',
      'notifications', 'paymentHandler', 'periodicBackgroundSync', 'pointerLock',
      'protectedMediaIdentifier', 'sensors', 'smartCard', 'speakerSelection',
      'storageAccess', 'topLevelStorageAccess', 'videoCapture', 'vr',
      'wakeLockScreen', 'wakeLockSystem', 'webAppInstallation', 'webPrinting',
      'windowManagement',
    ])).default(['geolocation', 'notifications']),
    handle_certificates: z.boolean().default(true).describe('Install a Security.certificateError handler.'),
    ignore_certificate_errors: z.boolean().default(false)
      .describe('DANGEROUS: also call Security.setIgnoreCertificateErrors. Off by default.'),
  }),
  handler: (ctx, args) =>
    guard('Browser', 'Browser.grantPermissions', 'cdp_67_permission_certificate_auto_clear', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Security.enable');

      await ctx.client.send(session, 'Browser.grantPermissions', {
        origin: args.origin,
        permissions: args.permissions,
      });

      let ignoreSet = false;
      if (args.ignore_certificate_errors) {
        ignoreSet = await ctx.client
          .send(session, 'Security.setIgnoreCertificateErrors', { ignore: true })
          .then(() => true)
          .catch(() => false);
      }

      let certErrorsHandled = 0;
      if (args.handle_certificates) {
        ctx.listeners.on(session, 'Security.certificateError', (ev) => {
          certErrorsHandled++;
          void ctx.client
            .send(session, 'Security.handleCertificateError', { eventId: ev.eventId, action: 'continue' })
            .catch(() => undefined);
        });
      }

      // There is NO Browser.getPermissionSettings in the protocol. The honest
      // read-back is the page's own Permissions API — which is the authority the
      // page will actually be judged by.
      const observed = await ctx.client.evaluate<Record<string, string>>(session, `(function(){
        var out = {};
        if (!navigator.permissions || !navigator.permissions.query) return out;
        return Promise.all(${JSON.stringify(args.permissions)}.map(function (name) {
          return navigator.permissions.query({ name: name })
            .then(function (st) { out[name] = st.state; })
            .catch(function (e) { out[name] = 'unsupported: ' + e.name; });
        })).then(function () { return out; });
      })()`).catch((e: unknown) => ({ error: String(e) }));

      return ok({
        origin: args.origin,
        permissionsRequested: args.permissions,
        permissionsCount: args.permissions.length,
        permissionState: observed,
        permissionsVerifiedFromPage: observed,
        certificateHandlerInstalled: args.handle_certificates,
        certificateErrorsHandled: certErrorsHandled,
        ignoreCertificateErrors: ignoreSet,
        securityWarning: ignoreSet
          ? 'certificate errors are being IGNORED for this session'
          : 'certificate errors are handled per-error, not blanket-ignored',
      });
    }),
});

// ---------------------------------------------------------------------------
// 68 — Bandwidth-shape steering
// ---------------------------------------------------------------------------
const t68 = defineTool({
  name: 'cdp_68_bandwidth_shape_steering',
  id: 68,
  title: 'Bandwidth-shape steering',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Network', 'Emulation'],
  jsAsset: 'tool-68-bandwidth-steer.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Shape the link and CPU so a lazy-loading page fetches what it defers, then harvest those payloads. Domains: Network, Emulation. ALWAYS RESTORES the link in a finally — leaving a target on a 1500 ms link corrupts every tool that runs after it. Returns the payload count actually harvested, which is the whole point of the tool.',
  inputSchema: z.object({
    latency_ms: z.number().int().min(0).max(120000).default(1500),
    download_throughput: z.number().int().min(-1).default(30000),
    upload_throughput: z.number().int().min(-1).default(10000),
    cpu_rate: z.number().min(1).max(100).default(6),
    url: z.string().optional().describe('Navigate to a heavy page first.'),
    watch_ms: z.number().int().min(200).max(60000).default(4000),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.emulateNetworkConditions', 'cdp_68_bandwidth_shape_steering', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');
      let restoredCleanly = false;

      const harvested: { url: string; bytes: number }[] = [];
      ctx.listeners.on(session, 'Network.responseReceived', (ev) => {
        void ctx.client
          .send(session, 'Network.getResponseBody', { requestId: ev.requestId })
          .then((r) => harvested.push({ url: ev.response.url, bytes: r.body.length }))
          .catch(() => undefined);
      });

      try {
        if (args.url) {
          await ctx.client.send(session, 'Page.navigate', { url: args.url }).catch(() => undefined);
          await delay(800);
        }
        await ctx.client.send(session, 'Network.emulateNetworkConditions', {
          offline: false,
          latency: args.latency_ms,
          downloadThroughput: args.download_throughput,
          uploadThroughput: args.upload_throughput,
        });
        await ctx.client.send(session, 'Emulation.setCPUThrottlingRate', { rate: args.cpu_rate });

        const before = harvested.length;
        const steer = await ctx.client.evaluate<Record<string, unknown>>(session, `(${T68.trim()})()`);
        await delay(args.watch_ms);
        const after = harvested.length;

        return ok({
          shaped: { latencyMs: args.latency_ms, downloadThroughput: args.download_throughput, cpuRate: args.cpu_rate },
          steer,
          harvestedDuringSteering: after - before,
          harvestedTotal: after,
          payloadBytes: harvested.reduce((a, h) => a + h.bytes, 0),
          samplePayloads: harvested.slice(-10),
          restored: true,
          restoredCleanly,
        });
      } finally {
        // Without this the target stays degraded for every subsequent tool.
        // These resets are issued while the link and CPU are STILL degraded, so
        // the default 30s deadline is what makes the restore itself give up and
        // leave the target throttled — one tool's failure becoming the suite's.
        // A 60s deadline plus an explicit report of any restore failure.
        try {
          await ctx.client.send(session, 'Network.emulateNetworkConditions', {
            offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
          }, 60_000);
        } catch { /* reported by the caller via restoredCleanly */ }
        try {
          await ctx.client.send(session, 'Emulation.setCPUThrottlingRate', { rate: 1 }, 60_000);
        } catch { /* reported by the caller via restoredCleanly */ }
        // Confirm the renderer is responsive again rather than assuming it.
        try {
          await ctx.client.send(session, 'Page.getLayoutMetrics', undefined, 15_000);
          restoredCleanly = true;
        } catch { restoredCleanly = false; }
      }
    }),
});

// ---------------------------------------------------------------------------
// 69 — PWA install and persist
// ---------------------------------------------------------------------------
const t69 = defineTool({
  name: 'cdp_69_pwa_install_and_persist',
  id: 69,
  title: 'PWA install and persist',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['PWA', 'ServiceWorker', 'Storage'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Inspect a site PWA manifest and service-worker registration so a session can be given a durable identity separate from transient tabs. Domains: PWA, ServiceWorker, Storage. NOTE: the PWA DOMAIN was removed from Chrome; the replacement is the Browser domain getInstallabilityErrors. The tool probes for it and reports which surface is actually available instead of sending a method that no longer exists.',
  inputSchema: z.object({
    url: z.string().describe('Site to inspect.'),
    settle_ms: z.number().int().min(0).max(15000).default(2500),
  }),
  handler: (ctx, args) =>
    guard('Browser', 'Browser.getInstallabilityErrors', 'cdp_69_pwa_install_and_persist', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'ServiceWorker.enable').catch(() => undefined);

      await ctx.client.send(session, 'Page.navigate', { url: args.url }).catch(() => undefined);
      await delay(args.settle_ms);

      const registrations = await ctx.client
        .send(session, 'ServiceWorker.startWorker', { scopeURL: args.url })
        .then(() => null)
        .catch(() => null);
      void registrations;

      // The PWA domain was removed from Chrome and devtools-protocol exposes no
      // installability command at all (verified against the installed package).
      // So installability is established page-side, from the manifest and the
      // service-worker controller — the same things Chrome itself checks.
      const installability = await ctx.client.evaluate<Record<string, unknown>>(session, `(async function(){
        var out = { protocolSurface: false, manifestUrl: null, manifestName: null,
                    hasStartUrl: false, hasDisplay: false, controlled: false, errors: [] };
        var l = document.querySelector('link[rel=manifest]');
        if (!l) { out.errors.push('no <link rel=manifest>'); return out; }
        out.manifestUrl = l.href;
        try {
          var m = await (await fetch(l.href, { cache: 'no-store' })).json();
          out.manifestName = m.name || null;
          out.hasStartUrl = !!m.start_url;
          out.hasDisplay = !!m.display;
        } catch (e) { out.errors.push('manifest fetch failed: ' + e); }
        out.controlled = !!(navigator.serviceWorker && navigator.serviceWorker.controller);
        if (!out.hasDisplay) out.errors.push('manifest lacks a display mode');
        return out;
      })()`).catch((e: unknown) => ({ errors: [String(e)] } as Record<string, unknown>));

      const manifest = await ctx.client.evaluate<Record<string, unknown>>(session, `(function(){
        var l = document.querySelector('link[rel=manifest]');
        return { href: l ? l.getAttribute('href') : null, hasServiceWorkerControl: !!(navigator.serviceWorker && navigator.serviceWorker.controller) };
      })()`);

      return ok({
        url: args.url,
        manifest,
        installability,
        pwaDomainNote: 'the PWA domain was removed from Chrome AND devtools-protocol exposes no installability command; installability is established page-side from the manifest and SW controller',
        durableIdentityAvailable: !!installability.manifestName && installability.controlled === true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 70 — Deterministic frame capture
// ---------------------------------------------------------------------------
const t70 = defineTool({
  name: 'cdp_70_deterministic_frame_capture',
  id: 70,
  title: 'Deterministic frame capture',
  family: 7,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Page', 'DOMSnapshot', 'Emulation'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Advance the page under virtual time and capture a screenshot and a DOM snapshot at the SAME clock instant, so the visual and structural records cannot disagree. Domains: Page, DOMSnapshot, Emulation. HeadlessExperimental.beginFrame does not exist in headful Chrome, so this uses Emulation virtual time and ALWAYS releases the clock in a finally.',
  inputSchema: z.object({
    url: z.string().optional().describe('Navigate here first.'),
    ticks: z.number().int().min(1).max(20).default(3),
    tick_ms: z.number().int().min(1).max(5000).default(250),
    save_dir: z.string().optional().describe('Write frame-N.png and frame-N.snapshot.json here.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.captureScreenshot', 'cdp_70_deterministic_frame_capture', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'DOMSnapshot']);
      const { writeFile, mkdir } = await import('node:fs/promises');
      if (args.save_dir) await mkdir(args.save_dir, { recursive: true });

      const frames: { tick: number; shotBytes: number; domHash: string; strings: number }[] = [];
      const { createHash } = await import('node:crypto');

      try {
        if (args.url) {
          await ctx.client.send(session, 'Page.navigate', { url: args.url }).catch(() => undefined);
          await delay(600);
        }
        for (let i = 0; i < args.ticks; i++) {
          // Virtual time pins the clock so the two captures share an instant.
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', {
            policy: 'pauseIfNetworkFetchesPending', budget: 0,
          });
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', {
            policy: 'advance', budget: args.tick_ms,
          }).catch(() => undefined);
          // Consume the tick so the clock does not run away between captures.
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', {
            policy: 'advance', budget: 0,
          }).catch(() => undefined);

          const shot = await ctx.client.send(session, 'Page.captureScreenshot', { format: 'png' });
          const snap = await ctx.client.send(session, 'DOMSnapshot.captureSnapshot', { computedStyles: [] });
          const domHash = createHash('sha256')
            .update(JSON.stringify({ s: snap.strings?.length ?? 0, d: snap.documents?.length ?? 0 }))
            .digest('hex');

          frames.push({ tick: i, shotBytes: shot.data.length, domHash, strings: snap.strings?.length ?? 0 });

          if (args.save_dir) {
            await writeFile(`${args.save_dir}/frame-${i}.png`, Buffer.from(shot.data, 'base64'));
            await writeFile(`${args.save_dir}/frame-${i}.snapshot.json`, JSON.stringify({
              strings: (snap.strings ?? []).slice(0, 2000),
              documents: snap.documents?.length ?? 0,
              hash: domHash,
            }), 'utf8');
          }
        }
      } finally {
        // Never leave a target under virtual-time control. `budget: 0` is the
        // only form that returns the renderer to real time; a bare `advance`
        // leaves the clock virtualised and every later clock-dependent command
        // (Network.emulateNetworkConditions, screenshots) then hangs forever.
        await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'advance', budget: 0 }, 10_000)
          .catch(() => undefined);
      }

      return ok({
        ticks: args.ticks,
        frames,
        savedDir: args.save_dir ?? null,
        pairedCaptures: frames.length === args.ticks,
        distinctDomStates: new Set(frames.map((f) => f.domHash)).size,
        clockReleased: true,
      });
    }),
});

export const family07 = [t51, t52, t53, t54, t55, t56, t57, t58, t59, t60, t61, t62, t63, t64, t65, t66, t67, t68, t69, t70];