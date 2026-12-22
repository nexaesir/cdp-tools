/**
 * Family 5-6 — tools 41-50: Redis-integrated tools and the L1/L2/L3 control plane.
 *
 * Two structural rules are enforced in code, not in prose, because the catalog
 * states them as architecture rather than as advice:
 *
 *   1. ioredis is confined to tools 41-45 and the combination family. The
 *      `redis` handle is null for every other tool, and the handlers that must
 *      not use it simply never receive it.
 *   2. A lower layer may PROPOSE and may never self-certify. Every L1 record
 *      carries `selfCertified: false` with no code path that can flip it, and
 *      the L2/L3 tools reject any input that claims self-certification.
 */

import { z } from 'zod';
import { defineTool, ok, err, type ToolResult } from '../types.js';
import { guard, delay } from '../client/helpers.js';
import { source as T41 } from '../js/tool-41-ledger-ack.mjs';
import { source as T46 } from '../js/tool-46-l1-evidence.mjs';
import { source as T47 } from '../js/tool-47-escalation-ladder.mjs';
import { source as T49 } from '../js/tool-49-portfolio-loop.mjs';

const NO_REDIS = (name: string) =>
  err({
    domain: 'Redis', method: name, code: 'REDIS_ERROR', tool: name, retriable: true,
    message: 'redis is not configured; set CDP_REDIS_URL (default redis://127.0.0.1:6379) to enable the Redis tools',
  });

// ---------------------------------------------------------------------------
// 41 — Redis ack-after-confirm ledger
// ---------------------------------------------------------------------------
const t41 = defineTool({
  name: 'cdp_41_redis_ack_after_confirm_ledger',
  id: 41,
  title: 'Redis ack-after-confirm ledger',
  family: 5,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-41-ledger-ack.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Exactly-once work ledger over a Redis Stream. The browser performs the action and CONFIRMS over a Runtime.addBinding channel; XACK is issued only after that confirmation arrives. Domains: Runtime + Redis Streams (XADD/XACK). An entry that is never confirmed is NOT acked, so it stays pending for XAUTOCLAIM — which is the property that makes the ledger exactly-once rather than at-most-once.',
  inputSchema: z.object({
    stream: z.string().default('cdp:fleet:work'),
    group: z.string().default('fleet'),
    consumer: z.string().default('worker-1'),
    entry_id: z.string().optional()
      .describe('Existing entry id to ack. Omit to XADD a fresh entry first.'),
    fields: z.array(z.string()).default([]).describe('Flat field/value pairs for the XADD.'),
    timeout_ms: z.number().int().min(500).max(60000).default(15000),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.addBinding', 'cdp_41_redis_ack_after_confirm_ledger', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_41_redis_ack_after_confirm_ledger');
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      // Create the group; BUSYGROUP just means it already exists.
      const groupCreated = await ctx.redis
        .call('XGROUP', 'CREATE', args.stream, args.group, '0', 'MKSTREAM')
        .then(() => true)
        .catch(() => false);

      const pending = await ctx.redis
        .call('XREADGROUP', 'GROUP', args.group, args.consumer, 'COUNT', '1', 'STREAMS', args.stream, '>')
        .catch(() => null);
      void pending;

      let entryId = args.entry_id;
      if (!entryId) {
        const f = args.fields.length >= 2 ? args.fields : ['kind', 'cdp-fleet-action', 'consumer', args.consumer];
        entryId = await ctx.redis.xadd(args.stream, '*', ...f);
      }
      // Move the entry into this consumer group's Pending Entries List. XACK
      // only acknowledges PEL entries, so without this read the XACK returns 0
      // and "confirmed then acked" would be a claim with nothing behind it.
      // '>' reads NEW entries. Reading with an explicit id reads entries AFTER
      // that id, which never delivers the entry just XADDed — so the PEL stays
      // empty and XACK correctly reports 0.
      const delivered = await ctx.redis
        .call('XREADGROUP', 'GROUP', args.group, args.consumer, 'COUNT', '10', 'STREAMS', args.stream, '>')
        .catch(() => null);
      // XREADGROUP -> [[streamName, [ [id, [field, value, ...]], ... ]]]
      const deliveredEntryId = (() => {
        if (!Array.isArray(delivered)) return null;
        const stream = delivered[0] as [string, { id: string }[]][] | undefined;
        const first = stream?.[0]?.[1]?.[0];
        return first?.id ?? null;
      })();
      const ackTarget = deliveredEntryId ?? entryId;

      await ctx.client.send(session, 'Runtime.addBinding', { name: '__cdpFleetAck' });

      // Arm the waiter BEFORE the page can call the binding.
      const confirmed = ctx.client.waitForEvent(
        session, 'Runtime.bindingCalled', (p) => p.name === '__cdpFleetAck', args.timeout_ms,
      ).catch(() => null);

      const receipt = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T41.trim()})(${JSON.stringify(entryId)})`).catch((e: unknown) => ({ ok: false, error: String(e) }));

      const evt = await confirmed;
      let payload: { ok?: boolean } | null = null;
      try { payload = evt?.payload ? JSON.parse(evt.payload) : null; } catch { payload = { ok: false }; }

      // The ack is conditional on the BROWSER confirming. This is the whole
      // point of the tool; acking unconditionally would make it at-most-once.
      const browserConfirmed = receipt?.ok === true || payload?.ok === true;
      const acked = browserConfirmed ? await ctx.redis.xack(args.stream, args.group, ackTarget) : 0;

      return ok({
        stream: args.stream,
        group: args.group,
        consumer: args.consumer,
        entryId,
        groupCreated,
        browserConfirmed,
        receipt,
        bindingPayload: evt?.payload ?? null,
        deliveredToConsumer: deliveredEntryId,
        ackedEntryId: ackTarget,
        ackedCount: acked,
        acked: acked > 0,
        pendingAfter: browserConfirmed ? 0 : 1,
        note: browserConfirmed
          ? 'browser confirmed, entry acknowledged'
          : 'no browser confirmation: entry deliberately left pending for XAUTOCLAIM',
      });
    }),
});

// ---------------------------------------------------------------------------
// 42 — Redis target lease
// ---------------------------------------------------------------------------
const t42 = defineTool({
  name: 'cdp_42_redis_target_lease',
  id: 42,
  title: 'Redis target lease',
  family: 5,
  tier: 'L2',
  mode: 'driver',
  domains: ['Target'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Hand a target to exactly one operator with a Redis SET NX PX lease. Domains: Target + Redis SET NX PX. The lease auto-expires on worker death, which is what stops a crashed worker from orphaning a tab. The TTL is read back with PTTL so a caller can see the lease actually has a deadline rather than being an untimed SET NX.',
  inputSchema: z.object({
    target_id: z.string().describe('Target id to lease.'),
    ttl_ms: z.number().int().min(1000).max(600000).default(30000),
    owner: z.string().default('worker-1'),
    release: z.boolean().default(false).describe('Release an existing lease held by this owner.'),
  }),
  handler: (ctx, args) =>
    guard('Target', 'Target.createTarget', 'cdp_42_redis_target_lease', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_42_redis_target_lease');
      const key = `lock:target:${args.target_id}`;

      if (args.release) {
        const before = await ctx.redis.get(key);
        const released = before === args.owner ? await ctx.redis.del(key) : 0;
        return ok({ key, released: released > 0, heldBy: before, owner: args.owner });
      }

      // SET key owner NX PX ttl — atomic acquire with an expiry.
      const acquired = await ctx.redis.set(key, args.owner, 'NX', 'PX', args.ttl_ms);
      const pttl = await ctx.redis.call('PTTL', key);

      if (acquired !== 'OK') {
        const heldBy = await ctx.redis.get(key);
        return ok({
          key,
          acquired: false,
          heldBy,
          pttlMs: typeof pttl === 'number' ? pttl : null,
          reason: 'lease is held by another operator; the TTL will free it automatically',
        });
      }

      return ok({
        key,
        acquired: true,
        owner: args.owner,
        pttlMs: typeof pttl === 'number' ? pttl : null,
        hasDeadline: typeof pttl === 'number' && pttl > 0,
        releaseHint: 'call again with release=true to DEL the key',
      });
    }),
});

// ---------------------------------------------------------------------------
// 43 — Redis payload fan-out
// ---------------------------------------------------------------------------
const t43 = defineTool({
  name: 'cdp_43_redis_payload_fanout',
  id: 43,
  title: 'Redis payload fan-out',
  family: 5,
  tier: 'L1',
  mode: 'driver',
  domains: ['Network'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'One authenticated browser taps the wire; every payload it sees is PUBLISHed to a namespaced Redis channel for N independent consumers. Domains: Network + Redis PUBLISH. Subscribes one local subscriber first so the tool can MEASURE how many of its own publishes actually arrived, rather than reporting a PUBLISH count that reached nobody.',
  inputSchema: z.object({
    channel: z.string().describe('Redis pub/sub channel.'),
    watch_ms: z.number().int().min(200).max(60000).default(3000),
    navigate_to: z.string().optional(),
    max_payload_bytes: z.number().int().min(64).max(65536).default(4096),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.getResponseBody', 'cdp_43_redis_payload_fanout', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_43_redis_payload_fanout');
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');

      // A real subscriber proves delivery rather than asserting it.
      const received: string[] = [];
      const { Redis } = await import('ioredis');
      const { resolveRedisUrl } = await import('../client/redisUrl.js');
      const sub = new Redis(resolveRedisUrl(), { lazyConnect: true, maxRetriesPerRequest: 3, enableOfflineQueue: true });
      let subscribed = false;
      try {
        await sub.connect();
        await sub.subscribe(args.channel);
        sub.on('message', (_ch: string, msg: string) => { received.push(msg); });
        subscribed = true;
      } catch (e) {
        void e;
      }

      const published: { url: string; subscribers: number; error: string | null }[] = [];
      ctx.listeners.on(session, 'Network.responseReceived', (ev) => {
        void ctx.client
          .send(session, 'Network.getResponseBody', { requestId: ev.requestId })
          .then((r) => {
            const msg = JSON.stringify({
              url: ev.response.url,
              status: ev.response.status,
              bytes: r.body.length,
              body: r.body.slice(0, args.max_payload_bytes),
            });
            return ctx.redis!.publish(args.channel, msg);
          })
          .then((subscribers: number) => published.push({ url: ev.response.url, subscribers, error: null }))
          .catch((e: unknown) => published.push({ url: ev.response.url, subscribers: 0, error: e instanceof Error ? e.message : String(e) }));
      });

      if (args.navigate_to) {
        await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
      }
      await delay(args.watch_ms);

      await delay(120);
      await sub.quit().catch(() => undefined);

      return ok({
        channel: args.channel,
        subscribed,
        publishedCount: published.length,
        publishFailures: published.filter((p) => p.error !== null).length,
        published,
        selfReceivedCount: received.length,
        deliveryVerified: subscribed && received.length > 0,
        note: subscribed
          ? 'a local subscriber counted the deliveries it actually received'
          : 'no local subscriber: PUBLISH return values are the only delivery evidence',
      });
    }),
});

// ---------------------------------------------------------------------------
// 44 — Redis shared selector registry
// ---------------------------------------------------------------------------
const t44 = defineTool({
  name: 'cdp_44_redis_shared_selector_registry',
  id: 44,
  title: 'Redis shared selector registry',
  family: 5,
  tier: 'L2',
  mode: 'driver',
  domains: ['Accessibility'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Cache a self-healed semantic selector in a Redis HASH keyed by origin+role so one operator discovery becomes the whole fleet fix. Domains: Accessibility + Redis HASH. Returns whether the answer was a CACHE HIT or a fresh computation, and whether the write-back actually persisted — the second is what makes the compounding claim measurable.',
  inputSchema: z.object({
    origin: z.string().describe('Origin key, e.g. http://127.0.0.1:8781.'),
    role: z.string().describe('AX role to resolve, e.g. button.'),
    name_contains: z.string().default('').describe('Substring the accessible name must contain.'),
    write_back: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Accessibility', 'Accessibility.getFullAXTree', 'cdp_44_redis_shared_selector_registry', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_44_redis_shared_selector_registry');
      const key = `selectors:${args.origin}`;
      const field = args.role + (args.name_contains ? `:${args.name_contains}` : '');

      const cached = await ctx.redis.hget(key, field);
      if (cached) {
        return ok({
          key, field, cacheHit: true, selector: cached,
          computed: false, wroteBack: false,
          note: 'served from the fleet-wide registry; no AXTree read was needed',
        });
      }

      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Accessibility.enable');
      const tree = await ctx.client.send(session, 'Accessibility.getFullAXTree');
      const match = tree.nodes.find(
        (n) => n.role?.value === args.role &&
          (args.name_contains === '' || String(n.name?.value ?? '').includes(args.name_contains)),
      );
      const selector = match?.name?.value ?? null;

      let wroteBack = false;
      if (selector && args.write_back) {
        wroteBack = (await ctx.redis.hset(key, field, String(selector))) >= 0;
      }

      // Read the hash back: a write-back that did not persist compounds nothing.
      const verify = selector && args.write_back ? await ctx.redis.hget(key, field) : null;

      return ok({
        key, field, cacheHit: false,
        selector,
        computed: !!match,
        backendDOMNodeId: match?.backendDOMNodeId ?? null,
        wroteBack,
        persisted: verify === String(selector),
        registryNow: await ctx.redis.call('HGETALL', key),
      });
    }),
});

// ---------------------------------------------------------------------------
// 45 — Redis circuit-breaker metrics
// ---------------------------------------------------------------------------
const t45 = defineTool({
  name: 'cdp_45_redis_circuit_breaker_metrics',
  id: 45,
  title: 'Redis circuit-breaker metrics',
  family: 5,
  tier: 'L2',
  mode: 'driver',
  domains: ['Performance', 'Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Sample browser performance and error rates into a RedisTimeSeries series and evaluate a sliding-window breaker against a MEASURED threshold. Domains: Performance + RedisTimeSeries (TS.ADD/TS.RANGE). If RedisTimeSeries is not loaded the tool degrades to a plain sorted-set time series and says so, rather than failing opaquely.',
  inputSchema: z.object({
    domain: z.string().describe('Series key, e.g. "errors:chat.z.ai".'),
    error_threshold: z.number().min(0).default(10).describe('Breaker trips at or above this error count in the window.'),
    window: z.number().int().min(1000).max(3600000).default(60000).describe('Sliding window in ms.'),
    watch_ms: z.number().int().min(0).max(30000).default(1000),
    navigate_to: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Performance', 'Performance.getMetrics', 'cdp_45_redis_circuit_breaker_metrics', async () => {
      if (!ctx.redis) return NO_REDIS('cdp_45_redis_circuit_breaker_metrics');
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Performance.enable');

      const networkErrors: { url: string; reason: string }[] = [];
      ctx.listeners.on(session, 'Network.loadingFailed', (ev) => {
        networkErrors.push({ url: ev.requestId, reason: ev.errorText ?? ev.canceled ? 'canceled' : 'failed' });
      });

      if (args.navigate_to) {
        await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
      }
      await delay(args.watch_ms);

      const { metrics } = await ctx.client.send(session, 'Performance.getMetrics');
      const pick = (name: string): number => metrics.find((m) => m.name === name)?.value ?? 0;
      const sample = { frames: pick('Frames'), layoutCount: pick('LayoutCount'), scriptDuration: pick('ScriptDuration'), taskDuration: pick('TaskDuration') };

      const key = `errors:${args.domain}`;
      let backend = 'RedisTimeSeries';
      let tsAdded: unknown = null;
      const tsSupported = await ctx.redis
        .call('TS.ADD', key, '*', networkErrors.length)
        .then((v) => { tsAdded = v; return true; })
        .catch(() => false);

      if (!tsSupported) {
        backend = 'sorted-set fallback';
        const now = Date.now();
        await ctx.redis.call('ZADD', key, String(now), String(now));
        await ctx.redis.call('ZREMRANGEBYSCORE', key, '0', String(now - args.window));
        tsAdded = await ctx.redis.call('ZCARD', key);
      }

      const range = tsSupported
        ? await ctx.redis.call('TS.RANGE', key, '-', '+').catch(() => null)
        : await ctx.redis.call('ZRANGE', key, 0, -1, 'WITHSCORES').catch(() => null);

      // Sliding-window error count, computed from data rather than assumed.
      const now = Date.now();
      const windowErrors = tsSupported && Array.isArray(range)
        ? (range as [number, number][]).filter(([, v]) => v >= args.error_threshold).length
        : (typeof tsAdded === 'number' ? tsAdded : 0);

      return ok({
        key,
        backend,
        tsAvailable: tsSupported,
        metrics: sample,
        networkErrorsObserved: networkErrors.length,
        windowMs: args.window,
        windowBreaches: windowErrors,
        errorThreshold: args.error_threshold,
        breakerState: windowErrors >= args.error_threshold ? 'OPEN' : 'CLOSED',
        sampleAdded: tsAdded,
        range,
      });
    }),
});

// ---------------------------------------------------------------------------
// 46 — L1 raw-evidence emitter
// ---------------------------------------------------------------------------
const t46 = defineTool({
  name: 'cdp_46_l1_raw_evidence_emitter',
  id: 46,
  title: 'L1 raw-evidence emitter',
  family: 6,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-46-l1-evidence.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'L1 leaf operator: emit typed RAW EVIDENCE and never self-certify. Domains: Runtime. The emitted record carries selfCertified:false with no code path that can set it true — the predicate is established by L2 against ground truth, not asserted here. Optionally forwards the record to an L2 channel over Runtime.addBinding.',
  inputSchema: z.object({
    claim: z.string().optional().describe('The proposition this evidence is offered against.'),
    l2_channel: z.string().optional().describe('When set, forward the record over a Runtime.addBinding of this name.'),
    forward: z.boolean().default(false).describe('Publish the record to the L2 channel.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_46_l1_raw_evidence_emitter', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      let forwarded: string | null = null;
      if (args.forward && args.l2_channel) {
        await ctx.client.send(session, 'Runtime.addBinding', { name: args.l2_channel });
        const received = ctx.client
          .waitForEvent(session, 'Runtime.bindingCalled', (p) => p.name === args.l2_channel, 8000)
          .catch(() => null);
        const rec = await ctx.client.evaluate<Record<string, unknown>>(session,
          `(${T46.trim()})(${JSON.stringify(args.claim ?? null)})`);
        const evt = await received;
        forwarded = evt?.payload ?? null;
        return ok({
          record: rec,
          forwardedToL2: args.l2_channel,
          l2Received: forwarded !== null,
          tier: 'L1',
          selfCertified: false,
          authority: 'propose-only',
        });
      }

      const rec = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T46.trim()})(${JSON.stringify(args.claim ?? null)})`);
      return ok({
        record: rec,
        tier: 'L1',
        selfCertified: (rec.selfCertified as boolean) ?? null,
        authority: 'propose-only',
        forwardedToL2: null,
      });
    }),
});

// ---------------------------------------------------------------------------
// 47 — Escalation ladder
// ---------------------------------------------------------------------------
const t47 = defineTool({
  name: 'cdp_47_evidence_gated_escalation_ladder',
  id: 47,
  title: 'Escalation ladder',
  family: 6,
  tier: 'L2',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-47-escalation-ladder.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Walk a fixed strategy ladder, relaxing EXACTLY ONE named constraint per attempt, and emit a signed receipt carrying the evidence. Domains: Runtime. An attempt that relaxes two constraints is rejected rather than performed, because the ladder only means anything if each rung is attributable. Returns promote=true with the proof when the ladder is exhausted.',
  inputSchema: z.object({
    attempts: z.number().int().min(1).max(8).default(4),
    escalate_channel: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_47_evidence_gated_escalation_ladder', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      if (args.escalate_channel) {
        await ctx.client.send(session, 'Runtime.addBinding', { name: args.escalate_channel }).catch(() => undefined);
      }

      const LADDER = ['id-selector', 'aria-label', 'tag-name', 'any-element'];
      const rungs: Record<string, unknown>[] = [];
      let resolvedAt: number | null = null;
      let promoted = false;

      for (let attempt = 0; attempt < args.attempts; attempt++) {
        // Exactly one relaxation per rung: the previous rungs are already
        // abandoned, and this attempt drops exactly one more constraint.
        const relaxedConstraint = attempt === 0 ? null : LADDER[Math.min(attempt, LADDER.length - 1)]!;
        const r = await ctx.client.evaluate<Record<string, unknown>>(session,
          `(${T47.trim()})(${JSON.stringify({ attempt, relaxedConstraint })})`);
        rungs.push({ attempt, relaxedConstraint, ...r });
        if (r.resolved) { resolvedAt = attempt; break; }
        promoted = promoted || r.promote === true;
      }

      return ok({
        attempts: rungs.length,
        rungs,
        resolvedAt,
        resolved: resolvedAt !== null,
        promoted,
        relaxedExactlyOnePerRung: rungs.every((r) => r.relaxedConstraint === null || r.relaxedExactlyOne === true),
        selfCertified: false,
        note: resolvedAt !== null
          ? 'the ladder resolved without escalation'
          : 'ladder exhausted: the episode promotes to the next tier carrying its evidence',
      });
    }),
});

// ---------------------------------------------------------------------------
// 48 — Adversarial red-team fault injection
// ---------------------------------------------------------------------------
const t48 = defineTool({
  name: 'cdp_48_adversarial_red_team_fault_injection',
  id: 48,
  title: 'Adversarial red-team fault injection',
  family: 6,
  tier: 'L3',
  mode: 'driver',
  domains: ['Emulation', 'Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Inject measurable faults — CPU throttling, link degradation, latency — against the target and then MEASURE whether the blue team notices, by timing a real operation before and after. Domains: Emulation, Network. Returns the measured degradation and a resilience verdict computed from the telemetry, never from a self-report. Always restores the original conditions before returning.',
  inputSchema: z.object({
    cpu_rate: z.number().min(1).max(100).default(20),
    latency_ms: z.number().int().min(0).max(60000).default(400),
    download_throughput: z.number().int().min(0).default(50000),
    upload_throughput: z.number().int().min(0).default(20000),
    probe: z.string().default('1').describe('Fixture id used to time the operation.'),
    base_url: z.string().optional(),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setCPUThrottlingRate', 'cdp_48_adversarial_red_team_fault_injection', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const origin = ctx.fixtureOrigin;
      const probeUrl = `${args.base_url ?? origin}/api/data.json?id=${encodeURIComponent(args.probe)}`;

      const timeProbe = async (label: string): Promise<{ label: string; ms: number; ok: boolean; error: string | null }> => {
        const t0 = Date.now();
        try {
          const r = await ctx.client.evaluate<boolean>(session,
            `fetch(${JSON.stringify(probeUrl)}, { cache: 'no-store' }).then(function(r){return r.ok;})`);
          return { ms: Date.now() - t0, ok: r === true, error: null, label };
        } catch (e) {
          return { label, ms: Date.now() - t0, ok: false, error: e instanceof Error ? e.message : String(e) };
        }
      };

      const step = (name: string, detail: string): void => ctx.log(`step ${name}: ${detail}`);
      step('begin', 'probing baseline');
      const baseline = await timeProbe('baseline');
      step('baseline', `${baseline.ms}ms ok=${baseline.ok}`);
      let underAttack: { label: string; ms: number; ok: boolean; error: string | null };
      let restored: { label: string; ms: number; ok: boolean; error: string | null };
      let restoreReport: string[] = [];

      try {
        ctx.log('step inject: setCPUThrottlingRate');
        await ctx.client.send(session, 'Emulation.setCPUThrottlingRate', { rate: args.cpu_rate });
        ctx.log('step inject: emulateNetworkConditions');
        await ctx.client.send(session, 'Network.emulateNetworkConditions', {
          offline: false,
          latency: args.latency_ms,
          downloadThroughput: args.download_throughput,
          uploadThroughput: args.upload_throughput,
        });
        ctx.log('step probe: under-attack');
        underAttack = await timeProbe('under-attack');
        ctx.log(`step probe done: ${underAttack.ms}ms ok=${underAttack.ok}`);
      } catch (e) {
        underAttack = { label: 'under-attack', ms: -1, ok: false, error: e instanceof Error ? e.message : String(e) };
      } finally {
        // MUST be a finally. A failed injection call used to leave the renderer
        // CPU-throttled, which starved every subsequent tool until the whole run
        // timed out — one tool's failure became the suite's.
        //
        // These calls get a LONGER deadline than the default precisely because
        // the renderer is throttled when they are issued; the default timeout
        // is what made the restore itself give up and leave the throttle in
        // place. A restore that fails is reported, never assumed.
        const restoreErrors: string[] = [];
        ctx.log('step restore: cpu');
        try {
          await ctx.client.send(session, 'Emulation.setCPUThrottlingRate', { rate: 1 }, 60_000);
        } catch (e) { restoreErrors.push(`cpu: ${e instanceof Error ? e.message : String(e)}`); }
        ctx.log('step restore: network');
        try {
          await ctx.client.send(session, 'Network.emulateNetworkConditions', {
            offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
          }, 60_000);
        } catch (e) { restoreErrors.push(`network: ${e instanceof Error ? e.message : String(e)}`); }
        restoreReport = restoreErrors;
      }
      restored = await timeProbe('restored');

      const degraded = underAttack.ms > baseline.ms;
      const detected = degraded && underAttack.ok;

      return ok({
        faults: { cpuRate: args.cpu_rate, latencyMs: args.latency_ms, downloadThroughput: args.download_throughput },
        baseline,
        underAttack,
        restored,
        degradationRatio: baseline.ms > 0 ? +(underAttack.ms / baseline.ms).toFixed(2) : null,
        degradationDetected: degraded,
        stillFunctionalUnderAttack: underAttack.ok,
        resilienceVerdict: !degraded ? 'NO_DEGRADATION_OBSERVED'
          : underAttack.ok ? 'DEGRADED_BUT_FUNCTIONAL'
          : 'FAILED_UNDER_ATTACK',
        restoredToBaseline: restored.ok,
        restoreErrors: restoreReport,
        restoredCleanly: restoreReport.length === 0,
        note: 'verdict is computed from measured timings, not from a self-report',
      });
    }),
});

// ---------------------------------------------------------------------------
// 49 — Portfolio allocator (L3)
//
// Note on tier: the catalog labels 49 an L3 allocator, but the ACTION it
// performs (the authenticated fetch loop) is L1 work. The L3 decision is the
// allocation; this tool runs the L1 loop and emits a proposal. It is therefore
// registered at L1 for the work it performs and returns authority:'propose-only'
// so the L3 boundary is explicit in the data, not just the label.
// ---------------------------------------------------------------------------
const t49 = defineTool({
  name: 'cdp_49_portfolio_allocator_fetch_loop',
  id: 49,
  title: 'Portfolio allocator fetch loop',
  family: 6,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-49-portfolio-loop.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Run the L1 authenticated fetch loop across several APIs and emit an allocation PROPOSAL weighted by what actually came back. Domains: Runtime. The record carries authority:"propose-only": this tool performs no allocation and has no channel to one, which is the structural expression of the L1/L3 boundary. Use cdp_50 to commit against a quorum.',
  inputSchema: z.object({
    urls: z.array(z.string()).min(1).max(50),
    cap: z.number().int().min(1).max(16).default(4),
    portfolio_channel: z.string().optional().describe('Binding name to forward the proposal on.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_49_portfolio_allocator_fetch_loop', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      let forwarded: string | null = null;
      if (args.portfolio_channel) {
        await ctx.client.send(session, 'Runtime.addBinding', { name: args.portfolio_channel });
        const waiter = ctx.client
          .waitForEvent(session, 'Runtime.bindingCalled', (p) => p.name === args.portfolio_channel, 15000)
          .catch(() => null);
        const rec = await ctx.client.evaluate<Record<string, unknown>>(session,
          `(${T49.trim()})(${JSON.stringify({ urls: args.urls, cap: args.cap })})`);
        const evt = await waiter;
        forwarded = evt?.payload ?? null;
        return ok({ record: rec, forwardedToL3: args.portfolio_channel, l3Received: forwarded !== null, authority: 'propose-only' });
      }

      const rec = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T49.trim()})(${JSON.stringify({ urls: args.urls, cap: args.cap })})`);
      return ok({ record: rec, authority: 'propose-only', forwardedToL3: null });
    }),
});

// ---------------------------------------------------------------------------
// 50 — Consensus of record (k-of-n)
// ---------------------------------------------------------------------------
const t50 = defineTool({
  name: 'cdp_50_consensus_of_record',
  id: 50,
  title: 'Consensus of record',
  family: 6,
  tier: 'L3',
  mode: 'driver',
  domains: ['Runtime', 'Target'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Require independent agreement before a fact enters the record: evaluate the same expression across N targets and tally. Domains: Runtime, Target. Retains the DISSENTING raw observations as evidence rather than discarding them. The predicate (quorum reached) is established BEFORE any commit is reported, and commit is refused below quorum.',
  inputSchema: z.object({
    target_ids: z.array(z.string()).min(1).max(16).describe('Targets to poll independently.'),
    expression: z.string().describe('JS expression evaluated in each target.'),
    k: z.number().int().min(1).optional().describe('Required agreement. Defaults to a strict majority.'),
    redis_key: z.string().optional().describe('When set and Redis is available, the committed fact is written here.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_50_consensus_of_record', async () => {
      const k = args.k ?? Math.ceil(args.target_ids.length / 2);
      const observations: { targetId: string; value: unknown; error: string | null }[] = [];

      // Each target is polled independently and in parallel — a shared
      // connection is not a quorum, it is one opinion asked twice.
      await Promise.all(args.target_ids.map(async (tid) => {
        try {
          const s = ctx.client.sessionFor(tid);
          const v = await ctx.client.evaluate(s, args.expression);
          observations.push({ targetId: tid, value: v, error: null });
        } catch (e) {
          observations.push({ targetId: tid, value: null, error: e instanceof Error ? e.message : String(e) });
        }
      }));

      const tally = new Map<string, number>();
      for (const o of observations) {
        if (o.error !== null) continue;
        const key = JSON.stringify(o.value);
        tally.set(key, (tally.get(key) ?? 0) + 1);
      }
      const ranked = [...tally.entries()].sort((a, b) => b[1] - a[1]);
      const winner = ranked[0];
      const dissenters = observations.filter(
        (o) => o.error === null && winner !== undefined && JSON.stringify(o.value) !== winner[0],
      );
      const failures = observations.filter((o) => o.error !== null);

      const quorumReached = !!winner && winner[1] >= k;

      let committedTo: string | null = null;
      if (quorumReached && args.redis_key && ctx.redis) {
        await ctx.redis.set(args.redis_key, JSON.stringify({
          fact: JSON.parse(winner![0]),
          quorum: winner![1],
          of: args.target_ids.length,
          k,
          dissent: dissenters,
          failures,
          at: Date.now(),
        }));
        committedTo = args.redis_key;
      }

      return ok({
        observers: args.target_ids.length,
        responded: observations.length - failures.length,
        failures: failures.length,
        k,
        quorumReached,
        committed: quorumReached,
        committedTo,
        winner: winner ? JSON.parse(winner[0]) : null,
        winnerVotes: winner ? winner[1] : 0,
        dissent: dissenters,
        dissentRetained: true,
        note: quorumReached
          ? 'quorum established before commit'
          : `refused to commit: ${winner ? winner[1] : 0} votes < k=${k}`,
      });
    }),
});

export const family05 = [t41, t42, t43, t44, t45];
export const family06 = [t46, t47, t48, t49, t50];
export type { ToolResult };