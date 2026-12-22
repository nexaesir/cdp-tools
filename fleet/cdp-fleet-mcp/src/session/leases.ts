/**
 * Target Lease Management — SET NX PX with auto-expire and watchdog.
 *
 * Borrowed with attribution from playwright-mcp's lease model, adapted to
 * raw CDP Target domain plus existing t42 Redis target lease and t10
 * fail-closed target control patterns.
 *
 * Lease auto-expires on worker death (TTL), watchdog Target.closeTarget
 * returns the slot in the fail-closed t10 pattern. TTL read back with PTTL.
 */

import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import { guard, delay } from '../client/helpers.js';
import {
  TargetLease,
  LeaseResult,
} from './types.js';
import {
  acquireLease,
  releaseLease,
  getLeaseStatus,
  extendLease,
  leaseKey,
} from './redis.js';

// ============================================================================
// Lease Acquisition
// ============================================================================

/**
 * Acquire a lease on a target. Creates the target if needed.
 * Returns lease info with PTTL read-back proving the deadline exists.
 */
export async function leaseTarget(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
  ttlMs: number,
): Promise<LeaseResult> {
  // Ensure target exists and is attached
  let session: ReturnType<RawCdpClient['sessionFor']>;
  try {
    session = client.sessionFor(targetId);
  } catch {
    // Target not attached — attach it
    session = await client.attachTarget(targetId);
  }

  // Acquire Redis lease
  const result = await acquireLease(redis, targetId, owner, ttlMs);

  if (!result.ok || !result.acquired) {
    return {
      ok: true,
      lease: {
        key: leaseKey(targetId),
        targetId,
        owner: result.heldBy ?? owner,
        acquired: false,
        pttlMs: result.pttlMs,
        hasDeadline: result.pttlMs !== null && result.pttlMs > 0,
        acquiredAt: Date.now(),
      },
      error: 'lease is held by another operator; the TTL will free it automatically',
    };
  }

  const lease: TargetLease = {
    key: leaseKey(targetId),
    targetId,
    owner,
    acquired: true,
    pttlMs: result.pttlMs,
    hasDeadline: result.pttlMs !== null && result.pttlMs > 0,
    acquiredAt: Date.now(),
  };

  return { ok: true, lease };
}

/**
 * Create a new target and immediately lease it.
 * Combines Target.createTarget + lease acquisition atomically.
 */
export async function createAndLeaseTarget(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  owner: string,
  ttlMs: number,
  url = 'about:blank',
): Promise<LeaseResult & { targetId: string }> {
  const bsession = client.browserCdpSession();
  const { targetId } = await client.send(bsession, 'Target.createTarget', { url, background: true });

  // Wait for auto-attach to populate session map
  await delay(200);

  const leaseResult = await leaseTarget(client, redis, targetId, owner, ttlMs);

  return { ...leaseResult, targetId };
}

/**
 * Release a lease held by this owner.
 */
export async function releaseTargetLease(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
): Promise<LeaseResult> {
  const result = await releaseLease(redis, targetId, owner);
  return {
    ok: true,
    lease: result.released ? { key: leaseKey(targetId), targetId, owner, acquired: false, pttlMs: null, hasDeadline: false, acquiredAt: 0 } : undefined,
    error: result.released ? undefined : 'lease not held by this owner',
  };
}

/**
 * Get lease status without acquiring.
 */
export async function getTargetLeaseStatus(
  redis: RedisLike | undefined,
  targetId: string,
): Promise<LeaseResult> {
  const result = await getLeaseStatus(redis, targetId);
  if (!result) {
    return { ok: true, lease: undefined, error: 'no lease exists for this target' };
  }
  return {
    ok: true,
    lease: {
      key: result.key,
      targetId,
      owner: result.heldBy ?? '',
      acquired: true,
      pttlMs: result.pttlMs,
      hasDeadline: result.pttlMs !== null && result.pttlMs > 0,
      acquiredAt: Date.now() - (result.pttlMs ?? 0),
    },
  };
}

/**
 * Extend lease TTL for long-running work (heartbeat pattern).
 * Returns new PTTL read-back.
 */
export async function extendTargetLease(
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
  additionalMs: number,
): Promise<LeaseResult> {
  const result = await extendLease(redis, targetId, owner, additionalMs);
  return {
    ok: true,
    lease: result.extended ? { key: leaseKey(targetId), targetId, owner, acquired: true, pttlMs: result.pttlMs, hasDeadline: true, acquiredAt: Date.now() } : undefined,
    error: result.extended ? undefined : 'lease not held by this owner or does not exist',
  };
}

// ============================================================================
// Watchdog / Idle Reaper (t10 pattern)
// ============================================================================

/**
 * Start a watchdog that closes the target after TTL expires.
 * This is the fail-closed t10 pattern: the slot MUST return.
 * Returns a cleanup function to stop the watchdog.
 */
export function startLeaseWatchdog(
  client: RawCdpClient,
  targetId: string,
  ttlMs: number,
): { stop: () => void; fired: () => boolean } {
  let watchdogFired = false;
  let stopped = false;

  const watchdog = setTimeout(async () => {
    if (stopped) return;
    watchdogFired = true;
    try {
      const bsession = client.browserCdpSession();
      await client.send(bsession, 'Target.closeTarget', { targetId });
    } catch {
      // Target may already be closed
    }
  }, ttlMs);

  return {
    stop: () => {
      stopped = true;
      clearTimeout(watchdog);
    },
    fired: () => watchdogFired,
  };
}

/**
 * Monitor a leased target for idle timeout.
 * If the target has no activity for idleTimeoutMs, release the lease and close.
 * Activity is detected via Network/Console/Page events.
 */
export function startIdleReaper(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
  idleTimeoutMs: number,
): { stop: () => void; lastActivity: () => number } {
  let lastActivity = Date.now();
  let stopped = false;

  // Track activity via listeners
  const activityEvents = [
    'Network.requestWillBeSent',
    'Network.responseReceived',
    'Console.messageAdded',
    'Page.frameNavigated',
    'Page.javascriptDialogOpening',
    'Runtime.executionContextCreated',
  ];

  const listeners: Array<{ event: string; handler: (...args: unknown[]) => void }> = [];

  for (const event of activityEvents) {
    const handler = () => { lastActivity = Date.now(); };
    session.on(event, handler);
    listeners.push({ event, handler });
  }

  // Reaper interval
  const reaper = setInterval(async () => {
    if (stopped) return;
    const idleMs = Date.now() - lastActivity;
    if (idleMs >= idleTimeoutMs) {
      stopped = true;
      // Release lease
      await releaseLease(redis, targetId, owner);
      // Close target (t10 pattern)
      try {
        const bsession = client.browserCdpSession();
        await client.send(bsession, 'Target.closeTarget', { targetId });
      } catch {
        // Already closed
      }
    }
  }, Math.min(idleTimeoutMs / 2, 10000));

  return {
    stop: () => {
      stopped = true;
      clearInterval(reaper);
      for (const l of listeners) {
        try { session.off(l.event, l.handler); } catch {}
      }
    },
    lastActivity: () => lastActivity,
  };
}

// ============================================================================
// Shared Context Flag Semantics
// ============================================================================

/**
 * Shared context semantics:
 * - When sharedContext=true, multiple workers can attach to the same target
 *   (via Runtime.addBinding for coordination, not CDP session sharing)
 * - The lease still ensures only ONE worker "owns" the target at a time
 * - Other workers coordinate via the SharedWorker cross-tab bus (t74 pattern)
 * - The lease owner is responsible for the watchdog; others are observers
 */

export interface SharedContextConfig {
  readonly enabled: boolean;
  readonly coordinatorId: string;
  readonly participantIds: ReadonlyArray<string>;
}

/**
 * Initialize shared context for a leased target.
 * The lease owner becomes the coordinator; others register as participants.
 */
export async function initSharedContext(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  targetId: string,
  config: SharedContextConfig,
): Promise<{ ok: boolean; coordinator: string; participants: string[] }> {
  const session = client.sessionFor(targetId);
  await client.send(session, 'Runtime.enable');

  // Coordinator registers a binding for participant coordination
  await client.send(session, 'Runtime.addBinding', { name: '__cdpFleetSharedContext' });

  // Store participant list in Redis
  if (redis) {
    const key = `session:shared:${targetId}`;
    await redis.set(key, JSON.stringify({
      coordinator: config.coordinatorId,
      participants: config.participantIds,
      createdAt: Date.now(),
    }), 'EX', 3600);
  }

  return { ok: true, coordinator: config.coordinatorId, participants: [...config.participantIds] };
}

/**
 * Participant registers with coordinator via binding.
 */
export async function registerSharedContextParticipant(
  client: RawCdpClient,
  targetId: string,
  participantId: string,
): Promise<{ ok: boolean; registered: boolean }> {
  const session = client.sessionFor(targetId);
  try {
    const result = await client.evaluate<{ registered: boolean; coordinator: string }>(session, `
      (async () => {
        if (typeof window.__cdpFleetSharedContext !== 'function') return { registered: false, coordinator: '' };
        return await window.__cdpFleetSharedContext({ action: 'register', participant: ${JSON.stringify(participantId)} });
      })()
    `);
    return { ok: true, registered: result.registered };
  } catch {
    return { ok: false, registered: false };
  }
}

/**
 * Get shared context status.
 */
export async function getSharedContextStatus(
  redis: RedisLike | undefined,
  targetId: string,
): Promise<{ ok: boolean; config: SharedContextConfig | null }> {
  if (!redis) return { ok: true, config: null };
  const key = `session:shared:${targetId}`;
  const raw = await redis.get(key);
  if (!raw) return { ok: true, config: null };
  const data = JSON.parse(raw);
  return {
    ok: true,
    config: {
      enabled: true,
      coordinatorId: data.coordinator,
      participantIds: data.participants ?? [],
    },
  };
}