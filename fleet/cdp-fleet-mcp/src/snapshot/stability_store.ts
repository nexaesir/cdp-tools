/**
 * Stability Redis contract — P0 Implementation.
 *
 * Persists per-(origin, role) stability stats to Redis.
 * Namespace: refs:stability:{origin}:{role}
 * Also appends to refs:stability:events STREAM (for Phase 07 gate).
 *
 * Established Redis namespaces only:
 *   HASH  refs:stability:{origin}:{role}
 *     fields: passes, fails, last_pass_at, last_fail_at,
 *             last_fail_reason, p95_resolve_ms
 *   STREAM  refs:stability:events
 *     entry: {origin, role, stable, reason, fixture_id, ts}
 *   ZSET  refs:stability:score
 *     member: "{origin}:{role}", score: pass_rate
 *   ZSET  refs:stability:samples:{origin}:{role}
 *     member: "{ts}:{fixture_id}", score: resolve_ms_after
 *
 * No new Redis primitives or namespaces introduced.
 */

import type { RedisLike } from '../types.js';

// ============================================================================
// Key namespaces
// ============================================================================

const NS = 'refs:stability';

/** HASH key for a (origin, role) stability record. */
export function stabilityHashKey(origin: string, role: string): string {
  const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
  const safeRole = role.replace(/[^a-zA-Z0-9_-]/g, '_');
  return `${NS}:${safeOrigin}:${safeRole}`;
}

/** Backward-compatible alias used by callers. */
export const STABILITY_HASH_KEY = stabilityHashKey;

/** STREAM key for stability events. */
export const STABILITY_EVENTS_STREAM = `${NS}:events`;

/** ZSET key for aggregated pass-rate scores. */
export const STABILITY_SCORE_ZSET = `${NS}:score`;

/** Samples ZSET key for rolling p95 resolve latency. */
export function stabilitySamplesKey(origin: string, role: string): string {
  const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
  const safeRole = role.replace(/[^a-zA-Z0-9_-]/g, '_');
  return `${NS}:samples:${safeOrigin}:${safeRole}`;
}

// ============================================================================
// Types
// ============================================================================

export interface StabilityRecord {
  origin: string;
  role: string;
  stable: boolean;
  failure_reason?: string;
  fixture_id: string;
  resolve_ms_before: number;
  resolve_ms_after: number;
  ts: number;
}

export interface StabilityScore {
  pass_rate: number;
  p95_resolve_ms: number;
}

// ============================================================================
// Record a stability result
// ============================================================================

/**
 * Record a stability probe result to Redis.
 *
 * Updates the HASH (passes/fails + last timestamps), appends to the events
 * STREAM, adds a sample to the rolling p95 ZSET, and recomputes the pass-rate
 * score ZSET entry. All writes verified by read-back where the interface
 * supports it; NO_REDIS is a fail-closed no-op.
 */
export async function recordStability(
  redis: RedisLike | null | undefined,
  rec: StabilityRecord,
): Promise<{ ok: boolean; wrote: boolean; persisted: boolean }> {
  if (!redis) return { ok: false, wrote: false, persisted: false };

  const key = stabilityHashKey(rec.origin, rec.role);
  const txFields: (string | number)[] = [];

  if (rec.stable) {
    txFields.push('passes', 1);
    txFields.push('last_pass_at', rec.ts);
  } else {
    txFields.push('fails', 1);
    txFields.push('last_fail_at', rec.ts);
    txFields.push('last_fail_reason', rec.failure_reason ?? 'UNKNOWN');
  }

  const wrote = await redis.hset(key, ...txFields);
  await redis.expire(key, 604800); // 7-day TTL for stability records

  // Verify write-back
  const persisted = (await redis.hget(key, rec.stable ? 'passes' : 'fails')) !== null;

  // Rolling p95 via samples ZSET
  await redis.call(
    'ZADD',
    stabilitySamplesKey(rec.origin, rec.role),
    rec.resolve_ms_after,
    `${rec.ts}:${rec.fixture_id}`,
  );

  // Append to event stream
  await redis.xadd(
    STABILITY_EVENTS_STREAM,
    '*',
    'origin', rec.origin,
    'role', rec.role,
    'stable', String(rec.stable),
    'reason', rec.failure_reason ?? '',
    'fixture_id', rec.fixture_id,
    'resolve_ms_after', String(rec.resolve_ms_after),
    'ts', String(rec.ts),
  );

  // Recompute pass-rate score
  await recomputeScore(redis, rec.origin, rec.role);

  return { ok: true, wrote: wrote > 0, persisted };
}

/**
 * Recompute the pass-rate score and p95 resolve latency for a (origin, role).
 */
async function recomputeScore(
  redis: RedisLike,
  origin: string,
  role: string,
): Promise<void> {
  const key = stabilityHashKey(origin, role);
  const passesRaw = await redis.hget(key, 'passes');
  const failsRaw = await redis.hget(key, 'fails');
  const passes = Number(passesRaw ?? '0');
  const fails = Number(failsRaw ?? '0');
  const total = passes + fails;
  if (total === 0) return;
  const rate = passes / total;

  await redis.call('ZADD', STABILITY_SCORE_ZSET, rate, `${origin}:${role}`);

  // p95 from samples
  const samplesRange = await redis.call(
    'ZRANGE',
    stabilitySamplesKey(origin, role),
    '0',
    '-1',
    'WITHSCORES',
  );
  if (Array.isArray(samplesRange) && samplesRange.length > 0) {
    // samplesRange is flat: [member, score, member, score, ...]
    const scores: number[] = [];
    for (let i = 1; i < samplesRange.length; i += 2) {
      scores.push(Number(samplesRange[i]));
    }
    scores.sort((a, b) => a - b);
    const p95 =
      scores[Math.floor(scores.length * 0.95)] ?? scores[scores.length - 1];
    await redis.hset(key, 'p95_resolve_ms', String(p95));
  }
}

// ============================================================================
// Read stability score
// ============================================================================

/**
 * Get the aggregated stability score for a (origin, role).
 * Returns null when no records exist.
 */
export async function getStabilityScore(
  redis: RedisLike | null | undefined,
  origin: string,
  role: string,
): Promise<StabilityScore | null> {
  if (!redis) return null;

  const key = stabilityHashKey(origin, role);
  const raw = await redis.hgetall(key);
  if (!raw || Object.keys(raw).length === 0) return null;

  const passes = Number(raw.passes ?? '0');
  const fails = Number(raw.fails ?? '0');
  const total = passes + fails;
  return {
    pass_rate: total > 0 ? passes / total : 0,
    p95_resolve_ms: Number(raw.p95_resolve_ms ?? '0'),
  };
}
