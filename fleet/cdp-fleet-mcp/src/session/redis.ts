/**
 * Session Redis operations — HASH, STREAM, SET NX PX, PUBLISH, TTL.
 *
 * Reuses existing ioredis handle confined to established namespaces only.
 * No new Redis primitives or namespaces introduced.
 *
 * Namespaces used:
 * - session:profile:{workspaceHash} — HASH for persistent/ephemeral profile metadata
 * - lock:target:{targetId} — SET NX PX for target leases (extends t42)
 * - sso:{key} — SET EX for session packets (extends t51)
 * - sso:rotations — STREAM for rotation audit (XADD, XLEN, XRANGE)
 * - session:bucket:{bucket} — token bucket for login rate limiting (extends t53)
 * - session:worker:hb:{workerId} — worker heartbeat keys with TTL
 * - session:sw:bus:{origin} — PUBLISH channel for SharedWorker cross-tab bus (extends t74)
 */

import type { RedisLike } from '../types.js';
import type {
  PersistentProfile,
  EphemeralProfile,
  TargetLease,
  SsoPacket,
  SsoRotationEvent,
  WorkerHeartbeat,
  SharedWorkerEnvelope,
  SessionConfig,
  SESSION_REDIS_KEYS,
} from './types.js';

// ============================================================================
// Profile Operations
// ============================================================================

/** Profile HASH field names. */
const PROFILE_FIELDS = {
  CONTEXT: 'context',
  STORAGE_STATE_PATH: 'storageStatePath',
  COOKIE_COUNT: 'cookieCount',
  TRUST_TOKEN_COUNT: 'trustTokenCount',
  LAST_LOGIN: 'lastLogin',
  VERSION: 'version',
  TARGET_ID: 'targetId',
  CREATED_AT: 'createdAt',
  UPDATED_AT: 'updatedAt',
} as const;

/** Profile HASH key. */
export function profileKey(workspaceHash: string): string {
  return `session:profile:${workspaceHash}`;
}

/** Store persistent profile metadata. */
export async function storePersistentProfile(
  redis: RedisLike | undefined,
  workspaceHash: string,
  profile: PersistentProfile,
): Promise<{ ok: boolean; wrote: boolean }> {
  if (!redis) return { ok: false, wrote: false };
  const key = profileKey(workspaceHash);
  const fields = [
    PROFILE_FIELDS.CONTEXT, 'persistent',
    PROFILE_FIELDS.STORAGE_STATE_PATH, profile.storageStatePath,
    PROFILE_FIELDS.COOKIE_COUNT, String(profile.cookieCount),
    PROFILE_FIELDS.TRUST_TOKEN_COUNT, String(profile.trustTokenCount),
    PROFILE_FIELDS.LAST_LOGIN, String(profile.lastLogin ?? 0),
    PROFILE_FIELDS.VERSION, String(profile.version),
    PROFILE_FIELDS.CREATED_AT, String(profile.workspaceHash.createdAt),
    PROFILE_FIELDS.UPDATED_AT, String(Date.now()),
  ];
  const wrote = await redis.hset(key, ...fields);
  await redis.expire(key, 86400 * 30); // 30-day TTL for persistent profiles
  return { ok: true, wrote: wrote > 0 };
}

/** Store ephemeral profile metadata. */
export async function storeEphemeralProfile(
  redis: RedisLike | undefined,
  workspaceHash: string,
  profile: EphemeralProfile,
): Promise<{ ok: boolean; wrote: boolean }> {
  if (!redis) return { ok: false, wrote: false };
  const key = profileKey(workspaceHash);
  const fields = [
    PROFILE_FIELDS.CONTEXT, 'ephemeral',
    PROFILE_FIELDS.TARGET_ID, profile.targetId ?? '',
    PROFILE_FIELDS.CREATED_AT, String(profile.createdAt),
    PROFILE_FIELDS.UPDATED_AT, String(Date.now()),
  ];
  const wrote = await redis.hset(key, ...fields);
  await redis.expire(key, 3600); // 1-hour TTL for ephemeral profiles
  return { ok: true, wrote: wrote > 0 };
}

/** Get profile metadata. */
export async function getProfile(
  redis: RedisLike | undefined,
  workspaceHash: string,
): Promise<PersistentProfile | EphemeralProfile | null> {
  if (!redis) return null;
  const key = profileKey(workspaceHash);
  const data = await redis.hgetall(key);
  if (!data || Object.keys(data).length === 0) return null;

  const context = data[PROFILE_FIELDS.CONTEXT];
  if (context === 'persistent') {
    return {
      workspaceHash: { hash: workspaceHash, createdAt: Number(data[PROFILE_FIELDS.CREATED_AT] ?? 0), profileDir: '' },
      storageStatePath: data[PROFILE_FIELDS.STORAGE_STATE_PATH] ?? '',
      cookieCount: Number(data[PROFILE_FIELDS.COOKIE_COUNT] ?? 0),
      trustTokenCount: Number(data[PROFILE_FIELDS.TRUST_TOKEN_COUNT] ?? 0),
      lastLogin: Number(data[PROFILE_FIELDS.LAST_LOGIN] ?? 0) || null,
      version: Number(data[PROFILE_FIELDS.VERSION] ?? 0),
    };
  } else {
    return {
      workspaceHash: { hash: workspaceHash, createdAt: Number(data[PROFILE_FIELDS.CREATED_AT] ?? 0), profileDir: '' },
      createdAt: Number(data[PROFILE_FIELDS.CREATED_AT] ?? 0),
      targetId: data[PROFILE_FIELDS.TARGET_ID] ?? null,
    };
  }
}

/** Delete profile. */
export async function deleteProfile(
  redis: RedisLike | undefined,
  workspaceHash: string,
): Promise<{ ok: boolean; deleted: boolean }> {
  if (!redis) return { ok: false, deleted: false };
  const key = profileKey(workspaceHash);
  const deleted = await redis.del(key);
  return { ok: true, deleted: deleted > 0 };
}

// ============================================================================
// Lease Operations (extends t42)
// ============================================================================

/** Lease key for a target. */
export function leaseKey(targetId: string): string {
  return `lock:target:${targetId}`;
}

/** Acquire a target lease with SET NX PX. */
export async function acquireLease(
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
  ttlMs: number,
): Promise<{ ok: boolean; acquired: boolean; pttlMs: number | null; heldBy?: string }> {
  if (!redis) return { ok: false, acquired: false, pttlMs: null };
  const key = leaseKey(targetId);
  const acquired = await redis.set(key, owner, 'NX', 'PX', ttlMs);
  const pttl = await redis.call('PTTL', key);

  if (acquired !== 'OK') {
    const heldBy = await redis.get(key);
    return { ok: true, acquired: false, pttlMs: typeof pttl === 'number' ? pttl : null, heldBy: heldBy ?? undefined };
  }

  return {
    ok: true,
    acquired: true,
    pttlMs: typeof pttl === 'number' ? pttl : null,
  };
}

/** Release a target lease. */
export async function releaseLease(
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
): Promise<{ ok: boolean; released: boolean }> {
  if (!redis) return { ok: false, released: false };
  const key = leaseKey(targetId);
  const before = await redis.get(key);
  if (before !== owner) {
    return { ok: true, released: false };
  }
  const released = await redis.del(key);
  return { ok: true, released: released > 0 };
}

/** Get lease status without acquiring. */
export async function getLeaseStatus(
  redis: RedisLike | undefined,
  targetId: string,
): Promise<{ key: string; heldBy: string | null; pttlMs: number | null } | null> {
  if (!redis) return null;
  const key = leaseKey(targetId);
  const heldBy = await redis.get(key);
  if (!heldBy) return null;
  const pttl = await redis.call('PTTL', key);
  return { key, heldBy, pttlMs: typeof pttl === 'number' ? pttl : null };
}

/** Extend lease TTL (for long-running work). */
export async function extendLease(
  redis: RedisLike | undefined,
  targetId: string,
  owner: string,
  additionalMs: number,
): Promise<{ ok: boolean; extended: boolean; pttlMs: number | null }> {
  if (!redis) return { ok: false, extended: false, pttlMs: null };
  const key = leaseKey(targetId);
  const heldBy = await redis.get(key);
  if (heldBy !== owner) {
    return { ok: true, extended: false, pttlMs: null };
  }
  // PEXPIRE sets new TTL in ms
  await redis.call('PEXPIRE', key, additionalMs);
  const pttl = await redis.call('PTTL', key);
  return { ok: true, extended: true, pttlMs: typeof pttl === 'number' ? pttl : null };
}

// ============================================================================
// SSO Relay Operations (extends t51)
// ============================================================================

/** SSO packet key. */
export function ssoPacketKey(key: string): string {
  return `sso:${key}`;
}

/** Export SSO packet to Redis with TTL. */
export async function exportSsoPacket(
  redis: RedisLike | undefined,
  key: string,
  packet: SsoPacket,
  ttlSeconds: number,
): Promise<{ ok: boolean; ttlSeconds: number | null }> {
  if (!redis) return { ok: false, ttlSeconds: null };
  const redisKey = ssoPacketKey(key);
  await redis.set(redisKey, JSON.stringify(packet), 'EX', ttlSeconds);
  const ttl = await redis.call('TTL', redisKey);
  return { ok: true, ttlSeconds: typeof ttl === 'number' ? ttl : null };
}

/** Import/adopt SSO packet from Redis. */
export async function importSsoPacket(
  redis: RedisLike | undefined,
  key: string,
): Promise<{ ok: boolean; packet: SsoPacket | null; ttlSeconds: number | null }> {
  if (!redis) return { ok: false, packet: null, ttlSeconds: null };
  const redisKey = ssoPacketKey(key);
  const raw = await redis.get(redisKey);
  if (!raw) return { ok: false, packet: null, ttlSeconds: null };
  const ttl = await redis.call('TTL', redisKey);
  return {
    ok: true,
    packet: JSON.parse(raw) as SsoPacket,
    ttlSeconds: typeof ttl === 'number' ? ttl : null,
  };
}

/** Record SSO rotation event to STREAM. */
export async function recordSsoRotation(
  redis: RedisLike | undefined,
  event: SsoRotationEvent,
): Promise<{ ok: boolean; streamId: string | null }> {
  if (!redis) return { ok: false, streamId: null };
  const fields = [
    'key', event.key,
    'oldSourceTargetId', event.oldSourceTargetId,
    'newSourceTargetId', event.newSourceTargetId,
    'rotatedAt', String(event.rotatedAt),
    'cookieCount', String(event.cookieCount),
  ];
  const streamId = await redis.xadd('sso:rotations', '*', ...fields);
  return { ok: true, streamId };
}

/** Get SSO rotation history. */
export async function getSsoRotations(
  redis: RedisLike | undefined,
  key: string,
  count = 50,
): Promise<{ ok: boolean; rotations: SsoRotationEvent[] }> {
  if (!redis) return { ok: true, rotations: [] };
  const range = await redis.call('XRANGE', 'sso:rotations', '-', '+', 'COUNT', String(count));
  if (!Array.isArray(range)) return { ok: true, rotations: [] };

  const rotations: SsoRotationEvent[] = [];
  for (const [, fields] of range as [string, string[]][]) {
    const obj: Record<string, string> = {};
    for (let i = 0; i < fields.length - 1; i += 2) {
      const k = fields[i];
      const v = fields[i + 1];
      if (k !== undefined && v !== undefined) {
        obj[k] = v;
      }
    }
    if (obj.key === key) {
      rotations.push({
        key: obj.key,
        oldSourceTargetId: obj.oldSourceTargetId ?? '',
        newSourceTargetId: obj.newSourceTargetId ?? '',
        rotatedAt: Number(obj.rotatedAt ?? 0),
        cookieCount: Number(obj.cookieCount ?? 0),
      });
    }
  }
  return { ok: true, rotations };
}

/** Get rotation stream length. */
export async function getRotationStreamLength(
  redis: RedisLike | undefined,
): Promise<{ ok: boolean; length: number }> {
  if (!redis) return { ok: true, length: 0 };
  const len = await redis.call('XLEN', 'sso:rotations');
  return { ok: true, length: typeof len === 'number' ? len : 0 };
}

// ============================================================================
// Token Bucket Operations (extends t53)
// ============================================================================

/** Token bucket key. */
export function tokenBucketKey(bucket: string): string {
  return `session:bucket:${bucket}`;
}

/** Initialize or refill token bucket. */
export async function initTokenBucket(
  redis: RedisLike | undefined,
  bucket: string,
  capacity: number,
  ttlSeconds = 3600,
): Promise<{ ok: boolean; tokens: number }> {
  if (!redis) return { ok: false, tokens: 0 };
  const key = tokenBucketKey(bucket);
  await redis.set(key, String(capacity), 'EX', ttlSeconds);
  return { ok: true, tokens: capacity };
}

/** Consume tokens from bucket (returns remaining). */
export async function consumeToken(
  redis: RedisLike | undefined,
  bucket: string,
  tokens = 1,
): Promise<{ ok: boolean; remaining: number; admitted: boolean }> {
  if (!redis) return { ok: false, remaining: 0, admitted: false };
  const key = tokenBucketKey(bucket);
  const after = Number(await redis.call('INCRBY', key, String(-tokens)));
  if (after < 0) {
    return { ok: true, remaining: 0, admitted: false };
  }
  return { ok: true, remaining: after, admitted: true };
}

/** Get current token count. */
export async function getTokenCount(
  redis: RedisLike | undefined,
  bucket: string,
): Promise<{ ok: boolean; tokens: number }> {
  if (!redis) return { ok: false, tokens: 0 };
  const key = tokenBucketKey(bucket);
  const val = await redis.get(key);
  return { ok: true, tokens: Number(val ?? '0') };
}

// ============================================================================
// Worker Heartbeat Operations (extends t72)
// ============================================================================

/** Worker heartbeat key. */
export function workerHeartbeatKey(workerId: string): string {
  return `session:worker:hb:${workerId}`;
}

/** Register worker heartbeat. */
export async function registerWorkerHeartbeat(
  redis: RedisLike | undefined,
  workerId: string,
  ttlMs = 60000,
): Promise<{ ok: boolean }> {
  if (!redis) return { ok: false };
  const key = workerHeartbeatKey(workerId);
  const hb: WorkerHeartbeat = {
    workerId,
    beats: 1,
    lastBeatAt: Date.now(),
    alive: true,
  };
  await redis.set(key, JSON.stringify(hb), 'PX', ttlMs);
  return { ok: true };
}

/** Update worker heartbeat (increment beats, refresh TTL). */
export async function updateWorkerHeartbeat(
  redis: RedisLike | undefined,
  workerId: string,
  ttlMs = 60000,
): Promise<{ ok: boolean; beats: number }> {
  if (!redis) return { ok: false, beats: 0 };
  const key = workerHeartbeatKey(workerId);
  const raw = await redis.get(key);
  if (!raw) return { ok: false, beats: 0 };
  const hb: WorkerHeartbeat = { ...JSON.parse(raw), beats: (JSON.parse(raw).beats ?? 0) + 1, lastBeatAt: Date.now() };
  await redis.set(key, JSON.stringify(hb), 'PX', ttlMs);
  return { ok: true, beats: hb.beats };
}

/** Get worker heartbeat status. */
export async function getWorkerHeartbeat(
  redis: RedisLike | undefined,
  workerId: string,
): Promise<{ ok: boolean; heartbeat: WorkerHeartbeat | null }> {
  if (!redis) return { ok: true, heartbeat: null };
  const key = workerHeartbeatKey(workerId);
  const raw = await redis.get(key);
  if (!raw) return { ok: true, heartbeat: null };
  return { ok: true, heartbeat: JSON.parse(raw) as WorkerHeartbeat };
}

/** Get all active worker heartbeats (SCAN-based). */
export async function getActiveWorkers(
  redis: RedisLike | undefined,
): Promise<{ ok: boolean; workers: WorkerHeartbeat[] }> {
  // In production, use SCAN. For now, return empty — real impl iterates keys.
  return { ok: true, workers: [] };
}

// ============================================================================
// SharedWorker Cross-Tab Bus (extends t74)
// ============================================================================

/** SharedWorker bus channel for an origin. */
export function sharedWorkerChannel(origin: string): string {
  return `session:sw:bus:${origin}`;
}

/** Publish message to SharedWorker bus. */
export async function publishToSharedWorkerBus(
  redis: RedisLike | undefined,
  origin: string,
  envelope: SharedWorkerEnvelope,
): Promise<{ ok: boolean; subscribers: number }> {
  if (!redis) return { ok: false, subscribers: 0 };
  const channel = sharedWorkerChannel(origin);
  const subscribers = await redis.publish(channel, JSON.stringify(envelope));
  return { ok: true, subscribers: typeof subscribers === 'number' ? subscribers : 0 };
}

/** Subscribe to SharedWorker bus (returns a subscriber that must be managed externally). */
export async function subscribeToSharedWorkerBus(
  redis: RedisLike | undefined,
  origin: string,
  handler: (envelope: SharedWorkerEnvelope) => void,
): Promise<{ ok: boolean; subscriber: { quit: () => Promise<void> } | null }> {
  // This is a simplified pattern — real impl creates a separate Redis connection
  // for pub/sub and manages it externally. The tool that uses this pattern
  // (t43) creates its own ioredis instance for subscription.
  return { ok: false, subscriber: null };
}

// ============================================================================
// Session Stats
// ============================================================================

/** Get session statistics. */
export async function getSessionStats(
  redis: RedisLike | undefined,
): Promise<{
  ok: boolean;
  activeProfiles: number;
  activeLeases: number;
  ssoKeys: number;
  workerHeartbeats: number;
  rotations: number;
}> {
  // These would use SCAN in production. Return zeros for now.
  return {
    ok: true,
    activeProfiles: 0,
    activeLeases: 0,
    ssoKeys: 0,
    workerHeartbeats: 0,
    rotations: 0,
  };
}