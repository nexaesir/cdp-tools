/**
 * Snapshot Redis integration — extends t44/t58 patterns.
 *
 * Uses established namespaces only:
 *   - selectors:{origin}:{role} HASH + TTL + HINCRBY hits
 *   - snap:{hash} SET cache with EXPIRE
 *   - snap:changes STREAM with XLEN read-back
 *   - snap:invalidate PUBLISH with measured subscriber count (t43 pattern)
 */

import type { RedisLike } from '../types.js';
import type {
  SnapshotCacheEntry,
  SelectorRegistryEntry,
  SnapshotChangeEvent,
  ViewportBox,
} from './types.js';

const SELECTOR_TTL_SECONDS = 86400; // 24 hours
const SNAPSHOT_TTL_SECONDS = 3600; // 1 hour

/** Build the selectors HASH key: selectors:{origin}:{role} */
export function selectorKey(origin: string, role: string): string {
  const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
  const safeRole = role.replace(/[^a-zA-Z0-9_-]/g, '_');
  return `selectors:${safeOrigin}:${safeRole}`;
}

/** Build the snapshot cache key: snap:{hash} */
export function snapshotKey(hash: string): string {
  return `snap:${hash}`;
}

/** Build the snapshot changes stream key. */
export const SNAPSHOT_CHANGES_STREAM = 'snap:changes';

/** Build the snapshot invalidation channel. */
export const SNAPSHOT_INVALIDATE_CHANNEL = 'snap:invalidate';

/**
 * Store a selector entry in the Redis HASH with TTL and hit counter.
 * Extends t44 pattern: HSET + EXPIRE + HINCRBY on read.
 */
export async function storeSelectorEntry(
  redis: RedisLike,
  entry: SelectorRegistryEntry,
): Promise<{ wrote: boolean; persisted: boolean }> {
  const key = selectorKey(entry.origin, entry.role);
  const field = `${entry.ref}:${entry.name}`;

  const value = JSON.stringify({
    ref: entry.ref,
    name: entry.name,
    box: entry.box,
    hits: entry.hits,
    updatedAt: entry.updatedAt,
  });

  const wrote = await redis.hset(key, field, value);
  await redis.expire(key, SELECTOR_TTL_SECONDS);

  // Verify write-back per t58 contract
  const persisted = (await redis.hget(key, field)) === value;

  return { wrote: wrote > 0, persisted };
}

/**
 * Get a selector entry and increment hit counter (extends t44).
 * Returns null if not found.
 */
export async function getSelectorEntry(
  redis: RedisLike,
  origin: string,
  role: string,
  ref: number,
  name: string,
): Promise<SelectorRegistryEntry | null> {
  const key = selectorKey(origin, role);
  const field = `${ref}:${name}`;
  const hitsField = `${field}:hits`;

  const raw = await redis.hget(key, field);
  if (!raw) return null;

  const parsed = JSON.parse(raw) as Omit<SelectorRegistryEntry, 'origin' | 'role'>;
  const hits = await redis.hincrby(key, hitsField, 1);

  return {
    origin,
    role,
    ref: parsed.ref,
    name: parsed.name,
    box: parsed.box,
    hits,
    updatedAt: parsed.updatedAt,
  };
}

/**
 * Get all selector entries for an origin+role (for t58 grammar emit).
 */
export async function getAllSelectorEntries(
  redis: RedisLike,
  origin: string,
  role: string,
): Promise<SelectorRegistryEntry[]> {
  const key = selectorKey(origin, role);
  const all = await redis.hgetall(key);
  if (!all) return [];

  const entries: SelectorRegistryEntry[] = [];
  for (const [field, value] of Object.entries(all)) {
    // Skip hit counter fields
    if (field.endsWith(':hits')) continue;

    try {
      const parsed = JSON.parse(value) as Omit<SelectorRegistryEntry, 'origin' | 'role'>;
      const parts = field.split(':');
      const refStr = parts[0];
      const name = parts.slice(1).join(':'); // Handle names with colons
      entries.push({
        origin,
        role,
        ref: Number(refStr),
        name,
        box: parsed.box,
        hits: parsed.hits,
        updatedAt: parsed.updatedAt,
      });
    } catch {
      // Skip malformed entries
    }
  }

  return entries;
}

/**
 * Store a snapshot capture result in Redis SET cache.
 * Key: snap:{hash}, Value: JSON string of CaptureSnapshotResult.
 */
export async function storeSnapshotCache(
  redis: RedisLike,
  hash: string,
  capture: SnapshotCacheEntry['capture'],
): Promise<{ key: string; wrote: boolean; persisted: boolean }> {
  const key = snapshotKey(hash);
  const entry: SnapshotCacheEntry = {
    capture,
    key,
    hits: 0,
    createdAt: Date.now(),
    lastAccessedAt: Date.now(),
  };

  const value = JSON.stringify(entry);
  const wrote = await redis.set(key, value, 'EX', SNAPSHOT_TTL_SECONDS);
  const persisted = (await redis.get(key)) === value;

  return { key, wrote: wrote === 'OK', persisted };
}

/**
 * Get a snapshot from cache, incrementing hit counter.
 */
export async function getSnapshotCache(
  redis: RedisLike,
  hash: string,
): Promise<SnapshotCacheEntry | null> {
  const key = snapshotKey(hash);
  const raw = await redis.get(key);
  if (!raw) return null;

  const parsed = JSON.parse(raw) as SnapshotCacheEntry;
  // Create new entry with incremented hits (immutable update)
  const entry: SnapshotCacheEntry = {
    capture: parsed.capture,
    key: parsed.key,
    hits: parsed.hits + 1,
    createdAt: parsed.createdAt,
    lastAccessedAt: Date.now(),
  };

  // Update with incremented hit counter
  await redis.set(key, JSON.stringify(entry), 'EX', SNAPSHOT_TTL_SECONDS);

  return entry;
}

/**
 * Append a snapshot change event to the STREAM (snap:changes).
 * Returns the stream entry ID.
 */
export async function appendSnapshotChange(
  redis: RedisLike,
  event: SnapshotChangeEvent,
): Promise<string> {
  const id = await redis.xadd(
    SNAPSHOT_CHANGES_STREAM,
    '*',
    'origin', event.origin,
    'oldHash', event.oldHash,
    'newHash', event.newHash,
    'timestamp', String(event.timestamp),
  );
  return id;
}

/**
 * Read back snapshot changes stream length (verification).
 */
export async function getSnapshotChangesLength(redis: RedisLike): Promise<number> {
  const len = await redis.call('XLEN', SNAPSHOT_CHANGES_STREAM);
  return typeof len === 'number' ? len : 0;
}

/**
 * Read recent snapshot changes.
 */
export async function getRecentSnapshotChanges(
  redis: RedisLike,
  count = 10,
): Promise<SnapshotChangeEvent[]> {
  const range = await redis.call('XRANGE', SNAPSHOT_CHANGES_STREAM, '-', '+', 'COUNT', count);
  if (!Array.isArray(range)) return [];

  return range.map(([id, fields]) => {
    const obj: Record<string, string> = {};
    for (let i = 0; i < fields.length; i += 2) {
      obj[fields[i]] = fields[i + 1];
    }
    return {
      origin: obj.origin,
      oldHash: obj.oldHash,
      newHash: obj.newHash,
      timestamp: Number(obj.timestamp),
    } as SnapshotChangeEvent;
  });
}

/**
 * Publish snapshot invalidation to subscribers (t43 pattern).
 * Returns the number of subscribers that received the message.
 */
export async function publishSnapshotInvalidation(
  redis: RedisLike,
  origin: string,
  oldHash: string,
  newHash: string,
): Promise<number> {
  const message = JSON.stringify({ origin, oldHash, newHash, timestamp: Date.now() });
  const subscriberCount = await redis.publish(SNAPSHOT_INVALIDATE_CHANNEL, message);
  return subscriberCount;
}

/**
 * Verify a snapshot cache entry by reading it back (write_back verification).
 */
export async function verifySnapshotCache(
  redis: RedisLike,
  hash: string,
): Promise<{ exists: boolean; hits: number; valid: boolean }> {
  const key = snapshotKey(hash);
  const raw = await redis.get(key);
  if (!raw) return { exists: false, hits: 0, valid: false };

  try {
    const entry = JSON.parse(raw) as SnapshotCacheEntry;
    return { exists: true, hits: entry.hits, valid: true };
  } catch {
    return { exists: true, hits: 0, valid: false };
  }
}