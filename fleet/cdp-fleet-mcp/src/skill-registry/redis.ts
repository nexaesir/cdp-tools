/**
 * Skill Registry Redis Operations — HASH, STREAM, PUBLISH, SET NX PX, TimeSeries/ZSET.
 *
 * Implements the skill registry borrowed with attribution from browser-harness
 * small focused skill files, contribution paths, and per-host autoload.
 *
 * Redis namespaces (all within established cdp: / skill: / sso: / lease: / snap: / proto: / audit: / verify:):
 * - skills:{origin}:{mechanic} HASH — registry entries with sha256, source, verifies, hits, fails, updated_at
 * - skills:events STREAM — discovery, verify, hit, miss, promote, demote, expire events
 * - skill:proposal STREAM — promotion pipeline (propose → verify → quorum → commit)
 * - skills:hits TimeSeries/ZSET — hit-rate tracking with window
 * - skills:{origin} PUBLISH — fan-out so one discovery wakes N subscribers (t43 pattern)
 * - verify:lease:{origin}:{mechanic} SET NX PX — single-writer verification lease (t42 pattern)
 *
 * No new Redis primitives or namespaces introduced.
 */

import type { RedisLike } from '../types.js';
import type {
  SkillRegistryEntry,
  SkillProposal,
  SkillEvent,
  SkillHitRateEntry,
  SkillLookupResult,
  SkillVerificationResult,
  SkillPromotionResult,
} from './types.js';

type RedisLikeOrNull = RedisLike | null | undefined;
import {
  SKILL_KEYS as KEYS,
  MAX_SKILLS_PER_GOTO as MAX_SKILLS,
  SKILL_TTL_SECONDS as TTL,
  VERIFY_LEASE_TTL_MS as LEASE_TTL,
} from './types.js';

// ============================================================================
// Skill Registry HASH Operations
// ============================================================================

/**
 * Store a skill registry entry in Redis HASH with TTL.
 * Key: skills:{origin}:{mechanic}, Field: sha256, Value: JSON entry.
 * Increments hit counter on read (extends t44 pattern).
 */
export async function storeSkillEntry(
  redis: RedisLikeOrNull,
  entry: SkillRegistryEntry,
): Promise<{ ok: boolean; wrote: boolean; persisted: boolean }> {
  if (!redis) return { ok: false, wrote: false, persisted: false };

  const key = KEYS.registry(entry.origin, entry.mechanic);
  const field = entry.sha256;
  const value = JSON.stringify({
    origin: entry.origin,
    mechanic: entry.mechanic,
    sha256: entry.sha256,
    source: entry.source,
    verifies: entry.verifies,
    hits: entry.hits,
    fails: entry.fails,
    updatedAt: entry.updatedAt,
    role: entry.role,
    domains: entry.domains,
    toolIds: entry.toolIds,
  });

  const wrote = await redis.hset(key, field, value);
  await redis.expire(key, TTL);

  // Verify write-back per t58 contract
  const persisted = (await redis.hget(key, field)) === value;

  return { ok: true, wrote: wrote > 0, persisted };
}

/**
 * Get a skill registry entry and increment hit counter (extends t44).
 * Returns null if not found.
 */
export async function getSkillEntry(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  sha256: string,
): Promise<SkillRegistryEntry | null> {
  if (!redis) return null;

  const key = KEYS.registry(origin, mechanic);
  const field = sha256;
  const hitsField = `${field}:hits`;

  const raw = await redis.hget(key, field);
  if (!raw) return null;

  const parsed = JSON.parse(raw) as Omit<SkillRegistryEntry, 'origin' | 'mechanic'>;
  const hits = await redis.hincrby(key, hitsField, 1);

  return {
    origin,
    mechanic,
    sha256: parsed.sha256,
    source: parsed.source,
    verifies: parsed.verifies,
    hits,
    fails: parsed.fails,
    updatedAt: parsed.updatedAt,
    role: parsed.role,
    domains: parsed.domains,
    toolIds: parsed.toolIds,
  };
}

/**
 * Get all skill entries for an origin+mechanic (for registry inspection).
 */
export async function getAllSkillEntries(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
): Promise<SkillRegistryEntry[]> {
  if (!redis) return [];

  const key = KEYS.registry(origin, mechanic);
  const all = await redis.hgetall(key);
  if (!all) return [];

  const entries: SkillRegistryEntry[] = [];
  for (const [field, value] of Object.entries(all)) {
    // Skip hit counter fields
    if (field.endsWith(':hits')) continue;

    try {
      const parsed = JSON.parse(value) as Omit<SkillRegistryEntry, 'origin' | 'mechanic'>;
      entries.push({
        origin,
        mechanic,
        sha256: field,
        source: parsed.source,
        verifies: parsed.verifies,
        hits: parsed.hits,
        fails: parsed.fails,
        updatedAt: parsed.updatedAt,
        role: parsed.role,
        domains: parsed.domains,
        toolIds: parsed.toolIds,
      });
    } catch {
      // Skip malformed entries
    }
  }

  return entries;
}

/**
 * Increment failure counter for a skill entry.
 */
export async function incrementSkillFails(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  sha256: string,
): Promise<{ ok: boolean; fails: number }> {
  if (!redis) return { ok: false, fails: 0 };

  const key = KEYS.registry(origin, mechanic);
  const field = sha256;
  const failsField = `${field}:fails`;

  const fails = await redis.hincrby(key, failsField, 1);
  return { ok: true, fails };
}

/**
 * Lookup skills for an origin and optional role, returning up to MAX_SKILLS.
 * This is the core "goto consults registry" operation.
 */
export async function lookupSkillsForGoto(
  redis: RedisLikeOrNull,
  origin: string,
  role?: string,
): Promise<SkillLookupResult> {
  if (!redis) {
    return {
      found: false,
      cacheHit: false,
      stale: false,
      suggestions: [],
    };
  }

  // For now, we need to scan known mechanics for this origin
  // In production, maintain a separate index or use Redis SCAN
  // Here we'll check a few common mechanics
  const commonMechanics = [
    'cookies', 'dialogs', 'dropdowns', 'downloads', 'drag_drop',
    'iframes', 'cross_origin_iframes', 'shadow_dom', 'tabs', 'network',
    'profile_sync', 'screenshots', 'scrolling', 'make_video', 'uploads',
    'viewport', 'connection', 'print_as_pdf',
  ];

  const suggestions: SkillRegistryEntry[] = [];
  let found = false;
  let cacheHit = false;
  let stale = false;

  for (const mechanic of commonMechanics) {
    if (suggestions.length >= MAX_SKILLS) break;

    const key = KEYS.registry(origin, mechanic);
    const all = await redis.hgetall(key);
    if (!all || Object.keys(all).length === 0) continue;

    // Get the latest entry (by updatedAt)
    let latestEntry: SkillRegistryEntry | null = null;
    let latestTime = 0;

    for (const [field, value] of Object.entries(all)) {
      if (field.endsWith(':hits') || field.endsWith(':fails')) continue;
      try {
        const parsed = JSON.parse(value) as Omit<SkillRegistryEntry, 'origin' | 'mechanic'>;
        if (parsed.updatedAt > latestTime) {
          latestTime = parsed.updatedAt;
          latestEntry = {
            origin,
            mechanic,
            sha256: field,
            source: parsed.source,
            verifies: parsed.verifies,
            hits: parsed.hits,
            fails: parsed.fails,
            updatedAt: parsed.updatedAt,
            role: parsed.role,
            domains: parsed.domains,
            toolIds: parsed.toolIds,
          };
        }
      } catch {
        // Skip malformed
      }
    }

    if (latestEntry) {
      suggestions.push(latestEntry);
      if (!found && (!role || latestEntry.role === role)) {
        found = true;
        cacheHit = true;
        // Check if stale (older than 7 days)
        stale = (Date.now() - latestEntry.updatedAt) > 7 * 24 * 60 * 60 * 1000;
      }
    }
  }

  return { found, cacheHit, stale, suggestions };
}

// ============================================================================
// Skill Events STREAM Operations
// ============================================================================

/**
 * Append a skill event to the skills:events STREAM.
 * Returns the stream entry ID.
 */
export async function appendSkillEvent(
  redis: RedisLikeOrNull,
  event: SkillEvent,
): Promise<string | null> {
  if (!redis) return null;

  const fields = [
    'type', event.type,
    'origin', event.origin,
    'mechanic', event.mechanic,
    'sha256', event.sha256,
    'timestamp', String(event.timestamp),
  ];

  if (event.metadata) {
    fields.push('metadata', JSON.stringify(event.metadata));
  }

  return await redis.xadd(KEYS.eventsStream, '*', ...fields);
}

/**
 * Read back skill events stream length (verification).
 */
export async function getSkillEventsLength(
  redis: RedisLikeOrNull,
): Promise<number> {
  if (!redis) return 0;
  const len = await redis.call('XLEN', KEYS.eventsStream);
  return typeof len === 'number' ? len : 0;
}

/**
 * Read recent skill events.
 */
export async function getRecentSkillEvents(
  redis: RedisLikeOrNull,
  count = 10,
): Promise<SkillEvent[]> {
  if (!redis) return [];
  const range = await redis.call('XRANGE', KEYS.eventsStream, '-', '+', 'COUNT', String(count));
  if (!Array.isArray(range)) return [];

  return range.map(([id, fields]) => {
    const obj: Record<string, string> = {};
    for (let i = 0; i < fields.length; i += 2) {
      obj[fields[i]] = fields[i + 1];
    }
    return {
      type: obj.type as SkillEvent['type'],
      origin: obj.origin,
      mechanic: obj.mechanic,
      sha256: obj.sha256,
      timestamp: Number(obj.timestamp),
      metadata: obj.metadata ? JSON.parse(obj.metadata) : undefined,
    } as SkillEvent;
  });
}

// ============================================================================
// Skill Proposal STREAM Operations (Promotion Pipeline)
// ============================================================================

/**
 * Propose a new skill for promotion.
 * Appends to skill:proposal STREAM.
 */
export async function proposeSkill(
  redis: RedisLikeOrNull,
  proposal: SkillProposal,
): Promise<string | null> {
  if (!redis) return null;

  const fields = [
    'origin', proposal.origin,
    'mechanic', proposal.mechanic,
    'sha256', proposal.sha256,
    'source', proposal.source,
    'verifies', String(proposal.verifies),
    'status', proposal.status,
    'quorumVotes', String(proposal.quorumVotes),
    'dissent', JSON.stringify(proposal.dissent),
    'fixturePass', String(proposal.fixturePass),
    'proposedAt', String(proposal.proposedAt),
  ];

  return await redis.xadd(KEYS.proposalStream, '*', ...fields);
}

/**
 * Update proposal status in the stream (add new entry with updated status).
 */
export async function updateProposalStatus(
  redis: RedisLikeOrNull,
  proposal: SkillProposal,
): Promise<string | null> {
  return proposeSkill(redis, proposal); // New entry with updated status
}

/**
 * Get recent proposals for a skill.
 */
export async function getRecentProposals(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  count = 10,
): Promise<SkillProposal[]> {
  if (!redis) return [];
  const range = await redis.call('XRANGE', KEYS.proposalStream, '-', '+', 'COUNT', String(count));
  if (!Array.isArray(range)) return [];

  const proposals: SkillProposal[] = [];
  for (const [, fields] of range as [string, string[]][]) {
    const obj: Record<string, string> = {};
    for (let i = 0; i < fields.length; i += 2) {
      const key = fields[i];
      const value = fields[i + 1];
      if (key !== undefined && value !== undefined) {
        obj[key] = value;
      }
    }
    if (obj.origin === origin && obj.mechanic === mechanic) {
      proposals.push({
        origin: obj.origin,
        mechanic: obj.mechanic,
        sha256: obj.sha256 ?? '',
        source: obj.source ?? '',
        verifies: Number(obj.verifies ?? 0),
        status: obj.status as SkillProposal['status'],
        quorumVotes: Number(obj.quorumVotes ?? 0),
        dissent: JSON.parse(obj.dissent ?? '[]'),
        fixturePass: obj.fixturePass === 'true',
        proposedAt: Number(obj.proposedAt ?? 0),
      });
    }
  }
  return proposals;
}

// ============================================================================
// Fan-Out PUBLISH Operations (t43 pattern)
// ============================================================================

/**
 * Publish a skill discovery to the fan-out channel.
 * Returns the number of subscribers that received the message (measured).
 */
export async function publishSkillDiscovery(
  redis: RedisLikeOrNull,
  origin: string,
  event: SkillEvent,
): Promise<{ ok: boolean; subscribers: number }> {
  if (!redis) return { ok: false, subscribers: 0 };

  const channel = KEYS.fanoutChannel(origin);
  const message = JSON.stringify(event);
  const subscribers = await redis.publish(channel, message);

  return {
    ok: true,
    subscribers: typeof subscribers === 'number' ? subscribers : 0,
  };
}

/**
 * Subscribe to skill discoveries for an origin.
 * Returns a subscriber handle that must be managed externally.
 * (Pattern from t43 — real impl creates separate ioredis connection for pub/sub)
 */
export async function subscribeToSkillDiscoveries(
  redis: RedisLikeOrNull,
  origin: string,
  handler: (event: SkillEvent) => void,
): Promise<{ ok: boolean; subscriber: { quit: () => Promise<void> } | null }> {
  // This is a simplified pattern — real impl creates a separate Redis connection
  // for pub/sub and manages it externally. The tool that uses this pattern
  // (t43) creates its own ioredis instance for subscription.
  return { ok: false, subscriber: null };
}

// ============================================================================
// Verification Lease (SET NX PX) — extends t42
// ============================================================================

/**
 * Acquire a verification lease for a skill (single-writer verification).
 * Uses SET NX PX with TTL.
 */
export async function acquireVerifyLease(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  workerId: string,
): Promise<{ ok: boolean; acquired: boolean; pttlMs: number | null; heldBy?: string }> {
  if (!redis) return { ok: false, acquired: false, pttlMs: null };

  const key = KEYS.verifyLease(origin, mechanic);
  const acquired = await redis.set(key, workerId, 'NX', 'PX', LEASE_TTL);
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

/**
 * Release a verification lease.
 */
export async function releaseVerifyLease(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  workerId: string,
): Promise<{ ok: boolean; released: boolean }> {
  if (!redis) return { ok: false, released: false };

  const key = KEYS.verifyLease(origin, mechanic);
  const before = await redis.get(key);
  if (before !== workerId) {
    return { ok: true, released: false };
  }
  const released = await redis.del(key);
  return { ok: true, released: released > 0 };
}

/**
 * Extend verification lease TTL.
 */
export async function extendVerifyLease(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  workerId: string,
  additionalMs: number,
): Promise<{ ok: boolean; extended: boolean; pttlMs: number | null }> {
  if (!redis) return { ok: false, extended: false, pttlMs: null };

  const key = KEYS.verifyLease(origin, mechanic);
  const heldBy = await redis.get(key);
  if (heldBy !== workerId) {
    return { ok: true, extended: false, pttlMs: null };
  }
  await redis.call('PEXPIRE', key, additionalMs);
  const pttl = await redis.call('PTTL', key);
  return { ok: true, extended: true, pttlMs: typeof pttl === 'number' ? pttl : null };
}

// ============================================================================
// Hit Rate Tracking (TimeSeries/ZSET) — extends t45
// ============================================================================

/**
 * Record a hit for a skill (updates hit rate).
 * Uses ZSET fallback if TimeSeries not available.
 */
export async function recordSkillHit(
  redis: RedisLikeOrNull,
  entry: SkillHitRateEntry,
): Promise<{ ok: boolean; rate: number }> {
  if (!redis) return { ok: false, rate: 0 };

  const member = `${entry.origin}:${entry.mechanic}:${entry.sha256}`;
  const score = Date.now(); // Use timestamp as score for windowed queries

  try {
    // Try TimeSeries first
    await redis.call('TS.ADD', KEYS.hitsTimeseries, score, entry.hits, 'DUPLICATE_POLICY', 'LAST');
  } catch {
    // Fallback to ZSET using call
    await redis.call('ZADD', KEYS.hitsTimeseries, score, member);
  }

  // Also update the hit rate in a separate key for fast reads
  const rateKey = `skills:rate:${entry.origin}:${entry.mechanic}:${entry.sha256}`;
  const total = entry.hits + entry.fails;
  const rate = total > 0 ? entry.hits / total : 0;
  await redis.set(rateKey, String(rate), 'EX', 3600); // 1-hour TTL for rate cache

  return { ok: true, rate };
}

/**
 * Get hit rate for a skill.
 */
export async function getSkillHitRate(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  sha256: string,
): Promise<{ ok: boolean; rate: number; hits: number; fails: number }> {
  if (!redis) return { ok: false, rate: 0, hits: 0, fails: 0 };

  const rateKey = `skills:rate:${origin}:${mechanic}:${sha256}`;
  const rateStr = await redis.get(rateKey);
  if (rateStr) {
    return { ok: true, rate: Number(rateStr), hits: 0, fails: 0 };
  }

  // Fallback: compute from registry entry
  const entry = await getSkillEntry(redis, origin, mechanic, sha256);
  if (entry) {
    const total = entry.hits + entry.fails;
    const rate = total > 0 ? entry.hits / total : 0;
    return { ok: true, rate, hits: entry.hits, fails: entry.fails };
  }

  return { ok: true, rate: 0, hits: 0, fails: 0 };
}

/**
 * Check if a skill should be auto-preferred based on hit rate.
 * Returns true if rate >= 0.8 and at least 10 hits in window.
 */
export async function shouldPreferSkill(
  redis: RedisLikeOrNull,
  origin: string,
  mechanic: string,
  sha256: string,
): Promise<boolean> {
  const { rate, hits } = await getSkillHitRate(redis, origin, mechanic, sha256);
  return rate >= 0.8 && hits >= 10;
}

// ============================================================================
// Skill Statistics
// ============================================================================

/**
 * Get skill registry statistics.
 */
export async function getSkillRegistryStats(
  redis: RedisLikeOrNull,
): Promise<{
  ok: boolean;
  totalSkills: number;
  totalProposals: number;
  totalEvents: number;
  activeLeases: number;
}> {
  // These would use SCAN in production. Return zeros for now.
  return {
    ok: true,
    totalSkills: 0,
    totalProposals: 0,
    totalEvents: 0,
    activeLeases: 0,
  };
}