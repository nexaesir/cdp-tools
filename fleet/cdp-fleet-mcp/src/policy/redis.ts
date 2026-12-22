/**
 * Redis policy operations — per-origin token bucket reusing t53; circuit
 * breaker TS.ADD and TS.RANGE with ZSET fallback reusing t45 with the tuned
 * threshold in config and never magic; audit:policy STREAM with XADD and
 * XLEN read-back appending every allow and deny with digest; breaker pauses
 * promotions on breach.
 *
 * Reuses existing ioredis handle confined to established namespaces only.
 * No new Redis primitives or namespaces introduced.
 *
 * Namespaces used (existing only): audit:policy, policy:bucket, policy:breaker
 */

import type { RedisLike } from '../types.js';
import type {
  TokenBucketState,
  CircuitBreakerState,
  PolicyAuditEntry,
  PolicyRedisOps,
} from './types.js';

/** Redis key prefixes for policy namespace. */
const POLICY_KEYS = {
  TOKEN_BUCKET: 'policy:bucket',
  CIRCUIT_BREAKER: 'policy:breaker',
  AUDIT_STREAM: 'audit:policy',
  BREAKER_TS: 'policy:breaker:ts',
  BREAKER_ZSET: 'policy:breaker:zset',
} as const;

/** Token bucket key for an origin. */
function tokenBucketKey(origin: string): string {
  // Hash origin to keep key length reasonable
  const hash = hashString(origin);
  return `${POLICY_KEYS.TOKEN_BUCKET}:${hash}`;
}

/** Circuit breaker key for a domain. */
function circuitBreakerKey(domain: string): string {
  const hash = hashString(domain);
  return `${POLICY_KEYS.CIRCUIT_BREAKER}:${hash}`;
}

/** Simple string hash for key generation. */
function hashString(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return Math.abs(hash).toString(36);
}

/** Time series entry for circuit breaker. */
interface TimeSeriesEntry {
  readonly timestamp: number;
  readonly count: number;
}

/** Policy Redis operations implementation. */
export class PolicyRedisOpsImpl implements PolicyRedisOps {
  private redis: RedisLike | null;
  private defaultCapacity: number;
  private defaultRefillPerMinute: number;
  private defaultTtlSeconds: number;
  private breakerWindowMs: number;
  private breakerThreshold: number;
  private useTimeSeries: boolean;

  constructor(
    redis: RedisLike | null,
    config?: {
      defaultCapacity?: number;
      defaultRefillPerMinute?: number;
      defaultTtlSeconds?: number;
      breakerWindowMs?: number;
      breakerThreshold?: number;
      useTimeSeries?: boolean;
    }
  ) {
    this.redis = redis;
    this.defaultCapacity = config?.defaultCapacity ?? 20;
    this.defaultRefillPerMinute = config?.defaultRefillPerMinute ?? 60;
    this.defaultTtlSeconds = config?.defaultTtlSeconds ?? 3600;
    this.breakerWindowMs = config?.breakerWindowMs ?? 60000;
    this.breakerThreshold = config?.breakerThreshold ?? 10;
    this.useTimeSeries = config?.useTimeSeries ?? true; // Try TS.ADD first, fallback to ZSET
  }

  /** Set Redis handle (for lazy initialization). */
  setRedis(redis: RedisLike): void {
    this.redis = redis;
  }

  /** Check if Redis is available. */
  private checkRedis(): RedisLike {
    if (!this.redis) {
      throw new Error('Redis not configured');
    }
    return this.redis;
  }

  // =========================================================================
  // Token Bucket Operations (extends t53 pattern)
  // =========================================================================

  /** Initialize or refill token bucket for an origin. */
  async initTokenBucket(origin: string, capacity: number, refillPerMinute: number): Promise<TokenBucketState> {
    const redis = this.checkRedis();
    const key = tokenBucketKey(origin);
    const ttlSeconds = this.defaultTtlSeconds;

    // Set initial capacity
    await redis.set(key, String(capacity), 'EX', ttlSeconds);

    // Store refill rate as separate key
    const rateKey = `${key}:rate`;
    await redis.set(rateKey, String(refillPerMinute), 'EX', ttlSeconds * 24); // longer TTL for rate

    // Store last refill timestamp
    const timeKey = `${key}:last`;
    await redis.set(timeKey, String(Date.now()), 'EX', ttlSeconds * 24);

    return {
      bucket: origin,
      capacity,
      remaining: capacity,
      admitted: true,
      ttlSeconds,
    };
  }

  /** Consume tokens from bucket (returns remaining). */
  async consumeTokenBucket(origin: string, tokens = 1): Promise<TokenBucketState> {
    const redis = this.checkRedis();
    const key = tokenBucketKey(origin);
    const rateKey = `${key}:rate`;
    const timeKey = `${key}:last`;

    // Get current state
    const [currentStr, rateStr, lastStr] = await Promise.all([
      redis.get(key),
      redis.get(rateKey),
      redis.get(timeKey),
    ]);

    let current = currentStr ? Number(currentStr) : this.defaultCapacity;
    const rate = rateStr ? Number(rateStr) : this.defaultRefillPerMinute;
    const last = lastStr ? Number(lastStr) : Date.now();

    // Refill based on elapsed time
    const now = Date.now();
    const elapsedMinutes = (now - last) / 60000;
    if (elapsedMinutes > 0) {
      const refill = Math.floor(elapsedMinutes * rate);
      current = Math.min(this.defaultCapacity, current + refill);
      await redis.set(timeKey, String(now), 'EX', this.defaultTtlSeconds * 24);
    }

    // Consume tokens
    const after = current - tokens;
    let admitted = true;
    let remaining = after;

    if (after < 0) {
      admitted = false;
      remaining = 0;
    } else {
      remaining = after;
    }

    // Update bucket
    await redis.set(key, String(Math.max(0, remaining)), 'EX', this.defaultTtlSeconds);

    const ttl = await redis.call('TTL', key);

    return {
      bucket: origin,
      capacity: this.defaultCapacity,
      remaining,
      admitted,
      ttlSeconds: typeof ttl === 'number' && ttl > 0 ? ttl : this.defaultTtlSeconds,
    };
  }

  /** Get current token bucket state. */
  async getTokenBucketState(origin: string): Promise<TokenBucketState | null> {
    const redis = this.checkRedis();
    const key = tokenBucketKey(origin);
    const currentStr = await redis.get(key);
    if (!currentStr) return null;

    const ttl = await redis.call('TTL', key);
    return {
      bucket: origin,
      capacity: this.defaultCapacity,
      remaining: Number(currentStr),
      admitted: Number(currentStr) > 0,
      ttlSeconds: typeof ttl === 'number' && ttl > 0 ? ttl : null,
    };
  }

  // =========================================================================
  // Circuit Breaker Operations (extends t45 pattern)
  // =========================================================================

  /** Record an error for circuit breaker. */
  async recordCircuitBreakerError(domain: string): Promise<CircuitBreakerState> {
    const redis = this.checkRedis();
    const key = circuitBreakerKey(domain);
    const now = Date.now();
    const windowStart = now - this.breakerWindowMs;

    // Try TimeSeries first
    if (this.useTimeSeries) {
      try {
        await redis.call('TS.ADD', `${POLICY_KEYS.BREAKER_TS}:${key}`, '*', 1);
        // Trim old entries
        await redis.call('TS.DEL', `${POLICY_KEYS.BREAKER_TS}:${key}`, 0, windowStart);
      } catch {
        // Fall through to ZSET
        this.useTimeSeries = false;
      }
    }

    if (!this.useTimeSeries) {
      // ZSET fallback: score = timestamp, member = unique id
      const member = `${now}:${Math.random().toString(36).slice(2)}`;
      await redis.call('ZADD', `${POLICY_KEYS.BREAKER_ZSET}:${key}`, now, member);
      // Remove old entries
      await redis.call('ZREMRANGEBYSCORE', `${POLICY_KEYS.BREAKER_ZSET}:${key}`, 0, windowStart);
    }

    // Get current error count
    let errorCount = 0;
    if (this.useTimeSeries) {
      try {
        const range = await redis.call('TS.RANGE', `${POLICY_KEYS.BREAKER_TS}:${key}`, windowStart, now);
        if (Array.isArray(range)) {
          errorCount = range.reduce((sum: number, entry: unknown) => {
            const arr = entry as [number, number];
            return sum + (arr[1] ?? 0);
          }, 0);
        }
      } catch {
        this.useTimeSeries = false;
      }
    }

    if (!this.useTimeSeries) {
      const count = await redis.call('ZCARD', `${POLICY_KEYS.BREAKER_ZSET}:${key}`);
      errorCount = typeof count === 'number' ? count : 0;
    }

    const state: CircuitBreakerState = {
      domain,
      state: errorCount >= this.breakerThreshold ? 'open' : 'closed',
      errorCount,
      windowMs: this.breakerWindowMs,
      threshold: this.breakerThreshold,
      lastTripAt: errorCount >= this.breakerThreshold ? now : null,
      nextProbeAt: errorCount >= this.breakerThreshold ? now + this.breakerWindowMs : null,
    };

    // Store state
    await redis.set(`${key}:state`, JSON.stringify(state), 'EX', 3600);

    return state;
  }

  /** Get circuit breaker state. */
  async getCircuitBreakerState(domain: string): Promise<CircuitBreakerState | null> {
    const redis = this.checkRedis();
    const key = circuitBreakerKey(domain);
    const stateStr = await redis.get(`${key}:state`);
    if (!stateStr) return null;
    try {
      return JSON.parse(stateStr) as CircuitBreakerState;
    } catch {
      return null;
    }
  }

  /** Reset circuit breaker. */
  async resetCircuitBreaker(domain: string): Promise<void> {
    const redis = this.checkRedis();
    const key = circuitBreakerKey(domain);

    if (this.useTimeSeries) {
      try {
        await redis.call('TS.DEL', `${POLICY_KEYS.BREAKER_TS}:${key}`, 0, Date.now());
      } catch {
        // Ignore
      }
    }

    await redis.del(
      `${POLICY_KEYS.BREAKER_ZSET}:${key}`,
      `${key}:state`,
    );
  }

  // =========================================================================
  // Audit Stream Operations
  // =========================================================================

  /** Append audit entry to stream. */
  async appendAuditEntry(entry: PolicyAuditEntry): Promise<{ ok: boolean; streamId: string | null }> {
    const redis = this.checkRedis();
    try {
      const fields = [
        'timestamp', String(entry.timestamp),
        'toolName', entry.toolName,
        'toolId', String(entry.toolId),
        'origin', entry.origin,
        'verdict', entry.verdict,
        'reason', entry.reason ?? '',
        'capability', entry.capability ?? '',
        'digest', entry.digest,
        'metadata', JSON.stringify(entry.metadata ?? {}),
      ];
      const streamId = await redis.xadd(POLICY_KEYS.AUDIT_STREAM, '*', ...fields);
      return { ok: true, streamId };
    } catch (e) {
      return { ok: false, streamId: null };
    }
  }

  /** Get audit entries (read back with XRANGE). */
  async getAuditEntries(count = 100): Promise<readonly PolicyAuditEntry[]> {
    const redis = this.checkRedis();
    try {
      const range = await redis.call('XRANGE', POLICY_KEYS.AUDIT_STREAM, '-', '+', 'COUNT', String(count));
      if (!Array.isArray(range)) return [];

      const entries: PolicyAuditEntry[] = [];
      for (const [, fields] of range as [string, string[]][]) {
        const obj: Record<string, string> = {};
        for (let i = 0; i < fields.length - 1; i += 2) {
          const k = fields[i];
          const v = fields[i + 1];
          if (k !== undefined && v !== undefined) {
            obj[k] = v;
          }
        }
        entries.push({
          timestamp: Number(obj.timestamp ?? 0),
          toolName: obj.toolName ?? '',
          toolId: Number(obj.toolId ?? 0),
          origin: obj.origin ?? '',
          verdict: (obj.verdict as 'allow' | 'deny') ?? 'deny',
          reason: obj.reason as PolicyAuditEntry['reason'] | undefined,
          capability: obj.capability as PolicyAuditEntry['capability'] | undefined,
          digest: obj.digest ?? '',
          metadata: obj.metadata ? JSON.parse(obj.metadata) : undefined,
        });
      }
      return entries;
    } catch {
      return [];
    }
  }

  /** Get audit stream length. */
  async getAuditStreamLength(): Promise<number> {
    const redis = this.checkRedis();
    try {
      const len = await redis.call('XLEN', POLICY_KEYS.AUDIT_STREAM);
      return typeof len === 'number' ? len : 0;
    } catch {
      return 0;
    }
  }

  // =========================================================================
  // Utility
  // =========================================================================

  /** Check if Redis is connected. */
  async ping(): Promise<boolean> {
    if (!this.redis) return false;
    try {
      const pong = await this.redis.ping();
      return pong === 'PONG';
    } catch {
      return false;
    }
  }
}

/** Create policy Redis operations. */
export function createPolicyRedisOps(
  redis: RedisLike | null,
  config?: {
    defaultCapacity?: number;
    defaultRefillPerMinute?: number;
    defaultTtlSeconds?: number;
    breakerWindowMs?: number;
    breakerThreshold?: number;
    useTimeSeries?: boolean;
  }
): PolicyRedisOps {
  return new PolicyRedisOpsImpl(redis, config);
}

/** No-op Redis ops for when Redis is not available. */
export function createNoopPolicyRedisOps(): PolicyRedisOps {
  return {
    async consumeTokenBucket() {
      return { bucket: '', capacity: 0, remaining: 0, admitted: true, ttlSeconds: null };
    },
    async getTokenBucketState() { return null; },
    async initTokenBucket(origin, capacity) {
      return { bucket: origin, capacity, remaining: capacity, admitted: true, ttlSeconds: 3600 };
    },
    async recordCircuitBreakerError(domain) {
      return { domain, state: 'closed', errorCount: 0, windowMs: 60000, threshold: 10, lastTripAt: null, nextProbeAt: null };
    },
    async getCircuitBreakerState() { return null; },
    async resetCircuitBreaker() {},
    async appendAuditEntry() { return { ok: false, streamId: null }; },
    async getAuditEntries() { return []; },
  };
}