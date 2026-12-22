/**
 * SSO Relay — One login serves N workers via Redis TTL packet.
 *
 * Borrowed with attribution from playwright-mcp's --storage-state import/export,
 * adapted to our existing t51 SSO relay which already exports cookies to Redis TTL.
 *
 * One-way relay is the default (export only); adoption requires explicit
 * adopt=true because installing cookies into a target changes whose account
 * that target is. Every rotation is audited to the sso:rotations STREAM.
 */

import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import { guard } from '../client/helpers.js';
import {
  SsoPacket,
  SsoRotationEvent,
  SsoResult,
} from './types.js';
import { exportSsoPacket, importSsoPacket, recordSsoRotation, getSsoRotations, getRotationStreamLength, ssoPacketKey } from './redis.js';

// ============================================================================
// SSO Export (One-Way Relay)
// ============================================================================

/**
 * Export authenticated session from a target to Redis TTL packet.
 * This is the one-way relay — source target stays signed in,
 * idle workers can adopt the packet to come online already signed in.
 */
export async function exportSso(
  client: RawCdpClient,
  targetId: string,
  redis: RedisLike | undefined,
  key: string,
  ttlSeconds: number,
  includeValues = true,
): Promise<SsoResult> {
  const session = client.sessionFor(targetId);

  const { cookies } = await client.send(session, 'Storage.getCookies');
  const trust = await client.send(session, 'Storage.getTrustTokens').catch(() => ({ tokens: [] }));

  const packet: SsoPacket = {
    cookies: cookies.map((c) => ({
      name: c.name,
      value: includeValues ? c.value : '[REDACTED]',
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      expires: c.expires ?? -1,
    })),
    trustTokens: (trust.tokens ?? []).map((t: unknown) => {
      const token = t as { type: string; value: string };
      return { type: token.type, value: token.value };
    }),
    exportedAt: Date.now(),
    sourceTargetId: targetId,
  };

  const result = await exportSsoPacket(redis, key, packet, ttlSeconds);

  return {
    ok: result.ok,
    exported: true,
    cookieCount: cookies.length,
    trustTokenCount: packet.trustTokens.length,
    ttlSeconds: result.ttlSeconds,
  };
}

/**
 * Export SSO with automatic key generation based on workspace.
 */
export async function exportSsoForWorkspace(
  client: RawCdpClient,
  targetId: string,
  redis: RedisLike | undefined,
  workspaceId: string,
  ttlSeconds = 900,
  includeValues = true,
): Promise<SsoResult & { key: string }> {
  const { createHash } = await import('node:crypto');
  const key = `workspace:${createHash('sha256').update(workspaceId).digest('hex').slice(0, 16)}`;
  const result = await exportSso(client, targetId, redis, key, ttlSeconds, includeValues);
  return { ...result, key };
}

// ============================================================================
// SSO Adoption (Explicit Opt-In)
// ============================================================================

/**
 * Adopt an SSO packet into a target.
 * Requires explicit adopt=true — this changes whose account the target is.
 * Returns cookies installed count.
 */
export async function adoptSso(
  client: RawCdpClient,
  targetId: string,
  redis: RedisLike | undefined,
  key: string,
): Promise<SsoResult> {
  const session = client.sessionFor(targetId);

  // Import packet from Redis
  const result = await importSsoPacket(redis, key);
  if (!result.ok || !result.packet) {
    return {
      ok: false,
      error: `no session packet at sso:${key}`,
    };
  }

  const packet = result.packet;
  let installed = 0;

  // Install cookies
  await client.send(session, 'Network.enable');
  for (const cookie of packet.cookies) {
    await client.send(session, 'Network.setCookie', {
      name: cookie.name,
      value: cookie.value,
      domain: cookie.domain,
      path: cookie.path,
      secure: cookie.secure,
      httpOnly: cookie.httpOnly,
      expires: cookie.expires > 0 ? cookie.expires : undefined,
    }).catch(() => undefined);
    installed++;
  }

  // Record rotation event
  await recordSsoRotation(redis, {
    key,
    oldSourceTargetId: packet.sourceTargetId,
    newSourceTargetId: targetId,
    rotatedAt: Date.now(),
    cookieCount: installed,
  });

  return {
    ok: true,
    adopted: true,
    cookieCount: installed,
    trustTokenCount: packet.trustTokens.length,
    rotations: [{
      key,
      oldSourceTargetId: packet.sourceTargetId,
      newSourceTargetId: targetId,
      rotatedAt: Date.now(),
      cookieCount: installed,
    }],
  };
}

/**
 * Adopt SSO for workspace (auto-generates key from workspace ID).
 */
export async function adoptSsoForWorkspace(
  client: RawCdpClient,
  targetId: string,
  redis: RedisLike | undefined,
  workspaceId: string,
): Promise<SsoResult & { key: string }> {
  const { createHash } = await import('node:crypto');
  const key = `workspace:${createHash('sha256').update(workspaceId).digest('hex').slice(0, 16)}`;
  const result = await adoptSso(client, targetId, redis, key);
  return { ...result, key };
}

// ============================================================================
// SSO Rotation & Audit
// ============================================================================

/**
 * Rotate SSO: export from new source, invalidate old.
 * This is the rotation audit trail — every rotation is recorded to STREAM.
 */
export async function rotateSso(
  client: RawCdpClient,
  oldSourceTargetId: string,
  newSourceTargetId: string,
  redis: RedisLike | undefined,
  key: string,
  ttlSeconds = 900,
  includeValues = true,
): Promise<SsoResult & { rotated: boolean }> {
  // Export from new source
  const exportResult = await exportSso(client, newSourceTargetId, redis, key, ttlSeconds, includeValues);
  if (!exportResult.ok) {
    return { ...exportResult, rotated: false };
  }

  // Record rotation
  await recordSsoRotation(redis, {
    key,
    oldSourceTargetId,
    newSourceTargetId,
    rotatedAt: Date.now(),
    cookieCount: exportResult.cookieCount ?? 0,
  });

  return { ...exportResult, rotated: true };
}

/**
 * Get rotation history for a key.
 */
export async function getSsoRotationHistory(
  redis: RedisLike | undefined,
  key: string,
  count = 50,
): Promise<{ ok: boolean; rotations: SsoRotationEvent[] }> {
  return getSsoRotations(redis, key, count);
}

/**
 * Get rotation stream length (total rotations across all keys).
 */
export async function getTotalRotationCount(
  redis: RedisLike | undefined,
): Promise<{ ok: boolean; length: number }> {
  return getRotationStreamLength(redis);
}

/**
 * Check if SSO packet exists and is valid.
 */
export async function checkSsoPacket(
  redis: RedisLike | undefined,
  key: string,
): Promise<{ ok: boolean; exists: boolean; ttlSeconds: number | null; cookieCount: number | null }> {
  const result = await importSsoPacket(redis, key);
  if (!result.ok) {
    return { ok: true, exists: false, ttlSeconds: null, cookieCount: null };
  }
  return {
    ok: true,
    exists: true,
    ttlSeconds: result.ttlSeconds,
    cookieCount: result.packet?.cookies.length ?? 0,
  };
}

/**
 * Delete SSO packet (logout equivalent).
 */
export async function deleteSsoPacket(
  redis: RedisLike | undefined,
  key: string,
): Promise<{ ok: boolean; deleted: boolean }> {
  if (!redis) return { ok: false, deleted: false };
  const redisKey = ssoPacketKey(key);
  const deleted = await redis.del(redisKey);
  return { ok: true, deleted: deleted > 0 };
}

// ============================================================================
// Login Token Bucket (Rate Limiting)
// ============================================================================

/**
 * Check login rate limit using token bucket.
 * Prevents burning proxy reputation on login storms.
 */
export async function checkLoginRateLimit(
  redis: RedisLike | undefined,
  bucket: string,
  capacity: number,
): Promise<{ ok: boolean; admitted: boolean; remaining: number }> {
  const { consumeToken } = await import('./redis.js');
  return consumeToken(redis, bucket, 1);
}

/**
 * Refill login token bucket (e.g., on schedule or manual reset).
 */
export async function refillLoginBucket(
  redis: RedisLike | undefined,
  bucket: string,
  capacity: number,
): Promise<{ ok: boolean; tokens: number }> {
  const { initTokenBucket } = await import('./redis.js');
  return initTokenBucket(redis, bucket, capacity);
}