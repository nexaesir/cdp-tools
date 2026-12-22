/**
 * Protocol Store — P1 Implementation: Protocol Diff Gates.
 *
 * Redis persistence for protocol diffs.
 * Namespaces (all under established proto: family):
 *   proto:releases             ZSET  score=ts  member=sha
 *   proto:diff:{prev}:{next}   STREAM  one entry per change
 *   proto:hash:{sha}           STRING  full protocol JSON (for replay)
 *   proto:version:{sha}        HASH  version for a sha
 *
 * Borrowed with attribution from the P1/P0 Implementation design spec (2026-10-22).
 *
 * No new Redis primitives or namespaces introduced.
 */

import type { RedisLike } from '../types.js';
import type { ProtocolDiff } from './diff_protocol.js';

const NS = 'proto';

function releasesKey(): string {
  return `${NS}:releases`;
}
function hashKey(sha: string): string {
  return `${NS}:hash:${sha}`;
}
function versionKey(sha: string): string {
  return `${NS}:version:${sha}`;
}
function diffStreamKey(prevSha: string, nextSha: string): string {
  return `${NS}:diff:${prevSha}:${nextSha}`;
}

export interface ProtocolRelease {
  readonly sha: string;
  readonly ts: number;
  readonly version: string;
}

export interface ProtocolDiffEntry {
  readonly kind: string;
  readonly domain: string;
  readonly name: string;
  readonly note: string;
  readonly prev_sig: string;
  readonly next_sig: string;
  readonly ts: string;
}

// ---------------------------------------------------------------------------
// Release recording
// ---------------------------------------------------------------------------

/**
 * Record a protocol release (baseline or new).
 * Persists the SHA -> version mapping and the full protocol JSON for replay.
 */
export async function recordProtocolRelease(
  redis: RedisLike | null | undefined,
  sha: string,
  version: string,
  rawJson: string,
): Promise<{ ok: boolean; wrote: boolean; persisted: boolean }> {
  if (!redis) return { ok: false, wrote: false, persisted: false };

  const tx: (string | number)[] = [];
  tx.push('score', Date.now(), 'value', sha);
  await redis.call('ZADD', releasesKey(), ...tx);
  await redis.set(hashKey(sha), rawJson);
  await redis.hset(versionKey(sha), 'version', version);

  const persisted = (await redis.get(hashKey(sha))) === rawJson;
  return { ok: true, wrote: true, persisted };
}

// ---------------------------------------------------------------------------
// Diff recording
// ---------------------------------------------------------------------------

/**
 * Record a protocol diff to Redis.
 *
 * Emits one STREAM entry per change (downstream consumers can filter by kind
 * without parsing a JSON array), plus a SUMMARY entry for cheap gate checks.
 */
export async function recordProtocolDiff(
  redis: RedisLike | null | undefined,
  diff: ProtocolDiff,
  prevSha: string,
  nextSha: string,
): Promise<{ ok: boolean; entries: number }> {
  if (!redis) return { ok: false, entries: 0 };

  const streamKey = diffStreamKey(prevSha, nextSha);
  let entries = 0;

  if (diff.changes.length === 0) {
    await redis.xadd(streamKey, '*', 'kind', 'NO_CHANGE', 'prev_version', diff.prev_version, 'next_version', diff.next_version, 'ts', String(diff.ts));
    return { ok: true, entries: 1 };
  }

  for (const change of diff.changes) {
    await redis.xadd(streamKey, '*',
      'kind', change.kind,
      'domain', change.domain,
      'name', change.name ?? '',
      'note', change.note ?? '',
      'prev_sig', change.prev_sig ?? '',
      'next_sig', change.next_sig ?? '',
      'ts', String(diff.ts),
    );
    entries += 1;
  }

  // Summary entry for cheap gate checks
  const countsJson = JSON.stringify(diff.counts);
  await redis.xadd(streamKey, '*', 'kind', 'SUMMARY', 'counts', countsJson, 'prev_version', diff.prev_version, 'next_version', diff.next_version, 'ts', String(diff.ts));
  entries += 1;

  return { ok: true, entries };
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/**
 * Get the most recent protocol release (highest score in proto:releases ZSET).
 */
export async function getLastRelease(
  redis: RedisLike | null | undefined,
): Promise<ProtocolRelease | null> {
  if (!redis) return null;
  const entries = await redis.call('ZRANGE', releasesKey(), '-1', '-1', 'WITHSCORES');
  if (!Array.isArray(entries) || entries.length < 2) return null;
  const sha = String(entries[0]);
  const ts = Number(entries[1]);
  const versionRaw = await redis.hget(versionKey(sha), 'version');
  const version = versionRaw ?? 'unknown';
  return { sha, ts, version };
}

/**
 * Get the full protocol JSON by SHA (for replay / diffing against a prior release).
 */
export async function getProtocolBySha(
  redis: RedisLike | null | undefined,
  sha: string,
): Promise<string | null> {
  if (!redis) return null;
  return redis.get(hashKey(sha));
}

/**
 * Read a protocol diff stream (all entries between prevSha and nextSha).
 */
export async function readProtocolDiff(
  redis: RedisLike | null | undefined,
  prevSha: string,
  nextSha: string,
): Promise<ProtocolDiffEntry[]> {
  if (!redis) return [];
  const streamKey = diffStreamKey(prevSha, nextSha);
  const range = await redis.call('XRANGE', streamKey, '-', '+');
  if (!Array.isArray(range)) return [];
  const out: ProtocolDiffEntry[] = [];
  for (const entry of range as [unknown, unknown[]][]) {
    const fields = entry[1] as unknown[];
    const obj: Record<string, string> = {};
    for (let i = 0; i < fields.length; i += 2) {
      obj[String(fields[i])] = String(fields[i + 1] ?? '');
    }
    out.push({
      kind: obj.kind ?? '',
      domain: obj.domain ?? '',
      name: obj.name ?? '',
      note: obj.note ?? '',
      prev_sig: obj.prev_sig ?? '',
      next_sig: obj.next_sig ?? '',
      ts: obj.ts ?? '',
    });
  }
  return out;
}

/**
 * List diff stream keys ending in a given sha (for finding the most recent diff).
 * Uses ZRANGE on proto:releases to find candidate prev shas, then checks streams.
 */
export async function listDiffStreamsEndingIn(
  redis: RedisLike | null | undefined,
  nextSha: string,
): Promise<string[]> {
  if (!redis) return [];
  // proto:diff streams are keyed {prev}:{next}. We cannot SCAN (not in RedisLike),
  // so we reconstruct candidate keys from recent releases.
  const releases = await redis.call('ZRANGE', releasesKey(), '-5', '-1', 'WITHSCORES');
  if (!Array.isArray(releases)) return [];
  const shas: string[] = [];
  for (let i = 0; i < releases.length; i += 2) shas.push(String(releases[i]));
  const out: string[] = [];
  for (const prevSha of shas) {
    out.push(diffStreamKey(prevSha, nextSha));
  }
  return out;
}
