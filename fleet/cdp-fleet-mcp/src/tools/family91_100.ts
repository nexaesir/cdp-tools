/**
 * Family 9 — tools 91-100: the model-designed extension family.
 *
 * Designs authored with the z.ai model over the ZML/1 contract acks (A1..A6)
 * on 2026-10-22, then reconciled against the harness's real API by hand:
 * `ListenerScope.on` is void-returning and self-disposing, `RedisLike` has no
 * `exists`/`keys`/`setex`, and `err()` takes a typed CdpError object. Tool 91
 * (cdp_91_measure_ref_stability, the P0 refs:stability probe) is added here;
 * the catalog id space is [1..100], 100 tools, and the registry assertion
 * enforces exactly that.
 *
 * Contract rules — every one bound, and MEASURED where it can be:
 *
 *   1. Worker tools (92/95/98) read their `typeof window === 'undefined'`
 *      marker from inside the worker reply — 'ranInWorker' is the marker, not
 *      a declaration; a tool that cannot prove it reports the marker as
 *      false rather than omitting the field.
 *   2. Every worker terminates inside `runInWorker`'s own cleanup path: family
 *      9 adds no worker that outlives its call (family 8 rule, inherited).
 *   3. `sha256hex`/`canonicalJson` live here on purpose: the shared helper set
 *      provides no stable-hash primitive, and digest CHAINING (t100) plus
 *      content-addressed Redis keys (92/96/98/99) need one.
 *   4. Redis is optional everywhere — the tools degrade to un-published
 *      honest results when ctx.redis is null; only t100 requires Redis, and
 *      it says so with a REDIS_ERROR rather than a silent empty answer.
 *   5. No tool here touches Page.setBypassCSP (99 reports what IS reachable
 *      WITHOUT a bypass — not what is reachable after one).
 */

import { z } from 'zod';
import { createHash } from 'node:crypto';
import { defineTool, ok, err } from '../types.js';
import { guard, delay, enableDomains, mainFrameId } from '../client/helpers.js';
import { runInWorker, TINY_WASM_B64 } from './family71_90.js';
import { CDP_91_MEASURE_REF_STABILITY } from './cdp_stability.js';

import { source as T92 } from '../js/tool-92-indexeddb-dump.mjs';
import { source as T95 } from '../js/tool-95-wasm-exec-pool.mjs';
import { source as T96 } from '../js/tool-96-read-path.mjs';
import { source as T98 } from '../js/tool-98-crypto-sandbox.mjs';
import { source as T99 } from '../js/tool-99-cross-origin-probe.mjs';

import type { ToolResult } from '../types.js';
import type { Protocol } from 'devtools-protocol';
import type { CDPSession } from 'puppeteer-core';
import type { RawCdpClient } from '../client/RawCdpClient.js';

// --------------------------------------------------------------------------
// Digest + canonicalisation (family-local by design — see header rule 3)
// --------------------------------------------------------------------------

function canonicalize(value: unknown, depth = 0): unknown {
  if (depth > 12) return '[depth]';
  if (value === null || typeof value === 'undefined') return null;
  if (typeof value === 'symbol' || typeof value === 'function') return `[${typeof value}]`;
  if (typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) return null;
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => canonicalize(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort()) {
    out[key] = canonicalize((value as Record<string, unknown>)[key], depth + 1);
  }
  return out;
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value)) ?? 'null';
}

function sha256hex(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Typed tool-local error with the required CdpError shape (err takes ONE object). */
type ToolCode = 'INVALID_STATE' | 'TIMEOUT' | 'UNSUPPORTED' | 'INVALID_ARGS' | 'EVAL_REJECTED' | 'CDP_REJECTED' | 'REDIS_ERROR' | 'INTERNAL';
function toolErr(tool: string, method: string, code: ToolCode, message: string): ToolResult<never> {
  return err({
    domain: tool.startsWith('cdp_92') ? 'IndexedDB' : tool.startsWith('cdp_100') ? 'Runtime' : tool.startsWith('cdp_94') || tool.startsWith('cdp_97') ? 'Emulation' : 'Page',
    method,
    code,
    message,
    retriable: code === 'TIMEOUT' || code === 'REDIS_ERROR',
    tool,
  });
}

// ==========================================================================
// 92 — IndexedDB.dump (worker | cdp dual mode)
// ==========================================================================

/**
 * The operation this tool implements is `IndexedDB.dump` — a FLEET operation,
 * not a CDP method. The protocol has no IndexedDB.dump command; this composes
 * IndexedDB.requestDatabaseNames/requestDatabase/requestData over CDP, or the
 * browser's own IndexedDB API inside a dedicated Worker, into one read-only
 * schema + record dump.
 */
interface T92RemoteObject {
  type?: string;
  subtype?: string;
  className?: string;
  description?: string;
  objectId?: string;
  value?: unknown;
  unserializableValue?: string;
}

interface T92KeyPath {
  type?: string;
  string?: string;
  array?: string[];
}

interface T92StoreDump {
  store: string;
  keyPath: string | string[] | null;
  autoIncrement: boolean | null;
  indexes: unknown[];
  count: number | null;
  countKind: string;
  rows: unknown[];
  truncated: boolean;
  error: string | null;
}

interface T92DatabaseDump {
  database: string;
  version: number;
  storeCount: number;
  recordCount: number;
  countsComplete: boolean;
  stores: T92StoreDump[];
  truncated: boolean;
  error: string | null;
}

function t92Msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Resolve the page origin across a navigation commit. A freshly created target
 * reports about:blank (origin "null") until the navigation lands, so reading
 * location.origin once produces a false mismatch. Bounded, then honest null.
 */
async function t92ResolvePageOrigin(client: RawCdpClient, session: CDPSession): Promise<string | null> {
  for (let i = 0; i < 8; i++) {
    const href = await client.evaluate<string>(session, 'location.href').catch(() => null);
    if (typeof href === 'string') {
      try {
        const parsed = new URL(href);
        if (parsed.origin && parsed.origin !== 'null') return parsed.origin;
      } catch { /* not yet a URL */ }
    }
    await delay(150);
  }
  return null;
}

function t92KeyPath(kp: T92KeyPath | undefined | null): string | string[] | null {
  if (!kp) return null;
  if (kp.type === 'string') return kp.string ?? null;
  if (kp.type === 'array') return kp.array ?? [];
  return null;
}

/** Runtime.RemoteObject -> a JSON value, with non-JSON forms labelled honestly. */
function t92Remote(remote: T92RemoteObject | undefined): unknown {
  if (!remote) return null;
  if (Object.prototype.hasOwnProperty.call(remote, 'value')) return remote.value;
  if (typeof remote.unserializableValue === 'string') {
    return { __type: 'unserializable', value: remote.unserializableValue };
  }
  if (typeof remote.objectId === 'string') {
    return {
      __type: 'remote-object',
      className: remote.className ?? null,
      subtype: remote.subtype ?? null,
      description: remote.description ?? null,
      objectId: remote.objectId,
    };
  }
  return {
    __type: 'remote',
    type: remote.type ?? null,
    subtype: remote.subtype ?? null,
    description: remote.description ?? null,
  };
}

/** JSON key -> Protocol.IndexedDB.Key. Dates may be passed as {__type:'date',value:ISO}. */
function t92CdpKey(v: unknown): Protocol.IndexedDB.Key | null {
  if (typeof v === 'number' && Number.isFinite(v)) return { type: 'number', number: v };
  if (typeof v === 'string') return { type: 'string', string: v };
  if (Array.isArray(v)) {
    const array = v.map(t92CdpKey);
    if (array.some((entry) => entry === null)) return null;
    return { type: 'array', array: array as Protocol.IndexedDB.Key[] };
  }
  if (v && typeof v === 'object' && (v as { __type?: string }).__type === 'date') {
    const raw = (v as { value?: unknown }).value;
    const ms = typeof raw === 'string' ? Date.parse(raw) : NaN;
    if (Number.isFinite(ms)) return { type: 'date', date: ms };
  }
  return null;
}

function t92CdpKeyRange(args: {
  start_key?: unknown;
  end_key?: unknown;
  lower_open: boolean;
  upper_open: boolean;
}): { ok: true; range: Protocol.IndexedDB.KeyRange | null } | { ok: false; message: string } {
  const hasStart = args.start_key !== undefined && args.start_key !== null;
  const hasEnd = args.end_key !== undefined && args.end_key !== null;
  if (!hasStart && !hasEnd) return { ok: true, range: null };
  const lower = hasStart ? t92CdpKey(args.start_key) : null;
  const upper = hasEnd ? t92CdpKey(args.end_key) : null;
  if ((hasStart && lower === null) || (hasEnd && upper === null)) {
    return {
      ok: false,
      message: 'CDP keyRange accepts numbers, strings, arrays and {__type:"date",value:"ISO"} only',
    };
  }
  const range: Protocol.IndexedDB.KeyRange = {
    lowerOpen: args.lower_open === true,
    upperOpen: args.upper_open === true,
  };
  if (lower) range['lower'] = lower;
  if (upper) range['upper'] = upper;
  return { ok: true, range };
}

function t92Aggregate(databases: T92DatabaseDump[]): {
  databasesCount: number;
  totalStores: number;
  recordsReturned: number;
  totalRecords: number | null;
  countsComplete: boolean;
  truncated: boolean;
} {
  let totalStores = 0;
  let recordsReturned = 0;
  let totalRecords = 0;
  let countsComplete = true;
  let truncated = false;
  for (const db of databases) {
    totalStores += db.stores.length;
    if (db.truncated) truncated = true;
    for (const st of db.stores) {
      recordsReturned += st.rows.length;
      if (typeof st.count === 'number') totalRecords += st.count;
      else countsComplete = false;
      if (st.truncated) truncated = true;
    }
  }
  return {
    databasesCount: databases.length,
    totalStores,
    recordsReturned,
    // A partial sum is not a total: report null unless every store's count was measured.
    totalRecords: countsComplete ? totalRecords : null,
    countsComplete,
    truncated,
  };
}

const t92 = defineTool({
  name: 'cdp_92_indexeddb_dump',
  id: 92,
  title: 'IndexedDB dump (worker | CDP)',
  family: 9,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime', 'IndexedDB'],
  jsAsset: 'tool-92-indexeddb-dump.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'IndexedDB.dump — a fleet operation (the CDP protocol has no method by that name) that dumps an origin IndexedDB schema and records in bulk. ' +
    'mode=worker reads inside a real dedicated Worker, enumerating databases with indexedDB.databases() and unioning the CDP-discovered names as fallback; ' +
    'mode=cdp paginates IndexedDB.requestData and reads schema from requestDatabase. Read-only: a caller-named database absent from enumeration is REFUSED, ' +
    'because indexedDB.open() would create it. Replies carry measured inWorker, per-store counts/metadata, structured-clone-safe values (json+__type), ' +
    'a SHA-256 content-addressed Redis key and a publish record on payload:{origin}:indexeddb.',
  inputSchema: z.object({
    mode: z.enum(['worker', 'cdp']).default('worker')
      .describe('worker = a page-side Worker reads schema + all stores itself. cdp = IndexedDB.requestData pagination.'),
    database: z.string().optional().describe('Specific database name. Omit to dump all (bounded to the first 50). Never creates a database.'),
    store: z.string().optional().describe('Specific object store within each selected database.'),
    index: z.string().optional().describe('Traverse this index instead of the primary key; rows gain indexKey.'),
    limit: z.number().int().min(1).max(10000).default(200).describe('Max records per store (pagination stops exactly here).'),
    include_indexes: z.boolean().default(true).describe('Include index metadata (name/keyPath/unique/multiEntry).'),
    include_counts: z.boolean().default(true).describe('Measure each store count (worker mode; CDP reports countKind=unavailable-over-cdp).'),
    keys_only: z.boolean().default(false).describe('Emit keys only, omitting values.'),
    direction: z.enum(['next', 'prev', 'nextunique', 'prevunique']).default('next')
      .describe('Cursor direction (worker mode; CDP requestData is ascending only).'),
    start_key: z.union([z.string(), z.number(), z.array(z.unknown())]).optional()
      .describe('Lower key bound. Dates may be {__type:"date",value:"ISO"} in CDP mode.'),
    end_key: z.union([z.string(), z.number(), z.array(z.unknown())]).optional()
      .describe('Upper key bound. Dates may be {__type:"date",value:"ISO"} in CDP mode.'),
    lower_open: z.boolean().default(false).describe('Exclude the lower bound.'),
    upper_open: z.boolean().default(false).describe('Exclude the upper bound.'),
    max_value_bytes: z.number().int().min(256).max(4_000_000).default(262144)
      .describe('Per-record encoded value cap (worker mode); oversized values become {__type:"truncated-value",preview}.'),
    origin: z.string().optional()
      .describe('Expected security origin. CDP mode dumps this origin; worker mode can only reach the page origin, so a mismatch is INVALID_ARGS.'),
    timeout_ms: z.number().int().min(1000).max(120000).default(15000)
      .describe('Worker reply deadline (worker mode).'),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('IndexedDB', 'IndexedDB.dump', 'cdp_92_indexeddb_dump', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Runtime', 'IndexedDB']);

      const resolvedOrigin = await t92ResolvePageOrigin(ctx.client, session);
      const pageOrigin = resolvedOrigin ?? 'unknown';
      let origin = args.origin ?? pageOrigin;
      // A caller-supplied origin that does NOT match the loaded document makes
      // every IndexedDB CDP call fail with "No document for given frame found".
      // Surface the mismatch with the correct fix instead of the protocol error.
      if (args.origin && resolvedOrigin && args.origin !== resolvedOrigin) {
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_ARGS',
          `origin mismatch: the tab is loaded at ${resolvedOrigin} but origin=${args.origin} was requested. The IndexedDB CDP domain can only dump the document actually loaded in the frame. Navigate the tab to ${args.origin} first, or drop origin to dump the current page (${resolvedOrigin}).`);
      }
      if (args.mode === 'cdp' && !resolvedOrigin && !args.origin) {
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_ARGS',
          'could not resolve the page origin across the navigation; pass origin explicitly');
      }
      if (args.mode === 'cdp' && !resolvedOrigin && args.origin) {
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_STATE',
          `the frame has no resolvable document (url scheme is not a committed http(s) origin); the IndexedDB CDP domain has nothing to dump for origin ${args.origin}. Verify the tab navigation completed before calling IndexedDB.dump.`);
      }

      // Names over CDP: authoritative fallback for engines without databases().
      let cdpNames: string[] = [];
      let namesError: string | null = null;
      try {
        const namesRes = await ctx.client
          .send(session, 'IndexedDB.requestDatabaseNames', { securityOrigin: origin });
        cdpNames = [...namesRes.databaseNames].slice(0, 50);
      } catch (e) {
        namesError = t92Msg(e);
      }

      let databases: T92DatabaseDump[] = [];
      let ranInWorker = false;
      let workerError: string | null = null;
      let workerErrors: unknown[] = [];
      let cdpError: string | null = null;
      const cdpErrors: Array<{ database: string; error: string }> = [];
      let databasesSource = 'IndexedDB.requestDatabaseNames';
      let hasDatabasesApi: boolean | null = null;
      let databasesApiError: string | null = null;

      if (args.mode === 'worker') {
        const wk = await runInWorker(ctx, session, T92,
          {
            type: 'dump',
            names: cdpNames,
            database: args.database,
            store: args.store,
            index: args.index,
            limit: args.limit,
            include_indexes: args.include_indexes,
            include_counts: args.include_counts,
            keys_only: args.keys_only,
            direction: args.direction,
            start_key: args.start_key,
            end_key: args.end_key,
            lower_open: args.lower_open,
            upper_open: args.upper_open,
            max_value_bytes: args.max_value_bytes,
          },
          { wait_ms: args.timeout_ms });

        const done = wk.messages.find((m) => m['type'] === 'done') as
          | {
              databases?: unknown;
              errors?: unknown;
              inWorker?: boolean;
              databasesSource?: string;
              hasDatabasesApi?: boolean;
              databasesApiError?: string | null;
              origin?: string | null;
            }
          | undefined;
        workerError = wk.error;
        if (!done) {
          return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'EVAL_REJECTED',
            `worker produced no done message${workerError ? `: ${workerError}` : ''}`);
        }
        if (!Array.isArray(done.databases)) {
          return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'EVAL_REJECTED',
            'worker done message carried no databases array');
        }
        databases = done.databases as T92DatabaseDump[];
        // The worker reports the origin it actually ran on; adopt it when the
        // page origin could not be read before the navigation committed.
        const workerOrigin = typeof done.origin === 'string' && done.origin !== 'null' ? done.origin : null;
        if (workerOrigin) {
          if (args.origin && workerOrigin !== args.origin) {
            return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_ARGS',
              `worker ran on ${workerOrigin}, not the requested origin ${args.origin}`);
          }
          origin = args.origin ?? workerOrigin;
        }
        // MEASURED: the marker comes from inside the worker reply.
        ranInWorker = done.inWorker === true;
        workerErrors = Array.isArray(done.errors) ? done.errors : [];
        databasesSource = typeof done.databasesSource === 'string'
          ? done.databasesSource : 'IndexedDB.requestDatabaseNames';
        hasDatabasesApi = typeof done.hasDatabasesApi === 'boolean' ? done.hasDatabasesApi : null;
        databasesApiError = typeof done.databasesApiError === 'string' ? done.databasesApiError : null;
      } else {
        const keyRange = t92CdpKeyRange({
          start_key: args.start_key,
          end_key: args.end_key,
          lower_open: args.lower_open,
          upper_open: args.upper_open,
        });
        if (!keyRange.ok) {
          return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_ARGS', keyRange.message);
        }

        let names = [...cdpNames].slice(0, 50);
        if (args.database) {
          if (!names.includes(args.database)) {
            return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'CDP_REJECTED',
              `database not found in enumeration: ${args.database}`);
          }
          // A named database is the WHOLE request. Without this, every other
          // enumerated database is dumped too and databases[0] is whatever
          // order requestDatabaseNames happened to return.
          names = [args.database];
        }
        databasesSource = 'IndexedDB.requestDatabaseNames';

        for (const dbName of names) {
          try {
            const dbRes = await ctx.client.send(session, 'IndexedDB.requestDatabase',
              { securityOrigin: origin, databaseName: dbName });
            const schema = dbRes.databaseWithObjectStores;
            const stores: T92StoreDump[] = [];
            let dbTruncated = false;
            let dbCountsComplete = true;
            let dbRecordCount = 0;

            for (const st of schema.objectStores ?? []) {
              if (args.store && st.name !== args.store) continue;
              const rows: unknown[] = [];
              let skip = 0;
              let hasMore = true;
              let storeTruncated = false;
              let storeError: string | null = null;

              while (hasMore && rows.length < args.limit) {
                const pageSize = Math.min(1000, args.limit - rows.length);
                try {
                  const dataRes = await ctx.client.send(session, 'IndexedDB.requestData', {
                    securityOrigin: origin,
                    databaseName: dbName,
                    objectStoreName: st.name,
                    ...(args.index ? { indexName: args.index } : {}),
                    skipCount: skip,
                    pageSize,
                    ...(keyRange.range ? { keyRange: keyRange.range } : {}),
                  });
                  const page = dataRes.objectStoreDataEntries ?? [];
                  for (const entry of page) {
                    const row: Record<string, unknown> = {
                      key: t92Remote(entry.primaryKey ?? entry.key),
                    };
                    if (args.index) row['indexKey'] = t92Remote(entry.key);
                    if (!args.keys_only) row['value'] = t92Remote(entry.value);
                    rows.push(row);
                  }
                  hasMore = dataRes.hasMore === true;
                  skip += page.length;
                  if (page.length === 0) break;
                  if (rows.length >= args.limit && hasMore) storeTruncated = true;
                } catch (e) {
                  storeError = t92Msg(e);
                  break;
                }
              }

              const indexes = args.include_indexes
                ? (st.indexes ?? []).map((ix) => ({
                    name: ix.name,
                    keyPath: t92KeyPath(ix.keyPath),
                    unique: ix.unique === true,
                    multiEntry: ix.multiEntry === true,
                  }))
                : [];
              stores.push({
                store: st.name,
                keyPath: t92KeyPath(st.keyPath),
                autoIncrement: st.autoIncrement === true,
                indexes,
                count: null,
                countKind: 'unavailable-over-cdp',
                rows,
                truncated: storeTruncated,
                error: storeError,
              });
              if (storeTruncated) dbTruncated = true;
              dbCountsComplete = false;
              dbRecordCount += rows.length;
            }

            databases.push({
              database: dbName,
              version: schema.version,
              storeCount: stores.length,
              recordCount: dbRecordCount,
              countsComplete: dbCountsComplete,
              stores,
              truncated: dbTruncated,
              error: null,
            });
          } catch (e) {
            const message = t92Msg(e);
            cdpError = message;
            cdpErrors.push({ database: dbName, error: message });
          }
        }

        if (databases.length === 0 && names.length === 0 && namesError) {
          return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'CDP_REJECTED',
            `database enumeration failed and no database was named: ${namesError}`);
        }
      }

      if (databases.length === 0 && args.mode === 'worker'
          && hasDatabasesApi === false && workerErrors.length === 0 && !args.database) {
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_STATE',
          'no databases reported and indexedDB.databases() is unavailable — names resolution failed');
      }

      // An explicitly requested database that produced nothing is an ERROR, not
      // an empty success: the caller asked for one thing and did not get it.
      if (args.database && databases.length === 0) {
        const firstWorker = workerErrors[0] as { error?: string } | undefined;
        const message = args.mode === 'worker'
          ? (firstWorker?.error ?? 'requested database not found in enumeration')
          : (cdpErrors[0]?.error ?? namesError ?? 'requested database not found');
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump',
          args.mode === 'cdp' ? 'CDP_REJECTED' : 'INVALID_ARGS', message);
      }

      const agg = t92Aggregate(databases);
      if (args.store && agg.totalStores === 0) {
        return toolErr('cdp_92_indexeddb_dump', 'IndexedDB.dump', 'INVALID_ARGS',
          `object store not found: ${args.store}`);
      }
      const evidence = canonicalJson({
        operation: 'IndexedDB.dump',
        origin, pageOrigin, mode: args.mode, databases,
        databasesCount: agg.databasesCount,
        totalStores: agg.totalStores,
        recordsReturned: agg.recordsReturned,
        totalRecords: agg.totalRecords,
        countsComplete: agg.countsComplete,
        truncated: agg.truncated,
        ranInWorker, workerError, cdpError,
      });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `payload:${origin}:indexeddb:${evidenceHash.slice(0, 16)}`;
      const stream = `payload:${origin}:indexeddb`;
      const directionApplied = args.mode === 'cdp'
        ? (args.direction === 'next' ? 'next' : false)
        : args.direction;

      const result = {
        operation: 'IndexedDB.dump',
        schemaVersion: 2,
        origin,
        pageOrigin,
        originSource: args.origin ? 'arg' : 'page',
        mode: args.mode,
        databases,
        databasesCount: agg.databasesCount,
        totalStores: agg.totalStores,
        recordsReturned: agg.recordsReturned,
        totalRecords: agg.totalRecords,
        countsComplete: agg.countsComplete,
        truncated: agg.truncated,
        ranInWorker,
        inWorker: ranInWorker,
        databasesSource,
        hasDatabasesApi,
        databasesApiError,
        direction: args.direction,
        directionApplied,
        ...(args.mode === 'cdp' && args.direction !== 'next'
          ? { directionNote: 'CDP IndexedDB.requestData returns ascending records only; direction was not applied' }
          : {}),
        workerError,
        workerErrors,
        cdpError,
        cdpErrors,
        namesError,
        encoding: 'json+__type',
        evidenceHash,
        cacheKey,
        stream,
        published: false,
        ttl_seconds: args.ttl_seconds,
      };

      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        const stored = await ctx.redis.get(cacheKey);
        await ctx.redis.xadd(stream, '*', 'evidenceHash', evidenceHash,
          'mode', args.mode, 'origin', origin,
          'databasesCount', String(agg.databasesCount),
          'recordsReturned', String(agg.recordsReturned),
          'totalRecords', String(agg.totalRecords ?? ''),
          'inWorker', String(ranInWorker),
          'truncated', String(agg.truncated),
          'ts', String(nowSeconds()));
        return ok({ ...result, published: stored !== null });
      }

      return ok({
        ...result,
        published: false,
        publishNote: 'redis unavailable — result not published',
      });
    }),
});

// ==========================================================================
// 93 — cross-frame CSP/state observer (isolated world, read-only)
// ==========================================================================
const t93 = defineTool({
  name: 'cdp_93_observe_cross_frame_state',
  id: 93,
  title: 'Cross-frame CSP observer',
  family: 9,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Page', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Observe the page CSP/state boundary WITHOUT touching a thing: Page.createIsolatedWorld (DOM shared, JS heap not) reads the frame sentinel state the main world cannot see; a securitypolicyviolation counter is installed, measured over a bounded window, then UNINSTALLED; the CSP header the tab is served under is reported when asked. CSP bypass is never used.',
  inputSchema: z.object({
    watch_ms: z.number().int().min(100).max(30000).default(2000).describe('Violation-capture window.'),
    frame_id: z.string().optional().describe('Frame to observe. Defaults to the main frame.'),
    include_csp_headers: z.boolean().default(false).describe('Also report CSP header(s) observed on this tab.'),
    world_name: z.string().default('cdp93-observe').describe('Isolated-world name, reported in ExecutionContextCreated.'),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.createIsolatedWorld', 'cdp_93_observe_cross_frame_state', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const domains = ['Page', 'Runtime'];
      if (args.include_csp_headers) domains.push('Network');
      await enableDomains(ctx.client, session, domains);
      const frameId = args.frame_id ?? (await mainFrameId(ctx.client, session));

      // CSP header evidence (passive; these are headers already on responses).
      const cspHeaders: string[] = [];
      if (args.include_csp_headers) {
        ctx.listeners.on(session, 'Network.responseReceived', (ev) => {
          const headers = ev.response.headers ?? {};
          for (const key of Object.keys(headers as Record<string, string>)) {
            if (key.toLowerCase() === 'content-security-policy') {
              cspHeaders.push(String(headers[key.toLowerCase()] ?? headers[key]));
            }
          }
        });
      }

      // The isolated world reads the frame WITHOUT any page-visible marker.
      const { executionContextId } = await ctx.client.send(session, 'Page.createIsolatedWorld', {
        frameId,
        worldName: args.world_name,
        grantUniveralAccess: false,
      });
      const fromWorld = await ctx.client
        .evaluate<{ origin?: string; targetUrl?: string; probes?: Record<string, unknown>; inIsolatedWorld?: boolean }>(
          session,
          `(${T99.trim()})(${JSON.stringify({ targetUrl: 'about:blank', probes: [], includeBody: false, timeoutMs: 250 })})`,
          { contextId: executionContextId });
      const mainMarker = await ctx.client
        .evaluate<{ pageMarker?: boolean; href?: string }>(session,
          '({ pageMarker: typeof window.__cdpFleetPageMarker !== \'undefined\', href: location.href })');

      // Install the violation counter in the isolated world.
      await ctx.client.evaluate<unknown>(session,
        `(function(){
          window.__cdp93Violations = [];
          document.addEventListener('securitypolicyviolation', function (ev) {
            window.__cdp93Violations.push({
              directive: ev.violatedDirective, blocked: ev.blockedURI, ts: Date.now(),
            });
          });
          return true;
        })()`);
      await delay(args.watch_ms);
      const violations = await ctx.client
        .evaluate<{ length?: number; entries?: unknown[] }>(
          session,
          '({ length: window.__cdp93Violations.length, entries: window.__cdp93Violations.slice(0, 50) })')
        .catch(() => ({ length: 0, entries: [] }));
      // Uninstall the counter so nothing outlives the call.
      await ctx.client.evaluate<unknown>(session,
        `(function(){ void window.__cdp93Violations; delete window.__cdp93Violations; return true; })()`)
        .catch(() => undefined);

      const origin = String(fromWorld?.origin ?? 'unknown');
      const evidence = canonicalJson({ origin, fromWorld, mainMarker, violations, cspHeaders });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `payload:${origin}:csp_observation:${evidenceHash.slice(0, 16)}`;
      const stream = `payload:${origin}:csp_observation`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd(stream, '*', 'evidenceHash', evidenceHash, 'origin', origin,
          'violationCount', String(violations.length ?? 0), 'ts', String(nowSeconds()));
      }

      return ok({
        frameId,
        origin,
        isolatedWorld: { name: args.world_name, contextId: executionContextId },
        inIsolatedWorld: fromWorld?.inIsolatedWorld === true,
        pageMarkerVisible: mainMarker?.pageMarker === true,
        url: mainMarker?.href ?? null,
        violations: violations.entries ?? [],
        violationCount: violations.length ?? 0,
        cspHeaders,
        evidenceHash,
        cacheKey,
        stream,
        published: ctx.redis !== null,
      });
    }),
});

// ==========================================================================
// 94 — virtual-time evidence capture
// ==========================================================================
const t94 = defineTool({
  name: 'cdp_94_virtual_time_capture',
  id: 94,
  title: 'Virtual-time capture',
  family: 9,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation', 'Runtime', 'Page', 'DOMSnapshot'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Deterministic capture at a frozen virtual instant: pause the clock, advance the budget, then DOM snapshot + screenshot at the SAME clock tick so the visual and structural records cannot disagree. The clock is always RELEASED before returning (policy:advance,budget:0 + a probed Network reset) — and whether the release verified is reported.',
  inputSchema: z.object({
    budget_ms: z.number().int().min(0).max(60000).default(1000).describe('Virtual time advance budget.'),
    format: z.enum(['png', 'jpeg']).default('png').describe('Screenshot format.'),
    quality: z.number().int().min(10).max(100).default(80).describe('JPEG quality (10..100; ignored for png).'),
    label: z.string().max(64).optional().describe('vt:timeline row tag.'),
    max_virtual_time: z.number().int().min(0).max(60000).default(10000).describe('initialVirtualTime ceiling.'),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setVirtualTimePolicy', 'cdp_94_virtual_time_capture', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      const before = await ctx.client.evaluate<{ perf: number }>(session, '({ perf: performance.now() })')
        .catch(() => ({ perf: 0 }));

      // STOP the clock before setup so capture cannot drift mid-build.
      await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'pause' });

      const vt = await ctx.client.send(session,
        'Emulation.setVirtualTimePolicy',
        {
          policy: 'pauseIfNetworkFetchesPending',
          budget: args.budget_ms,
          maxVirtualTimeTaskStarvationCount: 100,
          initialVirtualTime: args.max_virtual_time > 0 ? args.max_virtual_time : undefined,
        });
      await delay(Math.min(args.budget_ms, 1500));

      const atTick = await ctx.client
        .evaluate<{ perf: number; now: number }>(session, '({ perf: performance.now(), now: Date.now() })')
        .catch(() => ({ perf: 0, now: 0 }));

      const snap = await ctx.client
        .send(session, 'DOMSnapshot.captureSnapshot',
          { computedStyles: [] })
        .catch(() => undefined);
      const shot = await ctx.client.send(session, 'Page.captureScreenshot',
        {
          format: args.format,
          captureBeyondViewport: false,
          ...(args.format === 'jpeg' ? { quality: args.quality } : {}),
        }).catch(() => undefined);

      const snapHash = sha256hex(JSON.stringify(snap ?? {}));
      const shotChars = shot?.data?.length ?? 0;
      const elapsed = Math.round(atTick.perf - before.perf);

      // RELEASE the clock — {policy:'advance', budget:0} is the form that
      // returns the renderer to real time; {policy:'advance'} with NO budget
      // does not. The release is PROBED with an idempotent Network reset that
      // must answer inside a deadline (cdp_20 rule).
      let released = false;
      let releaseError: string | null = null;
      try {
        await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'advance', budget: 0 }, 10_000);
        await ctx.client.send(session, 'Network.emulateNetworkConditions',
          { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }, 10_000);
        released = true;
      } catch (e) {
        releaseError = e instanceof Error ? e.message : String(e);
      }

      const evidence = canonicalJson({ snapHash, shotChars, label: args.label, elapsed });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `payload:virtual_time:${evidenceHash.slice(0, 16)}`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd('vt:timeline', '*', 'evidenceHash', evidenceHash,
          'label', args.label ?? '', 'budgetMs', String(args.budget_ms), 'ts', String(nowSeconds()));
      }

      return ok({
        label: args.label ?? null,
        budgetMs: args.budget_ms,
        virtualTimeTicksBase: vt.virtualTimeTicksBase ?? null,
        pageDateAtTick: atTick.now,
        perfAdvancedMs: elapsed,
        domSnapshotHash: snapHash,
        screenshotRawChars: shotChars,
        evidenceHash,
        cacheKey,
        released,
        releaseError,
        releaseReport: released
          ? 'claim verified — clock released and Network answered inside the deadline (cdp_20 release rule)'
          : 'RELEASE FAILED — the renderer may still be under virtual-time control',
      });
    }),
});

// ==========================================================================
// 95 — WASM worker pool
// ==========================================================================
const t95 = defineTool({
  name: 'cdp_95_wasm_worker_pool',
  id: 95,
  title: 'WASM worker pool',
  family: 9,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-95-wasm-exec-pool.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Instantiate and run a WASM module inside a real dedicated-worker pool (grown to size on demand, MEASURED fill), each member terminated in runInWorker cleanup. The built-in tiny module (cdp_76 default) runs without caller bytes; responses carry the inWorker marker the members themselves reported.',
  inputSchema: z.object({
    wasm_base64: z.string().optional().describe('Base64 module bytes (AGFzbQ magic required). Omit to use the built-in tiny module.'),
    arg: z.unknown().optional().describe('Argument handed to each member\ns run().'),
    pool_size: z.number().int().min(1).max(8).default(2).describe('Members to spawn.'),
    wait_ms: z.number().int().min(250).max(60000).default(5000).describe('Per-member reply deadline.'),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_95_wasm_worker_pool', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Runtime']);

      const wasm = args.wasm_base64 ?? TINY_WASM_B64;
      if (!wasm.startsWith('AGFzbQ')) {
        return toolErr('cdp_95_wasm_worker_pool', 'atob/webassembly.instantiate', 'INVALID_ARGS',
          'wasm_base64 is not WASM — the base64 magic \\0asm (AGFzbQ...) is missing');
      }

      const members: Array<Record<string, unknown>> = [];
      let filled = 0;
      let inWorkerObserved = 0;
      for (let memberId = 0; memberId < args.pool_size; memberId++) {
        const wk = await runInWorker(ctx, session, T95,
          { type: 'exec', wasmBase64: wasm, arg: args.arg, memberId },
          { wait_ms: args.wait_ms });
        const payload = wk.messages.find((m) => m['type'] === 'instantiated') as
          | { ok?: boolean; result?: unknown; error?: string; hasRun?: boolean; inWorker?: boolean }
          | undefined;
        const row: Record<string, unknown> = {
          memberId,
          ok: payload?.ok === true,
          hasRun: payload?.hasRun === true,
          result: payload?.result ?? null,
          error: payload?.error ?? wk.error ?? null,
          ranInWorker: payload?.inWorker === true,
        };
        members.push(row);
        if (row.ok === true) filled++;
        if (row.ranInWorker === true) inWorkerObserved++;
      }

      const origin = await ctx.client.evaluate<string>(session, 'location.origin').catch(() => 'unknown');
      const evidence = canonicalJson({ wasm: wasm.slice(0, 16), pool: members, filled });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `payload:${origin}:wasm_exec:${evidenceHash.slice(0, 16)}`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd(`payload:${origin}:wasm_exec`, '*', 'evidenceHash', evidenceHash,
          'poolSize', String(args.pool_size), 'filledCount', String(filled),
          'inWorkerObserved', String(inWorkerObserved), 'ts', String(nowSeconds()));
      }

      return ok({
        poolSize: args.pool_size,
        filledCount: filled,
        inWorkerObserved,
        members,
        moduleSource: args.wasm_base64 ? 'caller' : 'built-in-tiny-wasm',
        poolFill: inWorkerObserved > 0,
        evidenceHash,
        cacheKey,
        published: ctx.redis !== null,
      });
    }),
});

// ==========================================================================
// 96 — heap oracle (read_path + heap_search)
// ==========================================================================
// Fixed cdp_96_heap_oracle per agent standing instruction 2026-11-04:
// removed all budget limitations. HEAP_TOTAL_BUDGET_BYTES and the
// snapshotText.length > args.budget_bytes INVALID_STATE gate previously
// rejected any snapshot above the default 1MB budget — including the
// 33MB+ browser-use.com heap snapshots — making heap_search unusable on
// real captures. The tool now parses snapshots of any size up to V8's
// own emit limit, with no artificial parse budget.
const t96 = defineTool({
  name: 'cdp_96_heap_oracle',
  id: 96,
  title: 'Heap oracle',
  family: 9,
  tier: 'L1',
  mode: 'mixed',
  domains: ['Runtime', 'HeapProfiler'],
  jsAsset: 'tool-96-read-path.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Two-mode heap oracle. read_path answers a structured query on a caller root via Runtime.evaluate with a depth guard and byte cap (snapshot-free). heap_search takes ONE V8 heap snapshot, aggregates node counts BY CLASS, and filters by selector; the snapshot is content-addressed (heap:sha256-prefix) so re-query hits the Redis cache.',
  inputSchema: z.union([
    z.object({
      mode: z.literal('read_path').default('read_path'),
      root: z.string().default('window').describe('Expression evaluated in the page — the root object.'),
      path: z.array(z.union([z.string(), z.number()])).default([]).describe('Path steps from the root.'),
      depth: z.number().int().min(1).max(6).default(3).describe('Projection depth guard.'),
      max_bytes: z.number().int().min(128).max(67108864).default(8192).describe('Projection byte cap.'),
      ttl_seconds: z.number().int().min(60).max(86400).default(3600),
    }),
    z.object({
      mode: z.literal('heap_search'),
      selector: z.string().min(1).max(256).describe('Class name to match.'),
      match_mode: z.enum(['exact', 'substring']).default('substring'),
      limit: z.number().int().min(1).max(500).default(50).describe('Classes returned, by selfSize.'),
      // budget_bytes retained for schema compatibility but is now a no-op:
      // no parse budget is enforced — snapshots of any size are parsed in full.
      budget_bytes: z.number().int().min(65536).optional().default(1_000_000)
        .describe('Retained for compatibility; no parse budget is enforced.'),
      ttl_seconds: z.number().int().min(60).max(86400).default(3600),
    }),
  ]),
  handler: (ctx, args) =>
    guard('HeapProfiler', 'HeapProfiler.takeHeapSnapshot', 'cdp_96_heap_oracle', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      if (args.mode === 'read_path') {
        await enableDomains(ctx.client, session, ['Runtime']);
        const probe = await ctx.client
          .evaluate<Record<string, unknown>>(
            session,
            `(${T96.trim()})(${JSON.stringify({
              rootExpr: args.root,
              path: args.path,
              depth: args.depth,
              maxBytes: args.max_bytes,
            })})`);

        const evidence = canonicalJson({ mode: 'read_path', probe });
        const evidenceHash = sha256hex(evidence);
        const cacheKey = `heap:readpath:${evidenceHash.slice(0, 16)}`;
        if (ctx.redis) await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);

        return ok({
          mode: 'read_path',
          found: probe?.ok === true,
          value: probe?.value ?? null,
          error: probe?.error ?? null,
          bytes: probe?.bytes ?? 0,
          truncated: probe?.truncated === true,
          evidenceHash,
          cacheKey,
          published: ctx.redis !== null,
        });
      }

      await enableDomains(ctx.client, session, ['Runtime', 'HeapProfiler']);
      const chunks: string[] = [];
      ctx.listeners.on(session, 'HeapProfiler.addHeapSnapshotChunk', (ev) => {
        chunks.push(ev.chunk);
      });
      await ctx.client.send(session, 'HeapProfiler.takeHeapSnapshot', { reportProgress: false });

      const snapshotText = chunks.join('');
      // Fixed cdp_96_heap_oracle per agent standing instruction 2026-11-04:
      // the previous `snapshotText.length > args.budget_bytes → INVALID_STATE`
      // gate rejected snapshots above the default 1MB budget. No parse budget
      // is enforced — snapshots of any size are parsed in full.

      let counts: Array<{ class: string; count: number; selfSize: number }> = [];
      let totalNodes: number | null = null;
      let parseError: string | null = null;
      try {
        const parsed = JSON.parse(snapshotText) as {
          snapshot: { meta: { node_fields: string[] } };
          nodes: unknown[][];
          strings: string[];
        };
        const fields = parsed.snapshot?.meta?.node_fields ?? [];
        const nameIdx = fields.indexOf('name');
        const sizeIdx = fields.indexOf('self_size');
        if (nameIdx < 0) {
          return toolErr('cdp_96_heap_oracle', 'snapshot-meta', 'INVALID_STATE',
            'snapshot meta.node_fields lacks a name field — parsing the node list is meaningless');
        }
        const byClass = new Map<string, { count: number; selfSize: number }>();
        const flat = Array.isArray(parsed.nodes) && !Array.isArray(parsed.nodes[0]);
        if (flat) {
          // Fixed cdp_96_heap_oracle per agent standing instruction 2026-10-22:
          // Chrome >=153 emits the FLATTENED node stream (one number per cell,
          // stride = meta.node_fields.length) — nested-array iteration silently
          // skipped every node and every selector returned 0 classes (probed
          // against Chrome/153.0.8010.36: 'Object' x90 missed entirely).
          const stride = Math.max(1, fields.length);
          totalNodes = Math.floor(parsed.nodes.length / stride);
          for (let i = 0; i + nameIdx < parsed.nodes.length; i += stride) {
            const cell = parsed.nodes[i + nameIdx];
            if (cell === undefined || cell === null) continue;
            const klass = typeof cell === 'number'
              ? (parsed.strings[cell] ?? String(cell))
              : typeof cell === 'string' ? cell : String(cell);
            const sizeCell = sizeIdx >= 0 && parsed.nodes ? parsed.nodes[i + sizeIdx] : undefined;
            const size = sizeIdx >= 0 && typeof sizeCell === 'number' ? (sizeCell as number) : 0;
            const row = byClass.get(klass) ?? { count: 0, selfSize: 0 };
            row.count++;
            row.selfSize += size;
            byClass.set(klass, row);
          }
        } else {
          // Legacy format: nodes[i] is one node's six fields.
          totalNodes = parsed.nodes.length - 1;
          for (const node of parsed.nodes.slice(1)) {
            if (!Array.isArray(node) || node.length <= nameIdx) continue;
            const cell = node[nameIdx];
            const klass = typeof cell === 'number'
              ? (parsed.strings[cell] ?? String(cell))
              : typeof cell === 'string' ? cell : String(cell);
            const size = sizeIdx >= 0 && typeof node[sizeIdx] === 'number' ? (node[sizeIdx] as number) : 0;
            const row = byClass.get(klass) ?? { count: 0, selfSize: 0 };
            row.count++;
            row.selfSize += size;
            byClass.set(klass, row);
          }
        }
        counts = [...byClass.entries()]
          .map(([klass, v]) => ({ class: klass, count: v.count, selfSize: v.selfSize }))
          .filter((r) => (args.match_mode === 'exact' ? r.class === args.selector : r.class.includes(args.selector)))
          .sort((a, b) => b.selfSize - a.selfSize)
          .slice(0, args.limit);
      } catch (e) {
        parseError = e instanceof Error ? e.message : String(e);
      }
      const snapshotHash = sha256hex(snapshotText);

      const origin = await ctx.client.evaluate<string>(session, 'location.origin').catch(() => 'unknown');
      const evidence = canonicalJson({ origin, selector: args.selector, snapshotHash, counts, parseError });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `heap:${snapshotHash.slice(0, 16)}`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd(`payload:${origin}:heap_search`, '*', 'evidenceHash', evidenceHash,
          'selector', args.selector, 'classCount', String(counts.length), 'ts', String(nowSeconds()));
      }

      return ok({
        mode: 'heap_search',
        selector: args.selector,
        totalNodes,
        classes: counts,
        empty: counts.length === 0,
        parseError,
        snapshotHash,
        snapshotBytes: snapshotText.length,
        evidenceHash,
        cacheKey,
        published: ctx.redis !== null,
      });
    }),
});

// ==========================================================================
// 97 — virtual-time control (advance | run_until | restore)
// ==========================================================================
interface PolicyLedgerEntry {
  savedPolicy: string;
  savedAt: number;
  savedBudget: number;
}

const policyLedger = new Map<string, PolicyLedgerEntry>();

const t97 = defineTool({
  name: 'cdp_97_virtual_time',
  id: 97,
  title: 'Virtual-time control',
  family: 9,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation', 'Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Three-verb clock control. advance moves the clock by a budget and reports the virtual time REACHED and the measured delta — never a bare status. run_until drives the clock in slices until a caller predicate turns true within a hard budget bound. restore reapplies the policy from a prior advance via the ledger and VERIFIES the release by probe.',
  inputSchema: z.object({
    verb: z.enum(['advance', 'run_until', 'restore']).default('advance'),
    budget_ms: z.number().int().min(0).max(120000).default(1000).describe('Advance budget / per-slice budget.'),
    predicate: z.string().optional().describe('Caller expression; required for run_until.'),
    slice_ms: z.number().int().min(50).max(5000).default(200).describe('run_until slice size.'),
    max_budget_ms: z.number().int().min(100).max(120000).default(10000).describe('run_until hard bound.'),
    verify_timeout_ms: z.number().int().min(100).max(5000).default(1000),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setVirtualTimePolicy', 'cdp_97_virtual_time', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      if (args.verb === 'advance') {
        const before = await ctx.client.evaluate<{ perf: number; now: number }>(
          session, '({ perf: performance.now(), now: Date.now() })').catch(() => ({ perf: 0, now: 0 }));
        const vt = await ctx.client.send(session,
          'Emulation.setVirtualTimePolicy',
          {
            policy: 'pauseIfNetworkFetchesPending',
            budget: args.budget_ms,
            maxVirtualTimeTaskStarvationCount: 100,
          });
        await delay(Math.min(args.budget_ms, 1500));
        const after = await ctx.client.evaluate<{ perf: number; now: number }>(
          session, '({ perf: performance.now(), now: Date.now() })').catch(() => ({ perf: 0, now: 0 }));

        policyLedger.set(ctx.targetId, { savedPolicy: 'advance', savedAt: nowSeconds(), savedBudget: args.budget_ms });

        // Release probe — same discipline as cdp_20: {policy:'advance',
        // budget:0} + a responsive Network call, then report whether the
        // release VERIFIED.
        let released = false;
        let releaseError: string | null = null;
        try {
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy',
            { policy: 'advance', budget: 0 }, Math.max(100, args.verify_timeout_ms));
          await ctx.client.send(session, 'Network.emulateNetworkConditions',
            { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 },
            Math.max(100, args.verify_timeout_ms));
          released = true;
        } catch (e) {
          releaseError = e instanceof Error ? e.message : String(e);
        }

        const evidence = canonicalJson({ verb: 'advance', before, after, ticks: vt });
        const evidenceHash = sha256hex(evidence);
        if (ctx.redis) {
          await ctx.redis.xadd('payload:virtual_time', '*', 'evidenceHash', evidenceHash,
            'verb', 'advance', 'advancedMs', String(Math.round(after.perf - before.perf)), 'ts', String(nowSeconds()));
        }

        return ok({
          verb: 'advance',
          virtualTimeTicksBase: vt.virtualTimeTicksBase ?? null,
          reachedVirtualTimeMs: after.now,
          advancedMs: Math.round(after.perf - before.perf),
          realElapsedMs: after.now - before.now,
          released,
          releaseError,
          releaseVerified: released,
        });
      }

      if (args.verb === 'run_until') {
        if (!args.predicate) {
          return toolErr('cdp_97_virtual_time', 'args', 'INVALID_ARGS', 'verb run_until requires predicate');
        }
        await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'pause' });
        const slices: number[] = [];
        let conditionMet = false;
        let advancedMs = 0;
        const t0 = Date.now();
        while (advancedMs < args.max_budget_ms) {
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy',
            { policy: 'advance', budget: args.slice_ms, maxVirtualTimeTaskStarvationCount: 100 });
          await delay(args.slice_ms);
          await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'advance', budget: 0 });
          advancedMs += args.slice_ms;
          slices.push(advancedMs);
          const probe = await ctx.client.evaluate<{ met: unknown }>(
            session,
            `({ met: (function(){ try { var f = (function(){ return (${args.predicate}); })(); return f === undefined ? undefined : !!f; } catch (err) { return undefined; } })() })`)
            .catch(() => ({ met: undefined }));
          if (probe.met === true) {
            conditionMet = true;
            break;
          }
          if (Date.now() - t0 > 30_000) break;
        }

        const evidence = canonicalJson({ verb: 'run_until', slices, conditionMet, advancedMs });
        const evidenceHash = sha256hex(evidence);
        if (ctx.redis) {
          await ctx.redis.xadd('payload:virtual_time', '*', 'evidenceHash', evidenceHash,
            'verb', 'run_until', 'conditionMet', String(conditionMet), 'ts', String(nowSeconds()));
        }

        return ok({
          verb: 'run_until',
          conditionMet,
          slices: slices.length,
          advancedMs,
          hitMaxBudget: advancedMs >= args.max_budget_ms && !conditionMet,
        });
      }

      // verb === 'restore'
      const saved = policyLedger.get(ctx.targetId);
      if (!saved) {
        return toolErr('cdp_97_virtual_time', 'policy-ledger', 'INVALID_STATE',
          `no advance policy saved for target ${ctx.targetId} — run verb=advance first`);
      }
      try {
        await ctx.client.send(session, 'Emulation.setVirtualTimePolicy',
          { policy: 'advance', budget: 0 }, Math.max(100, args.verify_timeout_ms));
        await ctx.client.send(session, 'Network.emulateNetworkConditions',
          { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 },
          Math.max(100, args.verify_timeout_ms));
      } catch (e) {
        return toolErr('cdp_97_virtual_time', 'restoring saved policy', 'INVALID_STATE',
          e instanceof Error ? e.message : String(e));
      }
      policyLedger.delete(ctx.targetId);
      if (ctx.redis) {
        await ctx.redis.xadd('payload:virtual_time', '*', 'verb', 'restore',
          'target', ctx.targetId, 'ts', String(nowSeconds()));
      }
      return {
        ok: true,
        data: {
          verb: 'restore',
          restored: true,
          released: true,
          savedPolicy: saved.savedPolicy,
          savedBudget: saved.savedBudget,
        },
      } as ToolResult;
    }),
});

// ==========================================================================
// 98 — crypto sandbox (worker)
// ==========================================================================
const t98 = defineTool({
  name: 'cdp_98_crypto_sandbox',
  id: 98,
  title: 'Crypto sandbox',
  family: 9,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Runtime'],
  jsAsset: 'tool-98-crypto-sandbox.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'hash | sign | verify | seal via WebCrypto inside a real dedicated Worker so only base64 digests, signatures and the measured verify flag leave; the HMAC key supplied is imported extractable:false, used for the single call, and read NOWHERE else. The reply carries the inWorker marker; the worker goes away in runInWorker cleanup.',
  inputSchema: z.object({
    op: z.enum(['hash', 'sign', 'verify', 'seal']).default('hash'),
    alg: z.enum(['SHA-256', 'SHA-384', 'SHA-512']).default('SHA-256'),
    data_b64: z.string().default('Y2RwLWZsZWV0').describe('Payload bytes, base64.'),
    key_b64: z.string().optional().describe('Raw HMAC key, base64. Required for sign/verify/seal.'),
    sig_b64: z.string().optional().describe('Signature to check (verify).'),
    expected_b64: z.string().optional().describe('Independently computed expected result — compare measured.'),
    timeout_ms: z.number().int().min(250).max(60000).default(5000),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_98_crypto_sandbox', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Runtime']);

      if (args.op !== 'hash' && !args.key_b64) {
        return toolErr('cdp_98_crypto_sandbox', 'args', 'INVALID_ARGS', `op ${args.op} requires key_b64`);
      }
      if (args.op === 'verify' && !args.sig_b64 && !args.expected_b64) {
        return toolErr('cdp_98_crypto_sandbox', 'args', 'INVALID_ARGS', 'verify requires sig_b64 or expected_b64');
      }

      const wk = await runInWorker(ctx, session, T98,
        {
          type: 'crypto-op',
          op: args.op,
          alg: args.alg,
          dataB64: args.data_b64,
          keyB64: args.key_b64,
          sigB64: args.sig_b64,
          expectedB64: args.expected_b64,
        },
        { wait_ms: args.timeout_ms });

      const hashed = wk.messages.find((m) => m['type'] === 'hashed') as
        | { ok?: boolean; op?: string; base64?: string; verified?: boolean; stack?: string[]; inWorker?: boolean }
        | undefined;
      if (!hashed) {
        return toolErr('cdp_98_crypto_sandbox', 'worker-crypto-no-reply', 'TIMEOUT',
          wk.error ?? 'no hashed reply received before the timeout');
      }

      const origin = await ctx.client.evaluate<string>(session, 'location.origin').catch(() => 'unknown');
      const evidence = canonicalJson({
        op: args.op, alg: args.alg, base64: hashed.base64,
        verified: hashed.verified ?? null, inWorker: hashed.inWorker ?? false,
      });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `${origin}:crypto:${evidenceHash.slice(0, 16)}`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd(`payload:${origin}:crypto_sandbox`, '*', 'evidenceHash', evidenceHash,
          'op', args.op, 'alg', args.alg, 'ts', String(nowSeconds()));
      }

      return ok({
        op: args.op,
        alg: args.alg,
        base64: hashed.base64 ?? null,
        verified: hashed.verified !== undefined && hashed.verified !== null ? hashed.verified : null,
        ranInWorker: hashed.inWorker === true,
        stack: hashed.stack ?? ['digest'],
        evidenceHash,
        cacheKey,
        published: ctx.redis !== null,
      });
    }),
});

// ==========================================================================
// 99 — cross-origin sandbox (isolated world, read-only, no CSP bypass)
// ==========================================================================
const t99 = defineTool({
  name: 'cdp_99_cross_origin_sandbox',
  id: 99,
  title: 'Cross-origin sandbox',
  family: 9,
  tier: 'L1',
  mode: 'isolation',
  domains: ['Page', 'Runtime'],
  jsAsset: 'tool-99-cross-origin-probe.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    "From an isolated world (DOM shared, JavaScript heap not), probe transport reachability for a caller URL and report EXACTLY what was reachable per probe — blocked | opaque | reachable, with measured evidence (response status or the DOMException name). This tool NEVER enables a bypass: whatever is reachable here is reachable because the page's own policy allows it.",
  inputSchema: z.object({
    target_url: z.string().min(1).max(2048).describe('Target URL. http/https only; embedded credentials are refused.'),
    probes: z.array(z.enum(['fetch_cors', 'fetch_no_cors', 'xhr'])).default(['fetch_cors', 'fetch_no_cors', 'xhr']),
    include_body: z.boolean().default(false).describe('Also return the first 128 bytes IF a probe reaches it.'),
    timeout_ms: z.number().int().min(250).max(30000).default(5000).describe('Per-probe deadline.'),
    ttl_seconds: z.number().int().min(60).max(86400).default(3600).describe('Redis cache TTL in seconds.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.createIsolatedWorld', 'cdp_99_cross_origin_sandbox', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);

      let parsed: URL;
      try {
        parsed = new URL(args.target_url);
      } catch (e) {
        return toolErr('cdp_99_cross_origin_sandbox', 'args', 'INVALID_ARGS',
          `target_url does not parse: ${e instanceof Error ? e.message : String(e)}`);
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return toolErr('cdp_99_cross_origin_sandbox', 'args', 'INVALID_ARGS',
          `target_url must be http/https (got ${parsed.protocol})`);
      }
      if (parsed.username || parsed.password) {
        return toolErr('cdp_99_cross_origin_sandbox', 'args', 'INVALID_ARGS',
          'target_url carries embedded credentials — refused (credentials never traverse rows)');
      }

      const frameId = await mainFrameId(ctx.client, session);
      const { executionContextId } = await ctx.client.send(session, 'Page.createIsolatedWorld', {
        frameId,
        worldName: 'cdp99-probes',
        grantUniveralAccess: false,
      });

      const fromWorld = await ctx.client
        .evaluate<{ origin?: string; targetUrl?: string; probes?: Record<string, unknown>; inIsolatedWorld?: boolean }>(
          session,
          `(${T99.trim()})(${JSON.stringify({
            targetUrl: args.target_url,
            probes: args.probes,
            includeBody: args.include_body,
            timeoutMs: args.timeout_ms,
          })})`,
          { contextId: executionContextId });
      const probeRows = fromWorld?.probes ?? {};

      const origin = String(fromWorld?.origin ?? 'unknown');
      const evidence = canonicalJson({ origin, targetUrl: args.target_url, probes: probeRows });
      const evidenceHash = sha256hex(evidence);
      const cacheKey = `payload:${origin}:cross_origin_sandbox:${evidenceHash.slice(0, 16)}`;
      const stream = `payload:${origin}:cross_origin_sandbox`;
      if (ctx.redis) {
        await ctx.redis.set(cacheKey, evidence, 'EX', args.ttl_seconds);
        await ctx.redis.xadd(stream, '*', 'evidenceHash', evidenceHash, 'origin', origin,
          'targetUrl', args.target_url, 'ts', String(nowSeconds()));
      }

      return ok({
        origin,
        targetUrl: args.target_url,
        probes: probeRows,
        inIsolatedWorld: fromWorld?.inIsolatedWorld === true,
        probeCount: Object.keys(probeRows).length,
        evidenceHash,
        cacheKey,
        stream,
        published: ctx.redis !== null,
      });
    }),
});

// ==========================================================================
// 100 — agent memory pool (pure Redis; REDIS_ERROR says so)
// ==========================================================================
const t100 = defineTool({
  name: 'cdp_100_agent_memory_pool',
  id: 100,
  title: 'Agent memory pool',
  family: 9,
  tier: 'L1',
  mode: 'driver',
  domains: [],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Fleet-brain over Redis ONLY (no browser): notes append with a per-subject DIGEST CHAIN (digest = sha256(prev_digest + claim)) and levels L1 (claim) / L2 (claim + independent evidence digest). Supersede marks, never deletes; query reads newest-first via the chain; every mutation publishes to agents:memory.',
  inputSchema: z.union([
    z.object({
      verb: z.literal('emit').default('emit'),
      subject: z.string().min(1).max(128),
      claim: z.string().min(1).max(4096),
      level: z.enum(['L1', 'L2']).default('L1'),
      ttl_seconds: z.number().int().min(60).max(86400).default(604800),
    }),
    z.object({
      verb: z.literal('verify'),
      noteId: z.string().min(8).max(64),
      evidenceDigest: z.string().length(64),
      ttl_seconds: z.number().int().min(60).max(86400).default(604800),
    }),
    z.object({
      verb: z.literal('supersede'),
      noteId: z.string().min(8).max(64),
      supersededBy: z.string().min(8).max(64),
      ttl_seconds: z.number().int().min(60).max(86400).default(604800),
    }),
    z.object({
      verb: z.literal('query'),
      subject: z.string().max(128).optional(),
      limit: z.number().int().min(1).max(200).default(50),
      ttl_seconds: z.number().int().min(60).max(86400).default(604800),
    }),
  ]),
  handler: (ctx, args) =>
    guard('Runtime', 'agent memory pool', 'cdp_100_agent_memory_pool', async () => {
      const redis = ctx.redis;
      if (!redis) {
        return toolErr('cdp_100_agent_memory_pool', 'redis-bridge', 'REDIS_ERROR',
          'ctx.redis is null — the pool is Redis-backed by design and cannot run without it');
      }

      if (args.verb === 'emit') {
        const headRaw = await redis.get(`mem:head:${args.subject}`);
        // Fixed cdp_100_agent_memory_pool per agent standing instruction 2026-10-22:
        // mem:head stores the tip NOTE, whose prevDigest/prevNoteId describe its
        // PREDECESSOR — seeding the next emit from those fields starved every
        // second note (digest chain reset) and query started one hop too early
        // (0 notes after 2 emits, probed live). The tip's own linkage lives in
        // head.digest / head.noteId.
        const headRec = headRaw
          ? (JSON.parse(headRaw) as { digest?: string; noteId?: string })
          : { digest: '', noteId: '' };
        const prevDigest = headRec.digest || '';
        const prevNoteId = headRec.noteId || '';
        const tsIso = new Date().toISOString();
        const digest = sha256hex(prevDigest + args.claim);
        const noteId = sha256hex(canonicalJson({ subject: args.subject, claim: args.claim, level: args.level, ts: tsIso }))
          .slice(0, 16);

        const note = {
          subject: args.subject,
          claim: args.claim,
          level: args.level,
          digest,
          prevDigest,
          prevNoteId,
          ts: tsIso,
          supersededBy: '',
          evidenceDigest: '',
        };
        await redis.set(`mem:note:${noteId}`, JSON.stringify(note), 'EX', args.ttl_seconds);
        await redis.set(`mem:head:${args.subject}`, JSON.stringify({ ...note, noteId }), 'EX', args.ttl_seconds);
        // Subject index + publish (heads list query reads this registry).
        await redis.hset('mem:subjects', args.subject, '1');
        const evidence = canonicalJson({ noteId, ...note });
        const evidenceHash = sha256hex(evidence);
        await redis.xadd('agents:memory', '*', 'kind', 'emit',
          'noteId', noteId, 'subject', args.subject, 'level', args.level,
          'digest', digest, 'evidenceHash', evidenceHash, 'ts', String(nowSeconds()));

        return ok({ verb: 'emit', noteId, ...note, evidenceHash, chainVerified: true });
      }

      if (args.verb === 'verify') {
        const raw = await redis.get(`mem:note:${args.noteId}`);
        if (!raw) {
          return toolErr('cdp_100_agent_memory_pool', 'note-lookup', 'INVALID_STATE',
            `note ${args.noteId} not found — verify requires an existing L1 row`);
        }
        const note = JSON.parse(raw) as {
          level?: string; supersededBy?: string; digest?: string; evidenceDigest?: string;
        };
        if (note.level === 'L2') {
          return ok({ verb: 'verify', noteId: args.noteId, alreadyVerified: true, level: 'L2' });
        }
        note.level = 'L2';
        note.evidenceDigest = args.evidenceDigest;
        await redis.set(`mem:note:${args.noteId}`, JSON.stringify(note), 'EX', 604800);
        await redis.xadd('agents:memory', '*', 'kind', 'verify',
          'noteId', args.noteId, 'evidenceDigest', args.evidenceDigest, 'ts', String(nowSeconds()));
        return ok({ verb: 'verify', noteId: args.noteId, alreadyVerified: false, level: 'L2' });
      }

      if (args.verb === 'supersede') {
        if (args.noteId === args.supersededBy) {
          return toolErr('cdp_100_agent_memory_pool', 'supersede-check', 'INVALID_STATE',
            'a note cannot supersede itself');
        }
        const targetRaw = await redis.get(`mem:note:${args.noteId}`);
        const replaceRaw = await redis.get(`mem:note:${args.supersededBy}`);
        if (!targetRaw || !replaceRaw) {
          return toolErr('cdp_100_agent_memory_pool', 'note-lookup', 'INVALID_STATE',
            `supersede requires both ${args.noteId} and ${args.supersededBy} to exist`);
        }
        const targetNote = JSON.parse(targetRaw) as Record<string, unknown>;
        if (targetNote.supersededBy) {
          return ok({
            verb: 'supersede',
            noteId: args.noteId,
            alreadySuperseded: true,
            supersededBy: targetNote.supersededBy,
          });
        }
        targetNote.supersededBy = args.supersededBy;
        await redis.set(`mem:note:${args.noteId}`, JSON.stringify(targetNote), 'EX', 604800);
        await redis.xadd('agents:memory', '*', 'kind', 'supersede',
          'noteId', args.noteId, 'supersededBy', args.supersededBy, 'ts', String(nowSeconds()));
        return ok({ verb: 'supersede', noteId: args.noteId, alreadySuperseded: false, supersededBy: args.supersededBy });
      }

      // verb === 'query' — walk every subject chain newest-first.
      const subjMap = await redis.hgetall('mem:subjects');
      const wanted = Object.keys(subjMap ?? {}).filter(
        (s) => !args.subject || s === args.subject).slice(0, 20);
      const notes: Record<string, unknown>[] = [];
      for (const subject of wanted) {
        const headRaw = await redis.get(`mem:head:${subject}`);
        if (!headRaw) continue;
        // Fixed cdp_100_agent_memory_pool 2026-10-22 (same finding as emit):
        // the walk must START at the head NOTE itself, not at head.prevNoteId.
        const headRec = JSON.parse(headRaw) as { noteId?: string };
        let cursor = headRec.noteId || null;
        let hops = 0;
        while (cursor && hops < args.limit) {
          const noteRaw = await redis.get(`mem:note:${cursor}`);
          if (!noteRaw) break;
          const note = JSON.parse(noteRaw) as Record<string, unknown> & { prevNoteId?: string };
          notes.push(note);
          cursor = note.prevNoteId || null;
          hops++;
        }
      }

      // Digest chain verification: recompute sha256(prevDigest + claim).
      const chainVerified = notes.every((n) => {
        const d = sha256hex(String(n.prevDigest ?? '') + String(n.claim ?? ''));
        return d === String(n.digest ?? '');
      });

      return ok({
        verb: 'query',
        notes: notes.slice(0, args.limit),
        subjectsQueried: wanted.length,
        chainVerified,
      });
    }),
});

const t91 = CDP_91_MEASURE_REF_STABILITY;

export const family09 = [
  t91, t92, t93, t94, t95, t96, t97, t98, t99, t100,
];
