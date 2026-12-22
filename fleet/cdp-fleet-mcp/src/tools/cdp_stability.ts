/**
 * MCP tool wrapper — P0 Implementation: cdp_91_measure_ref_stability.
 *
 * Exposes the Phase 02 ref stability probe as an MCP tool.
 * Borrowed with attribution from the P0/P1 Implementation design spec (2026-10-22).
 *
 * Extends cdp_91_resilient_probe (tool id 91 is reserved upstream in this
 * catalog, so this module is the implementation source; registration into the
 * 99-tool assert is intentionally left to the operator to preserve the
 * "[1..90, 92..100] — 91 reserved upstream" id space).
 *
 * Measures whether a Phase 02 ref (role+name, backendDOMNodeId) survives a
 * document swap (RSC reload / full reload / client route / DOM patch).
 * Writes results to refs:stability:{origin}:{role} (HASH) and
 * refs:stability:events (STREAM), feeding the Phase 07 release gate.
 *
 * Established Redis namespace: refs:stability.
 *
 * Degrades gracefully when Redis is unavailable (NO_REDIS fail-closed read)
 * and when a live browser session is unavailable.
 */

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { defineTool, ok, err } from '../types.js';
import { guard } from '../client/helpers.js';
import type { CdpErrorCode } from '../types.js';
import { probeStability, type SwapMethod } from '../snapshot/stability_probe.js';
import {
  recordStability,
  type StabilityRecord,
  type StabilityScore,
  stabilityHashKey,
  getStabilityScore,
} from '../snapshot/stability_store.js';

// ---------------------------------------------------------------------------
// Minimal YAML parser for the stability fixture (no `yaml` dependency).
// Handles the known fixture structure: scalars, nested maps, and lists.
// ---------------------------------------------------------------------------

interface FixtureTarget {
  name: string;
  resolver: string;
  expect: { ref_resolves: boolean; stability: boolean };
}

interface FixtureSwap {
  method: SwapMethod;
  settle_ms: number;
  verify_marker: string;
}

interface FixtureGate {
  min_pass_rate: number;
  max_p95_resolve_ms: number;
  require_backendNodeId_stable: boolean;
}

interface ParsedFixture {
  id: string;
  origin: string;
  path: string;
  targets: FixtureTarget[];
  swap: FixtureSwap;
  gate: FixtureGate;
}

/**
 * Parse a stability fixture YAML string into a typed structure.
 * Handles the known fixture structure: top-level scalars; keys whose empty
 * value is followed by indented `- item` lines (a list); keys whose empty
 * value is followed by indented `key: value` lines (a nested map); and list
 * items whose own deeper-indented keys belong to the same item map.
 * Comment lines (`# ...`) are stripped naively (`#` not inside quotes).
 *
 * Fixed 2026-11-04: the previous lookahead inspected untrimmed lines, so
 * indented YAML list items under a key (e.g. `targets:` followed by
 * `  - name: ...`) were misdetected as a nested map and `targets` parsed as
 * `{}`, raising `Fixture "targets" must be a list` for the bundled fixture.
 * Indentation is now tracked with an explicit context stack.
 * Fixed parseFixtureYaml per agent standing instruction 2026-11-04.
 */
function parseFixtureYaml(text: string): ParsedFixture {
  const lines = text.split('\n');
  const root: Record<string, unknown> = {};
  // Context stack: each entry has the indent level of the line that opened it
  // and the holder to write into. kind 'list-item' holders are maps too.
  const stack: { kind: 'root' | 'map' | 'list' | 'list-item'; indent: number; target: any }[] = [
    { kind: 'root', indent: -1, target: root },
  ];

  const current = (): { kind: 'root' | 'map' | 'list' | 'list-item'; indent: number; target: any } =>
    stack[stack.length - 1]!;

  const firstNonEmptyAfter = (from: number): { indent: number; content: string } | null => {
    for (let k = from + 1; k < lines.length; k++) {
      const t = lines[k]!.trimEnd();
      if (t.length === 0) continue;
      return { indent: t.search(/\S|$/), content: t.trim() };
    }
    return null;
  };

  const stripComment = (line: string): string => {
    let inSingle = false;
    let inDouble = false;
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, j);
    }
    return line;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = stripComment(lines[i]!).trimEnd();
    if (line.length === 0) continue;
    const indent = line.search(/\S|$/);
    const content = line.trim();

    // Pop contexts that cannot contain this indentation level.
    while (stack.length > 1 && current().indent >= indent) stack.pop();
    const top = current();

    if (content.startsWith('- ')) {
      if (top.kind !== 'list') {
        throw new Error(`List item at line ${i + 1} has no containing list`);
      }
      const item: Record<string, unknown> = {};
      top.target.push(item);
      stack.push({ kind: 'list-item', indent, target: item });
      const afterDash = content.slice(2).trim();
      const kv = splitKv(afterDash);
      if (kv) item[kv.key] = parseScalar(kv.value);
      continue;
    }

    const colon = content.indexOf(':');
    if (colon < 0) continue;
    const key = content.slice(0, colon).trim();
    const rest = content.slice(colon + 1).trim();

    if (rest.length === 0) {
      const next = firstNonEmptyAfter(i);
      const isList = Boolean(next && next.content.startsWith('- '));
      if (isList) {
        const arr: unknown[] = [];
        top.target[key] = arr;
        stack.push({ kind: 'list', indent, target: arr });
      } else {
        const map: Record<string, unknown> = {};
        top.target[key] = map;
        stack.push({ kind: 'map', indent, target: map });
      }
      continue;
    }

    // Scalar key: value written into the current context holder.
    top.target[key] = parseScalar(rest);
  }

  return buildFixture(root);
}

function splitKv(s: string): { key: string; value: string } | null {
  const colon = s.indexOf(':');
  if (colon < 0) return null;
  return { key: s.slice(0, colon).trim(), value: s.slice(colon + 1).trim() };
}

function parseScalar(s: string): string | number | boolean {
  const trimmed = s.trim();
  // Quoted string
  if ((trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('"') && trimmed.endsWith('"'))) {
    return trimmed.slice(1, -1);
  }
  // Boolean
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  // Number
  const n = Number(trimmed);
  if (!Number.isNaN(n) && trimmed !== '') return n;
  return trimmed;
}

function buildFixture(root: Record<string, unknown>): ParsedFixture {
  const req = (key: string, what: string): unknown => {
    const v = root[key];
    if (v === undefined || v === null) {
      throw new Error(`Fixture missing required field "${key}" (${what})`);
    }
    return v;
  };

  const id = String(req('id', 'fixture id'));
  const origin = String(req('origin', 'fixture origin'));
  const path = String(req('path', 'fixture path'));

  const targetsRaw = req('targets', 'targets list');
  if (!Array.isArray(targetsRaw)) {
    throw new Error('Fixture "targets" must be a list');
  }
  const targets: FixtureTarget[] = targetsRaw.map((t, idx) => {
    const obj = t as Record<string, unknown>;
    const name = String(obj['name'] ?? `target-${idx}`);
    const resolver = String(obj['resolver'] ?? '');
    const expectRaw = obj['expect'] as Record<string, unknown> | undefined;
    return {
      name,
      resolver,
      expect: {
        ref_resolves: Boolean(expectRaw?.ref_resolves ?? false),
        stability: Boolean(expectRaw?.stability ?? false),
      },
    };
  });

  const swapRaw = req('swap', 'swap config') as Record<string, unknown>;
  const methodRaw = String(swapRaw['method'] ?? 'dom_patch');
  const method =
    methodRaw === 'rsc_reload' || methodRaw === 'full_reload' ||
    methodRaw === 'client_route' || methodRaw === 'dom_patch'
      ? methodRaw
      : 'dom_patch';
  const swap: FixtureSwap = {
    method,
    settle_ms: Number(swapRaw['settle_ms'] ?? 400),
    verify_marker: String(swapRaw['verify_marker'] ?? ''),
  };

  const gateRaw = req('gate', 'gate config') as Record<string, unknown>;
  const gate: FixtureGate = {
    min_pass_rate: Number(gateRaw['min_pass_rate'] ?? 0.95),
    max_p95_resolve_ms: Number(gateRaw['max_p95_resolve_ms'] ?? 250),
    require_backendNodeId_stable: Boolean(gateRaw['require_backendNodeId_stable']),
  };

  return { id, origin, path, targets, swap, gate };
}

// ---------------------------------------------------------------------------
// MCP tool definition
// ---------------------------------------------------------------------------

export const CDP_91_MEASURE_REF_STABILITY = defineTool({
  name: 'cdp_91_measure_ref_stability',
  id: 91, // reserved upstream — implementation source; operator registers
  title: 'Measure ref stability under document swap',
  family: 0,
  tier: 'L2',
  mode: 'driver',
  domains: ['Page', 'Runtime', 'DOM', 'Accessibility'],
  annotations: {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  },
  description:
    'Measures whether a Phase 02 ref (role+name, backendDOMNodeId) survives a ' +
    'document swap (RSC reload / full reload / client route / DOM patch). ' +
    'Reads a fixtures/stability/*.yaml fixture, runs resolve -> snapshot -> ' +
    'swap -> re-resolve -> compare for each target, and writes results to ' +
    'refs:stability:{origin}:{role} plus refs:stability:events for the Phase ' +
    '07 release gate. No `yaml` dependency — parses the fixture with a minimal ' +
    'built-in parser.',
  inputSchema: z.object({
    fixture_path: z.string().describe(
      'Path to a fixtures/stability/*.yaml stability fixture.',
    ),
    require_backendNodeId_stable: z
      .boolean()
      .optional()
      .describe(
        'Override fixture gate: require backendNodeId stability (strongest, ' +
        'but Chrome makes no guarantees). Defaults to fixture setting.',
      ),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Runtime.evaluate', 'cdp_91_measure_ref_stability', async () => {
      if (!ctx.client) {
        return err({
          domain: 'client',
          method: 'cdp_91_measure_ref_stability',
          code: 'NOT_CONNECTED' as CdpErrorCode,
          message: 'No CDP client available',
          retriable: false,
        });
      }

      let fixture: ParsedFixture;
      try {
        const text = readFileSync(args.fixture_path, 'utf-8');
        fixture = parseFixtureYaml(text);
      } catch (e) {
        return err({
          domain: 'fixture',
          method: 'cdp_91_measure_ref_stability',
          code: 'FIXTURE_ERROR' as CdpErrorCode,
          message: `Failed to read/parse fixture: ${String(e)}`,
          retriable: false,
        });
      }

      const session = ctx.client.sessionFor(ctx.targetId);
      const scope = ctx.listeners;
      const requireBackend = args.require_backendNodeId_stable ??
        fixture.gate.require_backendNodeId_stable;

      const results: Array<{
        target: string;
        resolver: string;
        stable: boolean;
        failure_reason?: string;
        backendNodeId_before?: number;
        backendNodeId_after?: number;
        role_name_before?: [string, string];
        role_name_after?: [string, string];
        snapshot_hash_before: string;
        snapshot_hash_after: string;
        resolve_ms_before: number;
        resolve_ms_after: number;
        swap: {
          method: SwapMethod;
          marker_present: boolean;
          duration_ms: number;
          document_swaps_observed: number;
        };
      }> = [];

      let passes = 0;
      let fails = 0;
      let maxResolveMs = 0;

      for (const target of fixture.targets) {
        const result = await probeStability({
          client: ctx.client,
          session,
          origin: fixture.origin,
          path: fixture.path,
          resolver: target.resolver,
          swap: fixture.swap,
          requireBackendNodeIdStable: requireBackend,
          fixtureId: fixture.id,
        });

        results.push({
          target: result.target,
          resolver: result.resolver,
          stable: result.stable,
          failure_reason: result.failure_reason,
          backendNodeId_before: result.backendNodeId_before,
          backendNodeId_after: result.backendNodeId_after,
          role_name_before: result.role_name_before,
          role_name_after: result.role_name_after,
          snapshot_hash_before: result.snapshot_hash_before,
          snapshot_hash_after: result.snapshot_hash_after,
          resolve_ms_before: result.resolve_ms_before,
          resolve_ms_after: result.resolve_ms_after,
          swap: result.swap,
        });

        if (result.stable) passes += 1;
        else fails += 1;
        maxResolveMs = Math.max(maxResolveMs, result.resolve_ms_after);

        // Persist to Redis (refs:stability HASH + events STREAM + score ZSET)
        if (ctx.redis) {
          const role = (result.resolver.match(/^role=([^\[]+)\[/) ?? [])[0] ?? 'unknown';
          const record: StabilityRecord = {
            origin: fixture.origin,
            role,
            stable: result.stable,
            failure_reason: result.failure_reason,
            fixture_id: fixture.id,
            resolve_ms_before: result.resolve_ms_before,
            resolve_ms_after: result.resolve_ms_after,
            ts: Date.now(),
          };
          await recordStability(ctx.redis, record);
        }
      }

      const total = passes + fails;
      const passRate = total > 0 ? passes / total : 0;
      const gatePassed =
        passRate >= fixture.gate.min_pass_rate &&
        maxResolveMs <= fixture.gate.max_p95_resolve_ms;

      // Read back aggregated score for verification
      let score: StabilityScore | null = null;
      if (ctx.redis && results.length > 0) {
        const firstRole = ((results[0]?.resolver ?? '').match(/^role=([^\[]+)\[/) ?? [])[0] ?? 'unknown';
        score = await getStabilityScore(ctx.redis, fixture.origin, firstRole);
      }

      return ok({
        fixture_id: fixture.id,
        origin: fixture.origin,
        path: fixture.path,
        gate: {
          min_pass_rate: fixture.gate.min_pass_rate,
          max_p95_resolve_ms: fixture.gate.max_p95_resolve_ms,
          require_backendNodeId_stable: requireBackend,
          passed: gatePassed,
        },
        pass_rate: passRate,
        passes,
        fails,
        max_p95_resolve_ms: maxResolveMs,
        gate_threshold_met: gatePassed,
        results,
        score,
        note: 'refs=backendDOMNodeId + role+name; backendNodeId stability reported but not failed on by default (Chrome makes no guarantees)',
      });
    }),
});
