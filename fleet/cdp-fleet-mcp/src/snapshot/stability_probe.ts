/**
 * Snapshot ref stability probe — P0 Implementation: refs:stability Probe.
 *
 * Implements the P0 refs:stability probe borrowed with attribution from the
 * P0/P1 Implementation design spec (2026-10-22), adapted to the cdp-fleet-mcp
 * raw CDP client and the Phase 02 snapshot-first ref system.
 *
 * Core contract: resolve -> snapshot -> swap -> re-resolve -> compare.
 *
 * Comparison axis (in order of strength):
 *   1. backendNodeId stable      (strongest; Chrome makes no guarantees —
 *                                  reported but not failed on by default)
 *   2. role+name tuple stable    (semantic — what the ref actually encodes;
 *                                  the honest v1 claim)
 *   3. snapshot hash stable      (weakest — falls through to FAIL)
 *
 * Any FAIL is recorded to refs:stability:{origin}:{role} with reason and fed
 * to the Phase 07 release gate via scripts/verify-stability.mjs.
 *
 * Established Redis namespace: refs:stability (HASH + STREAM + ZSET).
 * The probe itself is pure (no Redis I/O) so it can run in a worker / unit
 * test; persistence is handled by the MCP tool wrapper in src/tools/cdp_stability.ts.
 */

import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { CDPSession } from 'puppeteer-core';
import type { SnapshotNode, CaptureSnapshotResult } from './types.js';
import { captureSnapshot } from './index.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SwapMethod = 'rsc_reload' | 'full_reload' | 'client_route' | 'dom_patch';

export interface SwapOptions {
  method: SwapMethod;
  settle_ms: number;
  verify_marker: string;
}

export interface StabilityProbeOptions {
  client: RawCdpClient;
  session: CDPSession;
  origin: string;
  path: string;
  resolver: string;            // e.g. "role=button[name='Submit Proposal']"
  swap: SwapOptions;
  requireBackendNodeIdStable: boolean;
  fixtureId: string;
}

export interface SwapResult {
  method: SwapMethod;
  marker_present: boolean;
  duration_ms: number;
  document_swaps_observed: number;
}

export interface StabilityResult {
  target: string;
  resolver: string;
  stable: boolean;
  failure_reason?: string;
  backendNodeId_before?: number;
  backendNodeId_after?: number;
  role_name_before?: [string, string] | undefined;
  role_name_after?: [string, string] | undefined;
  snapshot_hash_before: string;
  snapshot_hash_after: string;
  resolve_ms_before: number;
  resolve_ms_after: number;
  swap: SwapResult;
}

// ---------------------------------------------------------------------------
// Swap trigger
// ---------------------------------------------------------------------------

/**
 * Trigger a document swap and verify it occurred via a marker.
 * Each trigger MUST:
 *   1. Actually mutate the DOM tree (not just re-render text)
 *   2. Be verifiable via a marker
 *   3. Complete within settle_ms
 *
 * Event listeners use session.on/session.off directly (CDPSession) so they
 * can be removed individually after the swap window.
 */
export async function triggerSwap(
  client: RawCdpClient,
  session: CDPSession,
  method: SwapMethod,
  marker: string,
  settleMs: number,
): Promise<SwapResult> {
  const t0 = Date.now();
  let documentSwaps = 0;

  const swapListener = (): void => {
    documentSwaps += 1;
  };
  session.on('Page.frameNavigated' as string, swapListener as (...args: unknown[]) => void);
  session.on('DOM.documentUpdated' as string, swapListener as (...args: unknown[]) => void);

  try {
    switch (method) {
      case 'rsc_reload': {
        await client.send(session, 'Runtime.evaluate', {
          expression: `
            (async () => {
              if (window.next && window.next.router && window.next.router.refresh) {
                window.next.router.refresh();
              } else {
                history.pushState({}, '', location.pathname + '?_rsc=' + Date.now());
                window.dispatchEvent(new PopStateEvent('popstate'));
              }
            })()
          `,
          awaitPromise: true,
        });
        break;
      }
      case 'full_reload': {
        await client.send(session, 'Page.reload', { ignoreCache: false });
        break;
      }
      case 'client_route': {
        await client.send(session, 'Runtime.evaluate', {
          expression: `
            (() => {
              const target = document.querySelector('[data-route-target]');
              if (target) {
                target.dispatchEvent(new CustomEvent('app:navigate', { bubbles: true }));
              }
            })()
          `,
        });
        break;
      }
      case 'dom_patch': {
        await client.send(session, 'Runtime.evaluate', {
          expression: `
            (() => {
              const root = document.querySelector('[data-stability-root]') || document.body;
              const html = root.innerHTML;
              root.innerHTML = html.replace(/__nonce__\\d+/g, '') + '<!-- __nonce__' + Date.now() + ' -->';
            })()
          `,
        });
        break;
      }
    }

    await new Promise((r) => setTimeout(r, settleMs));

    const markerCheck = await client.send(session, 'Runtime.evaluate', {
      expression: `!!document.querySelector(${JSON.stringify(marker)})`,
      returnByValue: true,
    });
    const markerPresent = markerCheck.result?.value === true;

    return {
      method,
      marker_present: markerPresent,
      duration_ms: Date.now() - t0,
      document_swaps_observed: documentSwaps,
    };
  } finally {
    session.off('Page.frameNavigated' as string, swapListener as (...args: unknown[]) => void);
    session.off('DOM.documentUpdated' as string, swapListener as (...args: unknown[]) => void);
  }
}

async function waitForEvent(
  session: CDPSession,
  eventName: string,
  timeoutMs: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => {
        session.off(eventName as string, onceListener as (...args: unknown[]) => void);
        reject(new Error(`Timeout waiting for ${eventName}`));
      },
      timeoutMs,
    );
    const onceListener = (): void => {
      clearTimeout(timer);
      session.off(eventName as string, onceListener as (...args: unknown[]) => void);
      resolve();
    };
    session.on(eventName as string, onceListener as (...args: unknown[]) => void);
  });
}

// ---------------------------------------------------------------------------
// Stability probe
// ---------------------------------------------------------------------------

/**
 * Probe whether a Phase 02 ref survives a document swap.
 *
 * Returns a StabilityResult. Persistence to Redis is the caller's job
 * (see src/tools/cdp_stability.ts handleMeasureRefStability).
 */
export async function probeStability(
  opts: StabilityProbeOptions,
): Promise<StabilityResult> {
  const {
    client,
    session,
    origin,
    path,
    resolver,
    swap,
    requireBackendNodeIdStable,
    fixtureId,
  } = opts;

  // --- Phase A: navigate fresh ---
  await client.send(session, 'Page.navigate', { url: `${origin}${path}` });
  await client.send(session, 'Page.enable');
  await waitForEvent(session, 'Page.loadEventFired', 10_000);

  // --- Phase B: capture snapshot + resolve ref ---
  const snapBefore: CaptureSnapshotResult = await captureSnapshot(
    client,
    session,
    { mode: 'full', boxes: true, maxNodes: 2000, roles: [], origin },
  );
  const hitBefore = resolveRef(snapBefore, resolver);
  if (!hitBefore) {
    return {
      target: resolver,
      resolver,
      stable: false,
      failure_reason: 'REF_NOT_FOUND_BEFORE_SWAP',
      snapshot_hash_before: snapBefore.snapshotHash,
      snapshot_hash_after: '',
      resolve_ms_before: 0,
      resolve_ms_after: 0,
      swap: {
        method: swap.method,
        marker_present: false,
        duration_ms: 0,
        document_swaps_observed: 0,
      },
    };
  }

  // --- Phase C: trigger swap ---
  const swapResult = await triggerSwap(
    client,
    session,
    swap.method,
    swap.verify_marker,
    swap.settle_ms,
  );
  if (!swapResult.marker_present) {
    return {
      target: hitBefore.role_name?.[1] ?? resolver,
      resolver,
      stable: false,
      failure_reason: 'SWAP_DID_NOT_OCCUR',
      backendNodeId_before: hitBefore.backendNodeId,
      role_name_before: hitBefore.role_name ?? undefined,
      snapshot_hash_before: snapBefore.snapshotHash,
      snapshot_hash_after: '',
      resolve_ms_before: hitBefore.resolve_ms,
      resolve_ms_after: 0,
      swap: swapResult,
    };
  }

  // --- Phase D: re-capture, re-resolve ---
  const snapAfter: CaptureSnapshotResult = await captureSnapshot(
    client,
    session,
    { mode: 'full', boxes: true, maxNodes: 2000, roles: [], origin },
  );
  const hitAfter = resolveRef(snapAfter, resolver);
  if (!hitAfter) {
    return {
      target: hitBefore.role_name?.[1] ?? resolver,
      resolver,
      stable: false,
      failure_reason: 'REF_NOT_FOUND_AFTER_SWAP',
      backendNodeId_before: hitBefore.backendNodeId,
      role_name_before: hitBefore.role_name ?? undefined,
      snapshot_hash_before: snapBefore.snapshotHash,
      snapshot_hash_after: snapAfter.snapshotHash,
      resolve_ms_before: hitBefore.resolve_ms,
      resolve_ms_after: 0,
      swap: swapResult,
    };
  }

  // --- Phase E: compare ---
  const backendStable =
    hitBefore.backendNodeId === hitAfter.backendNodeId;
  const roleNameStable =
    hitBefore.role_name &&
    hitAfter.role_name &&
    hitBefore.role_name[0] === hitAfter.role_name[0] &&
    hitBefore.role_name[1] === hitAfter.role_name[1];
  const hashStable = snapBefore.snapshotHash === snapAfter.snapshotHash;

  let stable = false;
  let failure_reason: string | undefined;

  if (requireBackendNodeIdStable) {
    stable = backendStable;
    if (!stable) failure_reason = 'BACKEND_NODE_ID_CHANGED';
  } else if (roleNameStable) {
    stable = true;
  } else if (backendStable || hashStable) {
    stable = true;
  } else {
    stable = false;
    failure_reason = 'NO_STABLE_AXIS';
  }

  return {
    target: hitAfter.role_name?.[1] ?? resolver,
    resolver,
    stable,
    failure_reason,
    backendNodeId_before: hitBefore.backendNodeId,
    backendNodeId_after: hitAfter.backendNodeId,
    role_name_before: hitBefore.role_name ?? undefined,
    role_name_after: hitAfter.role_name ?? undefined,
    snapshot_hash_before: snapBefore.snapshotHash,
    snapshot_hash_after: snapAfter.snapshotHash,
    resolve_ms_before: hitBefore.resolve_ms,
    resolve_ms_after: hitAfter.resolve_ms,
    swap: swapResult,
  };
}

/**
 * Resolve a role=name resolver against a captured snapshot.
 * Mirrors the Phase 02 findSnapshot match semantics (role + name).
 */
function resolveRef(
  snapshot: CaptureSnapshotResult,
  resolver: string,
): {
  backendNodeId: number;
  role_name: [string, string] | null;
  resolve_ms: number;
} | null {
  const t0 = Date.now();
  const parsed = parseResolver(resolver);
  const match = snapshot.nodes.find((n: SnapshotNode) =>
    n.role === parsed.role && n.name === parsed.name,
  );
  if (!match) return null;

  return {
    backendNodeId: match.ref,
    role_name: [match.role, match.name],
    resolve_ms: Date.now() - t0,
  };
}

/**
 * Parse a "role=X[name='Y']" resolver into { role, name }.
 * The regex guarantees both capture groups, so non-null assertion is safe.
 */
function parseResolver(resolver: string): { role: string; name: string } {
  const m = resolver.match(/^role=([^\[]+)\[name='([^']+)'\]$/);
  if (!m) throw new Error(`Unparseable resolver: ${resolver}`);
  return { role: m[1]!, name: m[2]! };
}
