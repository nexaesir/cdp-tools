/**
 * CDP Protocol Bindings — GENERATED, DO NOT EDIT MANUALLY
 *
 * Generated at: 2026-12-16T08:40:57.890Z
 * Generator: scripts/gen-protocol.cjs
 * Source protocols:
 *   browser_protocol.json (SHA-256: 0cc11564e9257c06613cc082a8ef3d6af41ec90850089c798687ad4a9ddfbd07)
 *   js_protocol.json (SHA-256: 38aac79aa496f028a342f9137af2e4dd83c9b3bd7240f990e29717cf8a4578a7)
 *
 * This file provides typed mappings for all CDP commands and events.
 */


/**
 * Routing primitives — listPageTargets, resolveWsUrl, use, waitFor.
 * These are hand-written helpers that use the generated protocol types.
 */

import type { CDPSession } from 'puppeteer-core';
import type { ProtocolMapping } from 'devtools-protocol/types/protocol-mapping.js';

/**
 * Filter targets to only page-like targets, hiding chrome://, devtools://, about:blank ghosts.
 * Returns targets with their type and URL.
 */
export interface PageTargetInfo {
  targetId: string;
  type: string;
  url: string;
  title?: string;
}

export async function listPageTargets(
  session: CDPSession,
  includeInternals = false
): Promise<{ targets: PageTargetInfo[]; shown: number; total: number }> {
  const { targetInfos } = await session.send('Target.getTargets');
  const allTargets = targetInfos.map(t => ({
    targetId: t.targetId,
    type: t.type,
    url: t.url,
    title: t.title,
  }));

  const filtered = includeInternals
    ? allTargets
    : allTargets.filter(t => {
        const url = t.url || '';
        return (
          t.type === 'page' &&
          !url.startsWith('chrome://') &&
          !url.startsWith('devtools://') &&
          url !== 'about:blank' &&
          url !== ''
        );
      });

  return { targets: filtered, shown: filtered.length, total: allTargets.length };
}

/**
 * Resolve the WebSocket URL for a target, reading DevToolsActivePort for Chrome 144+.
 * Falls back to the standard /json/list endpoint.
 */
export async function resolveWsUrl(
  browserUrl: string,
  targetId: string
): Promise<string> {
  // For Chrome 144+, DevToolsActivePort file contains the WebSocket port
  // We attempt to read it via Browser.getVersion and construct the ws:// URL
  try {
    const version = await fetch(browserUrl + '/json/version').then(r => r.json()) as { webSocketDebuggerUrl?: string };
    const wsUrl = version.webSocketDebuggerUrl?.replace(new RegExp('/\\d+/'), '/' + targetId + '/');
    if (wsUrl) return wsUrl;
  } catch {
    // Fall through to standard construction
  }

  // Standard construction from browserURL + targetId
  const base = browserUrl.replace(/^http/, 'ws');
  return base + '/devtools/page/' + targetId;
}

/**
 * Attach to a target and run a callback with its session, then detach.
 * Ensures the session is cleaned up even if the callback throws.
 */
export async function use<T>(
  client: { attachTarget: (id: string) => Promise<CDPSession>; detachTarget: (id: string) => Promise<void> },
  targetId: string,
  fn: (session: CDPSession) => Promise<T>
): Promise<T> {
  const session = await client.attachTarget(targetId);
  try {
    return await fn(session);
  } finally {
    await client.detachTarget(targetId).catch(() => undefined);
  }
}

/**
 * Wait for a specific CDP event with a typed predicate and timeout.
 * Always detaches the listener on resolve or timeout.
 */
export async function waitFor<M extends keyof ProtocolMapping.Events>(
  session: CDPSession,
  event: M,
  predicate?: (params: ProtocolMapping.Events[M][0]) => boolean,
  timeoutMs = 20000
): Promise<ProtocolMapping.Events[M][0]> {
  const eventName = event as string;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      session.off(eventName, handler as (...args: unknown[]) => void);
      reject(new Error('Timed out after ' + timeoutMs + 'ms waiting for ' + eventName));
    }, timeoutMs);

    const handler = (params: ProtocolMapping.Events[M][0]): void => {
      if (predicate && !predicate(params)) return;
      clearTimeout(timer);
      session.off(eventName, handler as (...args: unknown[]) => void);
      resolve(params);
    };

    session.on(eventName, handler as (...args: unknown[]) => void);
  });
}
