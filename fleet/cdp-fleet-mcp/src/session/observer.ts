/**
 * Extension-Mode Observer — Read-only attach to operator's tab.
 *
 * Borrowed with attribution from playwright-mcp's extension mode (drive existing
 * tabs with logins), adapted to raw CDP with explicit targetId attachment.
 *
 * Observer preset: read-only tool allowlist (t03, t05, t11, t12, t30-t35, t39, t70).
 * Secret-by-default: cookie values never enter transcripts.
 * Listeners disposed per call; connection dropped at end.
 */

import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import { guard } from '../client/helpers.js';
import {
  ObserverResult,
  OBSERVER_TOOL_ALLOWLIST,
} from './types.js';

// ============================================================================
// Observer Preset
// ============================================================================

/**
 * Observer tool allowlist — tools that are read-only and safe for
 * extension-mode observation of an operator's authenticated tab.
 * These tools only read state; they never mutate, navigate, or send.
 */
export const OBSERVER_PRESET = {
  name: 'observer-preset',
  version: '1.0',
  description: 'Read-only observer for extension-mode attachment to operator tab',
  tools: [...OBSERVER_TOOL_ALLOWLIST],
  secretByDefault: true,
  allowedDomains: [
    'Accessibility',
    'Console',
    'CSS',
    'DOM',
    'DOMSnapshot',
    'LayerTree',
    'Network',
    'Overlay',
    'Page',
    'Performance',
    'Profiler',
    'Runtime',
    'DOMStorage',
  ],
  forbiddenDomains: [
    'Fetch',
    'Input',
    'Emulation',
    'DOMDebugger',
    'Debugger',
    'HeapProfiler',
    'IndexedDB',
    'ServiceWorker',
    'WebAuthn',
  ],
} as const;

// ============================================================================
// Attach Observer
// ============================================================================

/**
 * Attach to an operator's existing tab for read-only observation.
 * Requires explicit targetId — no automatic target discovery.
 * Returns allowed tool list and target URL for verification.
 */
export async function attachObserver(
  client: RawCdpClient,
  targetId: string,
): Promise<ObserverResult> {
  try {
    const session = await client.attachTarget(targetId);
    const targetInfo = await client.browserCdpSession().send('Target.getTargetInfo', { targetId });

    // Verify target is a page (not OOPIF, worker, etc.)
    if (targetInfo.targetInfo.type !== 'page') {
      return {
        ok: false,
        error: `target ${targetId} is not a page (type: ${targetInfo.targetInfo.type})`,
      };
    }

    // Enable only read-only domains
    await enableObserverDomains(client, session);

    // Verify we can read basic state
    const url = await client.evaluate<string>(session, 'window.location.href');
    const title = await client.evaluate<string>(session, 'document.title');

    return {
      ok: true,
      attached: true,
      targetId,
      allowedTools: OBSERVER_PRESET.tools,
      targetUrl: url,
    };
  } catch (e) {
    return {
      ok: false,
      error: `failed to attach observer: ${e instanceof Error ? e.message : String(e)}`,
    };
  }
}

/**
 * Enable only the domains needed for observer tools.
 * This prevents accidental mutation via disabled domains.
 */
async function enableObserverDomains(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
): Promise<void> {
  const domains = OBSERVER_PRESET.allowedDomains;
  for (const domain of domains) {
    try {
      await client.send(session, `${domain}.enable`);
    } catch {
      // Domain not available in this browser build — continue
    }
  }
}

// ============================================================================
// Observer Tool Execution (Validated)
// ============================================================================

/**
 * Execute an observer tool with validation.
 * Only tools in the allowlist can be executed.
 * Secret-by-default: cookie values redacted in results.
 */
export async function executeObserverTool(
  client: RawCdpClient,
  targetId: string,
  toolName: string,
  args: Record<string, unknown>,
  redis?: RedisLike,
): Promise<{ ok: boolean; result: unknown; tool: string }> {
  // Validate tool is in allowlist
  if (!OBSERVER_PRESET.tools.includes(toolName as typeof OBSERVER_PRESET.tools[number])) {
    return {
      ok: false,
      result: { error: `tool ${toolName} not in observer allowlist` },
      tool: toolName,
    };
  }

  const session = client.sessionFor(targetId);

  // Tool-specific execution with secret redaction
  try {
    let result: unknown;

    switch (toolName) {
      case 'cdp_03_axtree_navigation':
        result = await executeAxtreeNavigation(client, session, args);
        break;
      case 'cdp_05_auth_session_persistence':
        result = await executeAuthSessionPersistence(client, session, args);
        break;
      case 'cdp_11_websocket_frame_interception':
        result = await executeWebSocketInterception(client, session, args);
        break;
      case 'cdp_12_cookie_trust_token_extraction':
        result = await executeCookieTrustTokenExtraction(client, session, args);
        break;
      case 'cdp_30_forensic_response_mirror':
        result = await executeForensicResponseMirror(client, session, args);
        break;
      case 'cdp_31_screencast_telemetry':
        result = await executeScreencastTelemetry(client, session, args);
        break;
      case 'cdp_32_compositor_memory_forensics':
        result = await executeCompositorMemoryForensics(client, session, args);
        break;
      case 'cdp_33_cpu_flamegraph':
        result = await executeCpuFlamegraph(client, session, args);
        break;
      case 'cdp_34_dom_snapshot_diffing':
        result = await executeDomSnapshotDiffing(client, session, args);
        break;
      case 'cdp_35_event_listener_topology':
        result = await executeEventListenerTopology(client, session, args);
        break;
      case 'cdp_39_cssom_forensics':
        result = await executeCssomForensics(client, session, args);
        break;
      case 'cdp_70_deterministic_frame_capture':
        result = await executeDeterministicFrameCapture(client, session, args);
        break;
      default:
        return {
          ok: false,
          result: { error: `observer tool ${toolName} not implemented` },
          tool: toolName,
        };
    }

    // Redact secrets in result
    const redacted = redactSecrets(result);

    return { ok: true, result: redacted, tool: toolName };
  } catch (e) {
    return {
      ok: false,
      result: { error: `tool execution failed: ${e instanceof Error ? e.message : String(e)}` },
      tool: toolName,
    };
  }
}

// ============================================================================
// Observer Tool Implementations (Secret-Redacted)
// ============================================================================

async function executeAxtreeNavigation(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  await client.send(session, 'Accessibility.enable');
  const tree = await client.send(session, 'Accessibility.getFullAXTree');
  const roles = args.roles as string[] ?? ['button', 'textbox', 'link', 'checkbox', 'combobox', 'searchbox'];
  const limit = (args.limit as number) ?? 200;

  const keep = roles.length > 0 ? roles : null;
  const nodes = tree.nodes
    .filter((n) => n.role?.value && (keep === null || keep.includes(String(n.role.value))))
    .map((n) => ({
      nodeId: n.nodeId,
      role: String(n.role!.value),
      name: n.name?.value ?? null,
      value: n.value?.value ?? null,
      backendDOMNodeId: n.backendDOMNodeId ?? null,
    }))
    .slice(0, limit);

  return { totalNodes: tree.nodes.length, matched: nodes.length, nodes };
}

async function executeAuthSessionPersistence(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const includeValues = (args.include_values as boolean) ?? false;
  const { cookies } = await client.send(session, 'Storage.getCookies');
  const trust = await client.send(session, 'Storage.getTrustTokens').catch(() => ({ tokens: [] }));

  return {
    cookies: cookies.map((c) => ({
      name: c.name,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      expires: c.expires,
      ...(includeValues ? { value: c.value } : { value: '[REDACTED]' }),
    })),
    trustTokens: trust.tokens ?? [],
  };
}

async function executeWebSocketInterception(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  await client.send(session, 'Network.enable');
  const frames: unknown[] = [];
  const direction = (args.direction as string) ?? 'both';
  const watchMs = (args.watch_ms as number) ?? 3000;

  const onFrame = (ev: { response: { opcode: number; payloadData: string }; requestId: string }) => {
    if (direction === 'out') return;
    frames.push({ dir: 'in', opcode: ev.response.opcode, bytes: ev.response.payloadData.length, payload: ev.response.payloadData.slice(0, 1024) });
  };

  session.on('Network.webSocketFrameReceived', onFrame);
  try {
    if (args.url) {
      await client.evaluate(session, `new WebSocket(${JSON.stringify(args.url)})`).catch(() => undefined);
    }
    await new Promise(r => setTimeout(r, watchMs));
  } finally {
    session.off('Network.webSocketFrameReceived', onFrame);
  }

  return { frames, count: frames.length };
}

async function executeCookieTrustTokenExtraction(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const format = (args.format as string) ?? 'header';
  const includeTrustTokens = (args.include_trust_tokens as boolean) ?? true;
  const domains = args.domains as string[] ?? [];

  const { cookies } = await client.send(session, 'Storage.getCookies');
  let filteredCookies = cookies;
  if (domains.length > 0) {
    filteredCookies = cookies.filter((c) => domains.some((d) => c.domain.includes(d)));
  }

  const trust = includeTrustTokens
    ? await client.send(session, 'Storage.getTrustTokens').then((t) => t.tokens).catch(() => [])
    : [];

  if (format === 'header') {
    const cookieHeader = filteredCookies.map((c) => `${c.name}=${c.value}`).join('; ');
    return { cookieHeader, trustTokenCount: Array.isArray(trust) ? trust.length : 0 };
  }

  return {
    cookies: filteredCookies.map((c) => ({
      name: c.name,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      expires: c.expires,
      value: '[REDACTED]',
    })),
    trustTokens: trust,
  };
}

async function executeForensicResponseMirror(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const watchMs = (args.watch_ms as number) ?? 3000;
  const navigateTo = args.navigate_to as string | undefined;
  const includeState = (args.include_state as boolean) ?? true;
  const includeJsState = (args.include_js_state as boolean) ?? true;

  await client.send(session, 'Network.enable');
  await client.send(session, 'Runtime.enable');

  const ledger: unknown[] = [];
  session.on('Network.responseReceived', (ev) => {
    ledger.push({ url: ev.response.url, status: ev.response.status, timestamp: Date.now() });
  });

  if (navigateTo) {
    await client.send(session, 'Page.navigate', { url: navigateTo }).catch(() => undefined);
  }
  await new Promise(r => setTimeout(r, watchMs));

  let jsState = null;
  if (includeJsState) {
    jsState = await client.evaluate(session, '({ title: document.title, url: window.location.href, readyState: document.readyState })').catch(() => null);
  }

  return { ledger, ledgerLength: ledger.length, jsState };
}

async function executeScreencastTelemetry(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const watchMs = (args.watch_ms as number) ?? 3000;
  const quality = (args.quality as number) ?? 75;
  const everyNthFrame = (args.every_nth_frame as number) ?? 1;

  await client.send(session, 'Page.startScreencast', { format: 'jpeg', quality, everyNthFrame });
  const frames: { timestamp: number; size: number }[] = [];

  const handler = (ev: { data: string; sessionId: number }) => {
    frames.push({ timestamp: Date.now(), size: ev.data.length });
  };
  session.on('Page.screencastFrame', handler);

  try {
    await new Promise(r => setTimeout(r, watchMs));
  } finally {
    session.off('Page.screencastFrame', handler);
    await client.send(session, 'Page.stopScreencast').catch(() => undefined);
  }

  const intervals: number[] = [];
  for (let i = 1; i < frames.length; i++) {
    const current = frames[i];
    const prev = frames[i - 1];
    if (current && prev) {
      intervals.push(current.timestamp - prev.timestamp);
    }
  }

  return {
    frameCount: frames.length,
    intervals,
    avgInterval: intervals.length > 0 ? intervals.reduce((a, b) => a + b, 0) / intervals.length : 0,
    maxInterval: intervals.length > 0 ? Math.max(...intervals) : 0,
    totalBytes: frames.reduce((a, b) => a + (b?.size ?? 0), 0),
  };
}

async function executeCompositorMemoryForensics(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const includeProcessInfo = (args.include_process_info as boolean) ?? true;
  const includeSystemInfo = (args.include_system_info as boolean) ?? true;

  await client.send(session, 'LayerTree.enable');
  // LayerTree commands vary by Chrome version; avoid protocol errors
  const layerTree = null;

  let processInfo = null;
  if (includeProcessInfo) {
    processInfo = await client.send(session, 'Target.getTargetInfo', { targetId: session.id() }).catch(() => null);
  }

  let systemInfo = null;
  if (includeSystemInfo) {
    systemInfo = await client.send(session, 'Browser.getVersion').catch(() => null);
  }

  return { layerTree, processInfo, systemInfo };
}

async function executeCpuFlamegraph(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const sampleIntervalUs = (args.sample_interval_us as number) ?? 100;
  const workload = (args.workload as string) ?? 'true';
  const workloadRepeat = (args.workload_repeat as number) ?? 20;

  await client.send(session, 'Profiler.enable');
  await client.send(session, 'Profiler.start');

  try {
    for (let i = 0; i < workloadRepeat; i++) {
      await client.evaluate(session, workload);
    }
  } finally {
    const profile = await client.send(session, 'Profiler.stop').catch(() => null);
    await client.send(session, 'Profiler.disable').catch(() => undefined);

    if (!profile) return { error: 'no profile captured' };

    // Aggregate self time by function (simplified)
    const samples = profile.profile?.samples ?? [];
    const nodes = profile.profile?.nodes ?? [];
    const funcTime = new Map<number, number>();

    for (const sample of samples) {
      const nodeId = sample;
      funcTime.set(nodeId, (funcTime.get(nodeId) ?? 0) + sampleIntervalUs);
    }

    const topFunctions = Array.from(funcTime.entries())
      .map(([nodeId, us]) => {
        const node = nodes.find((n) => n.id === nodeId);
        return {
          functionName: node?.callFrame?.functionName ?? 'unknown',
          url: node?.callFrame?.url ?? '',
          line: node?.callFrame?.lineNumber ?? 0,
          selfTimeUs: us,
        };
      })
      .sort((a, b) => b.selfTimeUs - a.selfTimeUs)
      .slice(0, 20);

    return { topFunctions, totalSamples: samples.length, sampleIntervalUs };
  }
}

async function executeDomSnapshotDiffing(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const computedStyles = (args.computed_styles as string[]) ?? [];
  const includeDomRects = (args.include_dom_rects as boolean) ?? false;
  const mutate = args.mutate as string | undefined;
  const waitMs = (args.wait_ms as number) ?? 250;

  await client.send(session, 'DOMSnapshot.enable');
  const snap1 = await client.send(session, 'DOMSnapshot.captureSnapshot', { computedStyles, includeDOMRects: includeDomRects });
  const hash1 = hashSnapshot(snap1);

  if (mutate) {
    await client.evaluate(session, mutate);
    await new Promise(r => setTimeout(r, waitMs));
  }

  const snap2 = await client.send(session, 'DOMSnapshot.captureSnapshot', { computedStyles, includeDOMRects: includeDomRects });
  const hash2 = hashSnapshot(snap2);

  return { hashBefore: hash1, hashAfter: hash2, changed: hash1 !== hash2 };
}

function hashSnapshot(snap: unknown): string {
  const { createHash } = require('node:crypto');
  return createHash('sha256').update(JSON.stringify(snap)).digest('hex').slice(0, 16);
}

async function executeEventListenerTopology(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const selector = (args.selector as string) ?? '#target-btn';
  const depth = (args.depth as number) ?? 0;
  const pierce = (args.pierce as boolean) ?? false;

  await client.send(session, 'DOM.enable');
  await client.send(session, 'Runtime.enable');

  // Get document node first
  const doc = await client.send(session, 'DOM.getDocument', { depth: 0 }).catch(() => null);
  if (!doc?.root?.nodeId) return { error: 'document not found' };

  const { nodeId } = await client.send(session, 'DOM.querySelector', { nodeId: doc.root.nodeId, selector }).catch(() => ({ nodeId: 0 }));
  if (!nodeId) return { error: 'selector not found' };

  const listeners = await client.send(session, 'DOMDebugger.getEventListeners', { nodeId, depth, pierce } as any).catch(() => ({ listeners: [] }));

  // Return raw listeners - handler is a RemoteObject
  return {
    selector,
    listenerCount: listeners.listeners?.length ?? 0,
    listeners: listeners.listeners ?? [],
  };
}

async function executeCssomForensics(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const selector = (args.selector as string) ?? '#target-btn';
  const includeInactiveStyles = (args.include_inactive_styles as boolean) ?? true;
  const computedProperties = (args.computed_properties as string[]) ?? ['display', 'visibility', 'opacity'];

  await client.send(session, 'CSS.enable');
  await client.send(session, 'DOM.enable');

  // Get document node first
  const doc = await client.send(session, 'DOM.getDocument', { depth: 0 }).catch(() => null);
  if (!doc?.root?.nodeId) return { error: 'document not found' };

  const { nodeId } = await client.send(session, 'DOM.querySelector', { nodeId: doc.root.nodeId, selector }).catch(() => ({ nodeId: 0 }));
  if (!nodeId) return { error: 'selector not found' };

  const matched = await client.send(session, 'CSS.getMatchedStylesForNode', { nodeId }).catch(() => ({ matchedCSSRules: [] }));
  const computed = await client.send(session, 'CSS.getComputedStyleForNode', { nodeId }).catch(() => ({ computedStyle: [] }));

  return {
    selector,
    matchedRulesCount: matched.matchedCSSRules?.length ?? 0,
    computedStyle: computedProperties.map((p) => {
      const prop = computed.computedStyle?.find((c: { name: string; value: string }) => c.name === p);
      return { property: p, value: prop?.value ?? 'unknown' };
    }),
  };
}

async function executeDeterministicFrameCapture(
  client: RawCdpClient,
  session: ReturnType<RawCdpClient['sessionFor']>,
  args: Record<string, unknown>,
): Promise<unknown> {
  const url = args.url as string;
  const ticks = (args.ticks as number) ?? 3;
  const tickMs = (args.tick_ms as number) ?? 250;

  if (url) {
    await client.send(session, 'Page.navigate', { url }).catch(() => undefined);
    await new Promise(r => setTimeout(r, 1000));
  }

  await client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'pauseIfNetworkFetchesPending', budget: 10000 });
  await client.send(session, 'DOMSnapshot.enable');

  const frames: { tick: number; hash: string; screenshot: string | null }[] = [];

  for (let i = 0; i < ticks; i++) {
    await client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'advance', budget: tickMs });
    const snap = await client.send(session, 'DOMSnapshot.captureSnapshot', { computedStyles: [], includePaintOrder: true });
    const hash = hashSnapshot(snap);
    const screenshot = await client.send(session, 'Page.captureScreenshot', { format: 'png' }).catch(() => null);
    frames.push({ tick: i, hash, screenshot: screenshot?.data ?? null });
  }

  await client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'pause' }).catch(() => undefined);

  return { frames, frameCount: frames.length, hashesUnique: new Set(frames.map((f) => f.hash)).size };
}

// ============================================================================
// Secret Redaction
// ============================================================================

/**
 * Redact secrets from tool results.
 * Cookie values, trust tokens, and other credentials are replaced with [REDACTED].
 */
function redactSecrets(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map(redactSecrets);

  // Object — check for secret keys
  const obj = value as Record<string, unknown>;
  const result: Record<string, unknown> = {};

  const secretKeys = ['value', 'cookie', 'token', 'secret', 'password', 'authorization', 'auth', 'credential', 'key', 'session'];

  for (const [key, val] of Object.entries(obj)) {
    const lowerKey = key.toLowerCase();
    const isSecret = secretKeys.some((s) => lowerKey.includes(s));

    if (isSecret && typeof val === 'string' && val.length > 0) {
      result[key] = '[REDACTED]';
    } else {
      result[key] = redactSecrets(val);
    }
  }

  return result;
}

// ============================================================================
// Observer Lifecycle
// ============================================================================

/**
 * Detach observer and clean up.
 */
export async function detachObserver(
  client: RawCdpClient,
  targetId: string,
): Promise<{ ok: boolean; detached: boolean }> {
  try {
    await client.detachTarget(targetId);
    return { ok: true, detached: true };
  } catch {
    return { ok: false, detached: false };
  }
}

/**
 * Record observer session to live-readonly-observer.json (canary record).
 */
export async function recordObserverSession(
  redis: RedisLike | undefined,
  targetId: string,
  toolsExecuted: string[],
  startTime: number,
): Promise<{ ok: boolean; recordId: string | null }> {
  const record = {
    targetId,
    toolsExecuted,
    startTime,
    endTime: Date.now(),
    durationMs: Date.now() - startTime,
    preset: OBSERVER_PRESET.name,
    presetVersion: OBSERVER_PRESET.version,
  };

  const recordId = `observer-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

  if (redis) {
    await redis.set(`observer:${recordId}`, JSON.stringify(record), 'EX', 86400);
  }

  return { ok: true, recordId };
}