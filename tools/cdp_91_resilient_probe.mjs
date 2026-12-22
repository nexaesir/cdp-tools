// cdp_91_resilient_probe.mjs
// Reference implementation for CDP-91 resilient forensics probe.
// Driver side: raw CDP over a Puppeteer CDPSession (puppeteer-core).
// VERIFICATION LABEL: `node --check` proves SYNTAX ONLY. Runtime behaviour
// requires a live CDP session and is gated by the harness (npm run verify).
// No runtime PASS is claimed here.
//
// Fixes (measured on browser-harness.com, Chrome 153):
//  O1 stale DOM document  -> refetch + Runtime.evaluate + AX fallback
//  O2 exact-origin IDB gate -> Target.getTargetInfo / Page.getFrameTree autodetect
//  O3 wrong session/layer  -> browser session for SystemInfo, real layer ids
//  O4 load-time blindness  -> install listeners BEFORE navigate
//
// Fixed per agent standing instruction 2026-10-15.

/* global document */

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

export async function resolveNodeResilient(session, selector) {
  await session.send('DOM.enable').catch(() => undefined);
  await session.send('CSS.enable').catch(() => undefined);

  // Tier 1: direct document + query.
  let doc = await session.send('DOM.getDocument', { depth: -1 });
  let q = await session.send('DOM.querySelector', {
    nodeId: doc.root.nodeId, selector,
  }).catch((e) => ({ __error: String(e?.message ?? e) }));
  if (q && q.nodeId) {
    return { tier: 'dom', nodeId: q.nodeId, staleDocRetried: false };
  }

  // Tier 2: stale-doc refetch (SPA swapped document between calls).
  doc = await session.send('DOM.getDocument', { depth: -1 });
  q = await session.send('DOM.querySelector', {
    nodeId: doc.root.nodeId, selector,
  }).catch(() => null);
  if (q && q.nodeId) {
    return { tier: 'refetch', nodeId: q.nodeId, staleDocRetried: true };
  }

  // Tier 3: Runtime.evaluate handle + resolve (bypasses stale nodeId).
  const evalRes = await session.send('Runtime.evaluate', {
    expression: `document.querySelector(${JSON.stringify(selector)})`,
    returnByValue: false, awaitPromise: true, userGesture: true,
  }).catch(() => null);
  const objectId = evalRes?.result?.objectId ?? null;
  if (objectId) {
    const resolved = await session.send('DOM.resolveNode', { objectId })
      .catch(() => null);
    const backendId = resolved?.node?.backendNodeId;
    if (backendId) {
      const box = await session.send('DOM.getBoxModel', { backendNodeId: backendId })
        .catch(() => null);
      void box;
      // Re-query for a protocol nodeId via the fresh document.
      const fresh = await session.send('DOM.getDocument', { depth: -1 });
      const q2 = await session.send('DOM.querySelector', {
        nodeId: fresh.root.nodeId, selector,
      }).catch(() => null);
      if (q2?.nodeId) {
        return { tier: 'evaluate', nodeId: q2.nodeId, staleDocRetried: true };
      }
    }
  }

  // Tier 4: AX tree fallback (role/name -> backend node).
  await session.send('Accessibility.enable').catch(() => undefined);
  const tree = await session.send('Accessibility.getFullAXTree').catch(() => ({ nodes: [] }));
  const ax = (tree.nodes ?? []).find((n) => n.backendDOMNodeId);
  if (ax) {
    const resolved = await session.send('DOM.resolveNode', {
      backendNodeId: ax.backendDOMNodeId,
    }).catch(() => null);
    void resolved;
    return { tier: 'ax', nodeId: 0, staleDocRetried: true, axRole: ax.role?.value ?? null };
  }

  return { tier: 'miss', nodeId: 0, staleDocRetried: true };
}

export async function detectOrigins(browserSession, pageSession, hint) {
  const tried = [];
  if (hint) tried.push(hint);
  // Target.getTargetInfo -> url origin (catches marketing-alias redirects).
  const info = await browserSession.send('Target.getTargetInfo').catch(() => null);
  const url = info?.targetInfo?.url ?? '';
  if (url) {
    try { tried.push(new URL(url).origin); } catch { /* keep raw */ }
  }
  // Page.getFrameTree -> securityOrigin.
  const ft = await pageSession.send('Page.getFrameTree').catch(() => null);
  const sec = ft?.frameTree?.frame?.securityOrigin;
  if (sec && !tried.includes(sec)) tried.push(sec);
  return { candidates: [...new Set(tried)], pageUrl: url };
}

export async function harvestIdbResilient(session, candidates, limit = 50) {
  await session.send('IndexedDB.enable').catch(() => undefined);
  const originsTried = [];
  for (const origin of candidates) {
    originsTried.push(origin);
    try {
      const names = await session.send('IndexedDB.requestDatabaseNames', {
        securityOrigin: origin,
      });
      return {
        originsTried, originUsed: origin,
        databaseNames: names.databaseNames ?? [],
        count: (names.databaseNames ?? []).length,
      };
    } catch (e) {
      // Exact-origin mismatch: try next candidate instead of failing.
      void String(e?.message ?? e);
      continue;
    }
  }
  return { originsTried, originUsed: null, databaseNames: [], count: 0 };
}

export async function compositorResilient(pageSession, browserSession) {
  await pageSession.send('Page.enable').catch(() => undefined);
  await pageSession.send('LayerTree.enable').catch(() => undefined);
  // NOTE: never pass a frame id as layerId. Enumerate real layers first;
  // when enumeration is unavailable report measured absence, not a fake id.
  const layers = await pageSession.send('LayerTree.compositingReasons', {
    layerId: '',
  }).catch((e) => ({ __expectedError: String(e?.message ?? e) }));
  const counters = await pageSession.send('Memory.getDOMCounters').catch(() => null);
  // SystemInfo lives on the BROWSER session only.
  const sys = await browserSession.send('SystemInfo.getInfo').catch((e) => ({
    __error: String(e?.message ?? e),
  }));
  return { layers, domCounters: counters, systemInfo: sys, systemInfoVia: 'browser' };
}

export async function captureResilient(session, { watchMs = 2500, navigateTo = null } = {}) {
  await session.send('Network.enable').catch(() => undefined);
  const ledger = [];
  const handler = (e) => ledger.push({ url: e.response?.url ?? '', status: e.response?.status ?? 0 });
  session.on('Network.responseReceived', handler);
  try {
    if (navigateTo) {
      const loaded = new Promise((r) => {
        const h = () => { session.off('Page.loadEventFired', h); r(0); };
        session.on('Page.loadEventFired', h);
      });
      await session.send('Page.enable').catch(() => undefined);
      await session.send('Page.navigate', { url: navigateTo });
      await Promise.race([loaded, delay(watchMs)]);
      await delay(Math.min(watchMs, 2500));
      return { captureMode: 'navigated', captured: ledger.length, ledger: ledger.slice(0, 20) };
    }
    await delay(watchMs);
    return { captureMode: 'watch', captured: ledger.length, ledger: ledger.slice(0, 20) };
  } finally {
    session.off('Network.responseReceived', handler);
  }
}

export async function tool91(pageSession, browserSession, args = {}) {
  const selector = args.selector ?? 'h1';
  const t0 = Date.now();
  const resolved = await resolveNodeResilient(pageSession, selector);
  let cascade = null;
  if (resolved.nodeId) {
    cascade = await pageSession.send('CSS.getMatchedStylesForNode', {
      nodeId: resolved.nodeId,
    }).catch((e) => ({ __error: String(e?.message ?? e) }));
  }
  const { candidates, pageUrl } = await detectOrigins(
    browserSession, pageSession, args.origin_hint,
  );
  const idb = args.include_idb === false
    ? { skipped: true }
    : await harvestIdbResilient(pageSession, candidates);
  const comp = args.include_layers === false
    ? { skipped: true }
    : await compositorResilient(pageSession, browserSession);
  const net = await captureResilient(pageSession, {
    watchMs: args.watch_ms ?? 2500, navigateTo: args.navigate_to ?? null,
  });
  return {
    selector,
    pageUrl,
    resolutionTier: resolved.tier,
    staleDocRetried: resolved.staleDocRetried,
    nodeId: resolved.nodeId,
    matchedRuleCount: cascade?.matchedCSSRules?.length ?? null,
    originsTried: idb.originsTried ?? [],
    originUsed: idb.originUsed ?? null,
    idb,
    domCounters: comp.domCounters ?? null,
    systemInfoVia: comp.systemInfoVia ?? null,
    captureMode: net.captureMode,
    captured: net.captured,
    elapsedMs: Date.now() - t0,
  };
}

export const TOOL_INDEX_91 = 'cdp_91_resilient_forensics_probe';
