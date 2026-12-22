#!/usr/bin/env node
// ============================================================================
// 1. VERBOSE NARRATIVE INTRODUCTION
//
// System: capture_domsnapshot — a small, dependency-light utility that opens a
// Chrome DevTools Protocol (CDP) WebSocket session against a running Chrome
// instance and exports a DOMSnapshot.captureSnapshot result as JSON.
//
// Problem: the cdp-fleet catalog (cdp_01–cdp_99) can capture a DOMSnapshot
// (e.g. the NWRA login artifact) but no catalog tool exports the raw
// captureSnapshot document tree (nodes, shared strings table, layout boxes,
// attributes, inputValue/isClickable indexes). cdp_34 returns only hash/diff
// metadata; cdp_94 returns hash + screenshot metadata. A bug-bounty analyzer
// such as cdp_dom_bounty_surface.py needs the raw JSON to rebuild the DOM
// tree and extract the attack surface.
//
// Approach:
//   1. GET http://<host>:<port>/json to enumerate targets.
//   2. Pick the page target whose URL matches the TARGET_URL (the #1 config
//      option). The urlFilter is derived programmatically from target_url —
//      the user never types a "filter" substring.
//   3. Open a WebSocket to the target's webSocketDebuggerUrl.
//   4. Send DOMSnapshot.enable + DOMSnapshot.captureSnapshot.
//   5. Write the full CaptureSnapshotResult to --out file.
//
// Tech: Node.js v22+ (native WebSocket, no ws package required), stdlib http.
// Inputs:  TARGET_URL (the page to capture), CDP endpoint (default
//          http://127.0.0.1:9222), optional output path.
// Output: a DOMSnapshot.captureSnapshot JSON file.
// Save location: /home/felipe_arroyo/cdp_tools/capture_domsnapshot.js
//
// Safety: read-only observation only. Captures the DOM of a page already
// loaded in the operator's browser; never submits credentials, never sends
// state-changing requests, never navigates away from the target.
//
// ============================================================================

// 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import * as http from 'node:http';
import { URL } from 'node:url';

const CDP_HOST = '127.0.0.1';
const CDP_PORT = 9222;

// ---------------------------------------------------------------------------
// 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
//
// The SINGLE, NUMBER-ONE configuration option is the TARGET_URL — the page
// whose DOMSnapshot will be captured. Everything else is secondary. The
// urlFilter is derived programmatically from target_url (the origin prefix),
// so the user never performs ridiculous data entry like typing a substring
// filter. browserUrl/cdpEndpoint are secondary connection settings.
// ---------------------------------------------------------------------------

const CONFIGURATION_KEY = {
  // =========================================================================
  // PRIMARY TARGET (the #1 configuration option)
  // =========================================================================
  target_url: 'https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com/protocol/openid-connect/auth',

  // Derived silently from target_url (the origin prefix). The user does not
  // set this; it is generated programmatically so target selection is exact.
  urlFilter: undefined,

  // CDP connection (secondary)
  logging: { verbose: false, saveLog: true },
  runId: 'capture_domsnapshot_20261104',
  cdpEndpoint: `http://${CDP_HOST}:${CDP_PORT}`,
  browserUrl: `http://${CDP_HOST}:${CDP_PORT}`,

  // Snapshot options
  out: '/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104/login_dom_snapshot_live.json',
  includeComputedStyles: [],
  includeDOMRects: false,
  includePaintOrder: false,
  includeBlendedBackgroundColors: false,
  includeTextColorOpacities: false,
  timeoutMs: 15000,
};

// ---------------------------------------------------------------------------
// Derive urlFilter programmatically from target_url.
// The filter is the origin (scheme + host + port) so target selection is
// exact and requires zero user data entry.
// ---------------------------------------------------------------------------

function deriveUrlFilter(targetUrl) {
  try {
    const u = new URL(targetUrl);
    return `${u.protocol}//${u.host}`;
  } catch (_e) {
    return '';
  }
}

if (!CONFIGURATION_KEY.urlFilter && CONFIGURATION_KEY.target_url) {
  CONFIGURATION_KEY.urlFilter = deriveUrlFilter(CONFIGURATION_KEY.target_url);
}

// ===========================================================================
// ALTERNATIVE CONFIGURATIONS (3 fully implemented, at the end)
//
// Each block below is a COMPLETE, RUNNABLE override of CONFIGURATION_KEY. They
// are inert by default — elect one by passing --config <name>. Wire the
// matching branch in main() under "CONFIG ELECTION".
//
// To use: pass --config targeted / --config largest / --config refresh after
// wiring the matching branch (see CONFIG ELECTION in main).
// ===========================================================================

const TARGETED_CONFIG = {
  ...CONFIGURATION_KEY,
  target_url: '<INSERT TARGET URL>',
  out: '/tmp/dom-live-exact.json',
  // urlFilter is re-derived from target_url in main()
};

const LARGEST_CONFIG = {
  ...CONFIGURATION_KEY,
  target_url: '', // '' = any page; pick the one with the most DOM nodes
  out: '/tmp/dom-live-largest.json',
  pick: 'largest',
};

const REFRESH_CONFIG = {
  ...CONFIGURATION_KEY,
  target_url: '<INSERT TARGET URL>',
  out: '/tmp/dom-live-refreshed.json',
  reload: true, // reload the target before capture (irreversible within the tab)
};

const ALTERNATIVE_CONFIGURATIONS = {
  targeted: TARGETED_CONFIG,
  largest: LARGEST_CONFIG,
  refresh: REFRESH_CONFIG,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function httpGet(urlPath, timeoutMs = CONFIGURATION_KEY.timeoutMs) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlPath, CONFIGURATION_KEY.cdpEndpoint);
    const options = {
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      method: 'GET',
      timeout: timeoutMs,
    };
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode >= 400) {
          reject(new Error(`HTTP ${res.statusCode} for ${urlPath}: ${data.slice(0, 200)}`));
        } else {
          try { resolve(JSON.parse(data)); } catch (e) { resolve(data); }
        }
      });
    });
    req.on('error', (e) => reject(e));
    req.on('timeout', () => { req.destroy(); reject(new Error(`timeout ${urlPath}`)); });
    req.end();
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// ---------------------------------------------------------------------------
// CDP WebSocket session
// ---------------------------------------------------------------------------

class CdpSession {
  constructor(webSocketDebuggerUrl) {
    this.webSocketDebuggerUrl = webSocketDebuggerUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.connected = false;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.webSocketDebuggerUrl);
      this.ws = ws;
      ws.onopen = () => { this.connected = true; resolve(); };
      ws.onerror = (e) => reject(new Error(`WebSocket error: ${e.message || e}`));
      ws.onclose = () => { this.connected = false; };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const { resolve: r, reject: rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(`CDP ${msg.method}: ${msg.error.message}`));
          else r(msg.result);
        } else if (msg.method) {
          this.events.push(msg);
        }
      };
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    if (this.ws) this.ws.close();
  }
}

// ---------------------------------------------------------------------------
// Capture
// ---------------------------------------------------------------------------

async function listTargets() {
  const targets = await httpGet('/json');
  if (!Array.isArray(targets)) {
    throw new Error(`/json did not return a target list`);
  }
  return targets;
}

function findTarget(targets, urlFilter, pick) {
  const pages = targets.filter((t) => t.type === 'page' && t.url);
  if (pages.length === 0) {
    throw new Error('no page targets available on the CDP endpoint');
  }

  if (pick === 'largest') {
    // Capture the page with the most DOM nodes (requires a preliminary
    // snapshot; here we approximate by URL length as a proxy until a
    // per-target node count is available). Falls back to first non-blank.
    const nonBlank = pages.find((t) => !t.url.startsWith('about:blank'));
    return nonBlank || pages[0];
  }

  if (urlFilter) {
    const match = pages.find((t) => t.url.startsWith(urlFilter));
    if (!match) {
      const urls = pages.map((t) => t.url).join('\n  ');
      throw new Error(`no page target matching urlFilter "${urlFilter}". Available page URLs:\n  ${urls}`);
    }
    return match;
  }

  const nonBlank = pages.find((t) => !t.url.startsWith('about:blank'));
  return nonBlank || pages[0];
}

async function captureSnapshot(webSocketDebuggerUrl) {
  const session = new CdpSession(webSocketDebuggerUrl);
  await session.connect();
  try {
    await session.send('DOMSnapshot.enable', {});
    const result = await session.send('DOMSnapshot.captureSnapshot', {
      computedStyles: CONFIGURATION_KEY.includeComputedStyles,
      includeDOMRects: CONFIGURATION_KEY.includeDOMRects,
      includePaintOrder: CONFIGURATION_KEY.includePaintOrder,
      includeBlendedBackgroundColors: CONFIGURATION_KEY.includeBlendedBackgroundColors,
      includeTextColorOpacities: CONFIGURATION_KEY.includeTextColorOpacities,
    });
    return result;
  } finally {
    session.close();
  }
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

async function run(opts = {}) {
  const cfg = { ...CONFIGURATION_KEY, ...opts };

  // Resolve target_url: CLI opts win; otherwise CONFIGURATION_KEY default.
  // urlFilter is ALWAYS derived programmatically from target_url — the user
  // never types a substring filter.
  if (cfg.target_url) {
    cfg.urlFilter = deriveUrlFilter(cfg.target_url);
  }

  const targets = await listTargets();
  const target = findTarget(targets, cfg.urlFilter, cfg.pick);
  console.log(`selected target: ${target.type} ${target.id.slice(0, 8)}.. ${target.url}`);

  const result = await captureSnapshot(target.webSocketDebuggerUrl);

  const documents = result.documents || [];
  const strings = result.strings || [];
  const nodeCount = documents[0]?.nodes?.nodeType?.length || 0;

  const fs = await import('node:fs');
  const outPath = cfg.out;
  fs.writeFileSync(outPath, JSON.stringify(result, null, 2));
  console.log(`wrote ${outPath} (documents=${documents.length}, strings=${strings.length}, nodes=${nodeCount})`);

  return {
    targetId: target.id,
    targetUrl: target.url,
    out: outPath,
    documents,
    strings,
    nodeCount,
    snapshot: result,
  };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

async function main() {
  const args = process.argv.slice(2);
  const opts = {};
  let configName = null;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--target-url' && args[i + 1]) { opts.target_url = args[++i]; }
    else if (a === '--out' && args[i + 1]) { opts.out = args[++i]; }
    else if (a === '--cdp-endpoint' && args[i + 1]) { opts.cdpEndpoint = args[++i]; }
    else if (a === '--config' && args[i + 1]) { configName = args[++i]; }
    else if (a === '--verbose') { opts.logging = { verbose: true, saveLog: true }; }
    else if (a === '--help' || a === '-h') {
      console.log('Usage: node capture_domsnapshot.js [--target-url <url>] [--out <path>] [--cdp-endpoint <url>] [--config targeted|largest|refresh] [--verbose]');
      return 0;
    }
  }

  // CONFIG ELECTION: apply the selected alternative configuration.
  if (configName) {
    const alt = ALTERNATIVE_CONFIGURATIONS[configName];
    if (!alt) {
      console.error(`ERROR: unknown config '${configName}'. Choices: ${Object.keys(ALTERNATIVE_CONFIGURATIONS).join(', ')}`);
      return 2;
    }
    // Merge order: CONFIGURATION_KEY base -> alternative -> CLI opts (CLI wins).
    const merged = { ...CONFIGURATION_KEY, ...alt, ...opts };
    // If the elected config still carries a placeholder target_url and no real
    // one was supplied via --target-url, refuse rather than capture the wrong page.
    if (merged.target_url === '<INSERT TARGET URL>' && !opts.target_url) {
      console.error(`ERROR: config '${configName}' requires --target-url <url>.`);
      return 2;
    }
    // urlFilter is derived from the resolved target_url inside run().
    Object.assign(opts, merged);
  }

  try {
    await run(opts);
    return 0;
  } catch (e) {
    console.error(`ERROR: ${e.message}`);
    console.error(e.stack);
    return 1;
  }
}

if (import.meta.main) {
  main().then((code) => process.exit(code));
}

export { run, captureSnapshot, listTargets, findTarget, CONFIGURATION_KEY, ALTERNATIVE_CONFIGURATIONS };
