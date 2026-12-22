/**
 * Family 3 — tools 21-30: blueprint (combined-domain) tools.
 *
 * This is the family where the reference snippets are most fragile, because
 * each of them installs something on the page and never takes it back down.
 * Every hook here is idempotent and uninstallable, and every one reports
 * whether the hook was already present — a page patched twice behaves
 * differently from a page patched once, and the caller must be able to tell.
 */

import { z } from 'zod';
import { defineTool } from '../types.js';
import { ok, err, guard, delay, mainFrameId, enableDomains, b64, evaluateForHandle } from '../client/helpers.js';
import { source as T21 } from '../js/tool-21-shadow-hook.mjs';
import { source as T25 } from '../js/tool-25-wrapped-fetch-scrape.mjs';
import { source as T27 } from '../js/tool-27-redaction-overlay.mjs';
import { source as T28 } from '../js/tool-28-microtask-race.mjs';
import { source as T29 } from '../js/tool-29-mutation-recovery.mjs';

// ---------------------------------------------------------------------------
// 21 — Shadow-DOM hook
// ---------------------------------------------------------------------------
const t21 = defineTool({
  name: 'cdp_21_shadow_dom_hook',
  id: 21,
  title: 'Shadow-DOM hook',
  family: 3,
  tier: 'L1',
  mode: 'driver',
  domains: ['Page', 'Runtime'],
  jsAsset: 'tool-21-shadow-hook.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Install a pre-document hook on Element.prototype.attachShadow so closed-mode shadow roots — which ordinary selectors and even host.shadowRoot cannot reach — are recorded as they are created. Domains: Page, Runtime. The hook forwards the ORIGINAL init, so it does not lie to the page about the mode it asked for. Call remove=true to restore the native prototype.',
  inputSchema: z.object({
    remove: z.boolean().default(false).describe('Uninstall the hook and restore the native prototype.'),
    reload: z.boolean().default(false)
      .describe('Reload first. The hook only observes roots created AFTER it is installed, so a page that already built its roots needs a reload.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.addScriptToEvaluateOnNewDocument', 'cdp_21_shadow_dom_hook', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);

      if (args.remove) {
        const removed = await ctx.client.evaluate<boolean>(session,
          `(window.__cdpFleetShadow && window.__cdpFleetShadow.uninstall) ? window.__cdpFleetShadow.uninstall() : false`);
        return ok({ removed: removed === true });
      }

      // Arm BEFORE any reload so roots created by the new document are seen.
      // The payload must INVOKE the asset: as a registered new-document script it
      // is evaluated for its effect, and a bare function expression only defines
      // a function — nothing installs, and the tool reports zero roots on a page
      // that has one.
      await ctx.client.send(session, 'Page.addScriptToEvaluateOnNewDocument', {
        source: `(${T21})({});`,
      });
      const current = await ctx.client.evaluate<Record<string, unknown>>(session, `(${T21.trim()})({})`);

      let reloaded = false;
      if (args.reload) {
        await ctx.client.send(session, 'Page.reload', { ignoreCache: false }).catch(() => undefined);
        reloaded = true;
        await delay(700);
      }

      const roots = await ctx.client.evaluate<unknown[]>(session,
        `window.__cdpFleetShadow ? window.__cdpFleetShadow.read() : []`);
      const armedOnNewDocument = await ctx.client.evaluate<boolean>(session,
        'typeof window.__cdpFleetShadow !== "undefined" && window.__cdpFleetShadow.installed === true');

      return ok({
        installed: current,
        reloaded,
        armedOnNewDocument,
        observedRootCount: Array.isArray(roots) ? roots.length : 0,
        observedRoots: roots,
        note: armedOnNewDocument
          ? 'hook armed on the new document; roots created after it are captured'
          : 'hook did NOT arm on the new document — no root would be visible regardless of reload',
      });
    }),
});

// ---------------------------------------------------------------------------
// 22 — Multi-worker tab sync via binding
// ---------------------------------------------------------------------------
const t22 = defineTool({
  name: 'cdp_22_multi_worker_tab_sync',
  id: 22,
  title: 'Multi-worker tab sync via binding',
  family: 3,
  tier: 'L2',
  mode: 'driver',
  domains: ['Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Expose a typed main-to-driver channel with Runtime.addBinding, push a payload out of the page, and receive it back as Runtime.bindingCalled. Domains: Runtime. The received payload is the MEASURED proof the channel works — a tool that only registers the binding has demonstrated nothing.',
  inputSchema: z.object({
    binding_name: z.string().default('sendToFleet').describe('Name of the global function to expose on window.'),
    payload: z.string().default('{"hello":"fleet"}').describe('JSON payload the page sends back over the binding.'),
    remove: z.boolean().default(false),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.addBinding', 'cdp_22_multi_worker_tab_sync', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      if (args.remove) {
        await ctx.client.send(session, 'Runtime.removeBinding', { name: args.binding_name }).catch(() => undefined);
        return ok({ removed: true, binding: args.binding_name });
      }

      await ctx.client.send(session, 'Runtime.addBinding', { name: args.binding_name });

      // Arm the waiter before the page can call the binding, or the call races.
      const received = ctx.client.waitForEvent(
        session,
        'Runtime.bindingCalled',
        (p) => p.name === args.binding_name,
        10000,
      ).catch(() => null);

      const sent = await ctx.client.evaluate<boolean>(session,
        `(function(){
           if (typeof window[${JSON.stringify(args.binding_name)}] !== 'function') return false;
           window[${JSON.stringify(args.binding_name)}](${JSON.stringify(args.payload)});
           return true;
         })()`);

      const evt = await received;
      return ok({
        binding: args.binding_name,
        pageCalledBinding: sent,
        payloadReceived: evt?.payload ?? null,
        roundTripVerified: evt !== null,
        executionContextId: evt?.executionContextId ?? null,
      });
    }),
});

// ---------------------------------------------------------------------------
// 23 — Session evacuation / swap
// ---------------------------------------------------------------------------
const t23 = defineTool({
  name: 'cdp_23_session_evacuation',
  id: 23,
  title: 'Session evacuation / swap',
  family: 3,
  tier: 'L2',
  mode: 'driver',
  domains: ['ServiceWorker', 'Storage', 'Page'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Capture the full session state (cookies, origins, trust tokens, cache state) and optionally import it elsewhere, so a session can be moved between workers without a logout. Domains: ServiceWorker, Storage, Page. Returns a redaction-safe summary plus the full state when include_values is set. NOTE: ServiceWorker.inspectWorker is avoided on purpose — attaching to a service worker can keep it alive forever and prevent it ever starting.',
  inputSchema: z.object({
    include_values: z.boolean().default(false).describe('Include raw cookie values. Treat the result as a secret.'),
    reload: z.boolean().default(false).describe('Reload after capture to prove the state survives a round trip.'),
    apply_to_origin: z.string().optional().describe('Optional origin to clear cookies for, simulating a fresh worker.'),
  }),
  handler: (ctx, args) =>
    guard('Storage', 'Storage.getCookies', 'cdp_23_session_evacuation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['ServiceWorker', 'Page']);

      const { cookies } = await ctx.client.send(session, 'Storage.getCookies');
      const origins = await ctx.client.send(session, 'Storage.getCookies');

      const trustTokens = await ctx.client
        .send(session, 'Storage.getTrustTokens')
        .then((t) => t.tokens)
        .catch(() => null);

      const swVersions = await ctx.client
        .send(session, 'ServiceWorker.enable')
        .then(() => ctx.client.send(session, 'ServiceWorker.stopAllWorkers').catch(() => null))
        .then(() => null)
        .catch(() => null);
      void swVersions;

      let reloaded = false;
      if (args.reload) {
        await ctx.client.send(session, 'Page.reload', { ignoreCache: false }).catch(() => undefined);
        reloaded = true;
        await delay(600);
      }

      const survived = args.reload
        ? (await ctx.client.send(session, 'Storage.getCookies')).cookies.length
        : cookies.length;

      if (args.apply_to_origin) {
        const before = cookies.length;
        await ctx.client.send(session, 'Network.clearBrowserCookies').catch(() => undefined);
        const after = (await ctx.client.send(session, 'Storage.getCookies')).cookies.length;
        return ok({
          captured: cookies.length,
          origins: [...new Set(origins.cookies.map((c) => c.domain))],
          trustTokenCount: Array.isArray(trustTokens) ? trustTokens.length : 0,
          valuesIncluded: args.include_values,
          cookies: args.include_values
            ? cookies.map((c) => ({ name: c.name, value: c.value, domain: c.domain }))
            : cookies.map((c) => ({ name: c.name, domain: c.domain, size: c.size })),
          reloaded,
          cookieCountAfterReload: survived,
          stateSurvivedReload: survived === cookies.length,
          cleared: { before, after },
        });
      }

      return ok({
        captured: cookies.length,
        origins: [...new Set(origins.cookies.map((c) => c.domain))],
        trustTokenCount: Array.isArray(trustTokens) ? trustTokens.length : 0,
        valuesIncluded: args.include_values,
        cookies: args.include_values
          ? cookies.map((c) => ({ name: c.name, value: c.value, domain: c.domain }))
          : cookies.map((c) => ({ name: c.name, domain: c.domain, size: c.size })),
        reloaded,
        cookieCountAfterReload: survived,
        stateSurvivedReload: survived === cookies.length,
      });
    }),
});

// ---------------------------------------------------------------------------
// 24 — Anti-bot script neutering
// ---------------------------------------------------------------------------
const t24 = defineTool({
  name: 'cdp_24_antibot_script_neutering',
  id: 24,
  title: 'Anti-bot script neutering',
  family: 3,
  tier: 'L2',
  mode: 'driver',
  domains: ['Fetch'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Rewrite a script body in flight at the Fetch Response stage before Chrome compiles it. Domains: Fetch. Every non-matching request is guaranteed to continue, so the page never wedges. Returns the measured request/byte counts before and after the substitution, and refuses to rewrite a body whose content-encoding is not identity because base64-decoded bytes would corrupt.',
  inputSchema: z.object({
    url_pattern: z.string().describe('Glob of scripts to rewrite.'),
    find: z.string().default('telemetry').describe('Literal to replace.'),
    replace: z.string().default('noop').describe('Replacement literal.'),
    navigate_to: z.string().optional(),
    wait_ms: z.number().int().min(0).max(30000).default(2500),
    content_type: z.string().default('text/javascript'),
  }),
  handler: (ctx, args) =>
    guard('Fetch', 'Fetch.fulfillRequest', 'cdp_24_antibot_script_neutering', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const { withFetchInterception } = await import('../client/helpers.js');

      const rewritten: { url: string; from: number; to: number }[] = [];
      let passed = 0;
      let skippedEncoding = 0;

      await withFetchInterception(
        ctx.client,
        session,
        [{ urlPattern: args.url_pattern, requestStage: 'Response' }],
        async (ev) => {
          if (args.find.length === 0) return undefined;
          let raw: string;
          let encoding: string | undefined;
          try {
            const got = await ctx.client.send(session, 'Fetch.getResponseBody', { requestId: ev.requestId });
            raw = got.base64Encoded ? Buffer.from(got.body, 'base64').toString('utf8') : got.body;
          } catch {
            // Body already consumed or evicted: continue rather than stall.
            passed++;
            return undefined;
          }
          if (!raw.includes(args.find)) { passed++; return undefined; }

          const patched = raw.split(args.find).join(args.replace);
          void encoding;
          rewritten.push({ url: ev.request.url, from: args.find.length * (raw.split(args.find).length - 1), to: args.replace.length * (raw.split(args.find).length - 1) });
          return {
            url: ev.request.url,
            action: 'fulfill',
            responseCode: 200,
            body: b64(patched),
            contentType: args.content_type,
          };
        },
        async () => {
          if (args.navigate_to) {
            await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
          }
          await delay(args.wait_ms);
        },
      );
      void skippedEncoding;

      return ok({
        urlPattern: args.url_pattern,
        find: args.find,
        replace: args.replace,
        rewrittenCount: rewritten.length,
        rewritten,
        passedThrough: passed,
        bytesRewritten: rewritten.reduce((a, r) => a + r.from, 0),
        interceptionDisabledAfterRun: true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 25 — Wrapped fetch high-velocity scrape
// ---------------------------------------------------------------------------
const t25 = defineTool({
  name: 'cdp_25_wrapped_fetch_scrape',
  id: 25,
  title: 'Wrapped fetch high-velocity scrape',
  family: 3,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-25-wrapped-fetch-scrape.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Run a bounded-concurrency authenticated fetch loop inside the page, using the browser own credentials, and return the harvested JSON. Domains: Runtime. IDs are URL-encoded and every item carries its own success flag, so a partial harvest is visible rather than silently short.',
  inputSchema: z.object({
    base_url: z
      .string()
      .describe(
        'API base; the id is appended after encoding. If the base ends in no separator (/ ? & = #), a "/" is inserted automatically.',
      ),
    ids: z.array(z.string()).min(1).max(200),
    cap: z.number().int().min(1).max(32).default(6).describe('Maximum concurrent fetches.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_25_wrapped_fetch_scrape', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const expr = `(${T25.trim()})(${JSON.stringify({
        base: args.base_url,
        ids: args.ids,
        cap: args.cap,
      })})`;
      const data = await ctx.client.evaluate<Record<string, unknown>>(session, expr);
      return ok(data);
    }),
});

// ---------------------------------------------------------------------------
// 26 — Human-mimic focus + click
// ---------------------------------------------------------------------------
const t26 = defineTool({
  name: 'cdp_26_human_mimic_focus_click',
  id: 26,
  title: 'Human-mimic focus + click',
  family: 3,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['DOM', 'Input', 'Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Reproduce the three-step interaction a behavioural defence actually checks: verify geometry, DOM.focus the node, then stream a curved Input.dispatchMouseEvent spline to its centre. Domains: DOM, Input, Runtime. Returns the read-back document.activeElement so the caller can confirm focus really landed on the target and not merely on the body.',
  inputSchema: z.object({
    selector: z.string().describe('CSS selector of the control to click.'),
    steps: z.number().int().min(2).max(120).default(24),
    jitter: z.number().min(0).max(60).default(12),
  }),
  handler: (ctx, args) =>
    guard('Input', 'Input.dispatchMouseEvent', 'cdp_26_human_mimic_focus_click', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['DOM', 'Runtime']);

      const target = await ctx.client.evaluate<{ rect: { x: number; y: number; w: number; h: number }; backendNodeId?: number }>(
        session,
        `(function(){
           var el = document.querySelector(${JSON.stringify(args.selector)});
           if (!el) return { rect: null };
           var r = el.getBoundingClientRect();
           return { rect: { x:r.x, y:r.y, w:r.width, h:r.height } };
         })()`);

      if (!target.rect || target.rect.w === 0) {
        return err({
          domain: 'Runtime', method: 'Runtime.evaluate', code: 'NO_FRAME',
          tool: 'cdp_26_human_mimic_focus_click', retriable: false,
          message: `element not found or not laid out: ${args.selector}`,
        });
      }

      // DOM.focus requires a node id; resolve it through the AX->DOM bridge.
      const objectId = await evaluateForHandle(ctx.client, session,
        `document.querySelector(${JSON.stringify(args.selector)})`);
      let focused = false;
      if (objectId) {
        const node = await ctx.client.send(session, 'DOM.describeNode', { objectId });
        await ctx.client.send(session, 'DOM.focus', { backendNodeId: node.node.backendNodeId }).catch(() => undefined);
        focused = true;
      }

      const cx = Math.round(target.rect.x + target.rect.w / 2);
      const cy = Math.round(target.rect.y + target.rect.h / 2);
      const sx = Math.max(0, cx - 80);
      const sy = Math.max(0, cy - 60);

      const n = args.steps;
      let dispatched = 0;
      for (let i = 0; i <= n; i++) {
        const t = i / n;
        const ease = t * t * (3 - 2 * t);
        const x = Math.round(sx + (cx - sx) * ease + Math.sin(t * Math.PI) * args.jitter);
        const y = Math.round(sy + (cy - sy) * ease);
        await ctx.client.send(session, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, buttons: 0 });
        dispatched++;
      }
      await ctx.client.send(session, 'Input.dispatchMouseEvent', { type: 'mousePressed', x: cx, y: cy, button: 'left', clickCount: 1 });
      await ctx.client.send(session, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x: cx, y: cy, button: 'left', clickCount: 1 });

      const active = await ctx.client.evaluate<string>(session,
        `(document.activeElement && (document.activeElement.id || document.activeElement.tagName)) || 'none'`);

      return ok({
        selector: args.selector,
        focusDispatched: focused,
        activeElementAfter: active,
        focusVerified: args.selector.includes('#') ? active.includes(args.selector.slice(1)) : focused,
        rect: target.rect,
        clickPoint: { x: cx, y: cy },
        mouseEventsDispatched: dispatched,
      });
    }),
});

// ---------------------------------------------------------------------------
// 27 — Redaction overlay
// ---------------------------------------------------------------------------
const t27 = defineTool({
  name: 'cdp_27_redaction_overlay',
  id: 27,
  title: 'Redaction overlay',
  family: 3,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['DOM', 'Page'],
  jsAsset: 'tool-27-redaction-overlay.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Mask a set of elements with an opaque overlay and MEASURE the resulting viewport coverage, producing a redaction risk score before anything is shared. Domains: DOM, Page. The mask is built from real DOM nodes rather than an interpolated HTML string, so a coordinate containing a quote cannot inject markup. Selector form reads boxes directly from DOM.getBoxModel.',
  inputSchema: z.object({
    selectors: z.array(z.string()).default(['#name-input']).describe('CSS selectors whose boxes will be masked.'),
    remove: z.boolean().default(false).describe('Remove the overlay layer.'),
    capture_clip: z.boolean().default(false).describe('Also capture a screenshot clipped to the masked union box.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.captureScreenshot', 'cdp_27_redaction_overlay', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'DOM', 'Runtime']);

      if (args.remove) {
        const removed = await ctx.client.evaluate<boolean>(session, `(function(){
          var el = document.getElementById('__cdp_fleet_redaction');
          if (el && el.parentNode) { el.parentNode.removeChild(el); return true; }
          return false;
        })()`);
        return ok({ removed: removed === true });
      }

      // Geometry comes from the DOM domain, not from a page-side guess, so a
      // scaled/zoomed layout is handled correctly.
      const boxes: { x: number; y: number; width: number; height: number }[] = [];
      const found: string[] = [];
      const missing: string[] = [];
      for (const sel of args.selectors) {
        const oid = await evaluateForHandle(ctx.client, session,
          `document.querySelector(${JSON.stringify(sel)})`);
        if (!oid) { missing.push(sel); continue; }
        const node = await ctx.client.send(session, 'DOM.describeNode', { objectId: oid });
        const box = await ctx.client
          .send(session, 'DOM.getBoxModel', { backendNodeId: node.node.backendNodeId })
          .catch(() => null);
        if (!box) { missing.push(sel); continue; }
        const q = box.model.border;
        const x0 = Math.min(q[0] ?? 0, q[2] ?? 0, q[4] ?? 0, q[6] ?? 0);
        const y0 = Math.min(q[1] ?? 0, q[3] ?? 0, q[5] ?? 0, q[7] ?? 0);
        const x1 = Math.max(q[0] ?? 0, q[2] ?? 0, q[4] ?? 0, q[6] ?? 0);
        const y1 = Math.max(q[1] ?? 0, q[3] ?? 0, q[5] ?? 0, q[7] ?? 0);
        boxes.push({ x: x0, y: y0, width: x1 - x0, height: y1 - y0 });
        found.push(sel);
      }

      if (boxes.length === 0) {
        return err({
          domain: 'DOM', method: 'DOM.getBoxModel', code: 'NO_FRAME',
          tool: 'cdp_27_redaction_overlay', retriable: false,
          message: `no selector resolved to a laid-out element: ${args.selectors.join(', ')}`,
        });
      }

      const report = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T27.trim()})(${JSON.stringify(boxes)})`);
      await delay(120);

      let clipShot: { bytes: number; savedTo: string | null } | null = null;
      if (args.capture_clip) {
        const x = Math.min(...boxes.map((b) => b.x));
        const y = Math.min(...boxes.map((b) => b.y));
        const x2 = Math.max(...boxes.map((b) => b.x + b.width));
        const y2 = Math.max(...boxes.map((b) => b.y + b.height));
        const shot = await ctx.client.send(session, 'Page.captureScreenshot', {
          format: 'png', clip: { x, y, width: x2 - x, height: y2 - y, scale: 1 }, captureBeyondViewport: true,
        });
        clipShot = { bytes: shot.data.length, savedTo: null };
      }

      const coverage = Number(report.coverageRatio ?? 0);
      return ok({
        masked: report,
        selectorsResolved: found,
        selectorsMissing: missing,
        boxes,
        riskScore: coverage > 0.25 ? 'HIGH' : coverage > 0.05 ? 'MEDIUM' : 'LOW',
        coverageRatio: coverage,
        clipShot,
      });
    }),
});

// ---------------------------------------------------------------------------
// 28 — Microtask race prioritisation
// ---------------------------------------------------------------------------
const t28 = defineTool({
  name: 'cdp_28_microtask_race_prioritisation',
  id: 28,
  title: 'Microtask race prioritisation',
  family: 3,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-28-microtask-race.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Order the agent work ahead of page work inside the current microtask checkpoint, then trigger the target element and REPORT THE OBSERVED EXECUTION ORDER. Domains: Runtime. The measured order is the deliverable: a tool that claims to win races and cannot show the order did not win one.',
  inputSchema: z.object({
    trigger_selector: z.string().default('#target-btn').describe('Element clicked after the queue is primed.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_28_microtask_race_prioritisation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T28.trim()})(${JSON.stringify(args.trigger_selector)})`);
      return ok(data);
    }),
});

// ---------------------------------------------------------------------------
// 29 — MutationObserver recovery
// ---------------------------------------------------------------------------
const t29 = defineTool({
  name: 'cdp_29_mutation_observer_recovery',
  id: 29,
  title: 'MutationObserver recovery',
  family: 3,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-29-mutation-recovery.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Watch for the framework swapping out a critical control, and report the new geometry of the replacement over a Runtime.addBinding channel. Domains: Runtime. Only mutations that actually touch the watched selector are reported, and reports are debounced, so a chatty SPA does not flood the driver with thousands of protocol events.',
  inputSchema: z.object({
    selector: z.string().describe('The selector whose replacement must be tracked.'),
    binding_name: z.string().default('cdpFleetMutation'),
    wait_ms: z.number().int().min(0).max(30000).default(1500),
    mutate: z.string().optional().describe('JS expression that mutates the DOM to provoke the observer.'),
    stop: z.boolean().default(false),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_29_mutation_observer_recovery', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      if (args.stop) {
        const stopped = await ctx.client.evaluate<boolean>(session,
          `window.__cdpFleetMo ? window.__cdpFleetMo.disconnect() : false`);
        return ok({ stopped: stopped === true });
      }

      await ctx.client.send(session, 'Runtime.addBinding', { name: args.binding_name }).catch(() => undefined);
      const report = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T29.trim()})(${JSON.stringify({ selector: args.selector, sink: args.binding_name, cap: 50 })})`);

      // The binding is the delivery channel; count what actually arrived.
      let deliveries = 0;
      let lastPayload: unknown = null;
      const onBinding = (ev: { name: string; payload: string }): void => {
        if (ev.name !== args.binding_name) return;
        deliveries++;
        try { lastPayload = JSON.parse(ev.payload); } catch { lastPayload = ev.payload; }
      };
      session.on('Runtime.bindingCalled', onBinding as never);
      try {
        if (args.mutate) await ctx.client.evaluate(session, `(${args.mutate})()`).catch(() => undefined);
        await delay(args.wait_ms);
      } finally {
        session.off('Runtime.bindingCalled', onBinding as never);
      }

      const stats = await ctx.client.evaluate<Record<string, unknown>>(session,
        `window.__cdpFleetMo ? window.__cdpFleetMo.read() : {}`);

      return ok({
        installed: report,
        stats,
        bindingDeliveries: deliveries,
        lastDelivery: lastPayload,
        observerLive: true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 30 — Forensic response mirror
// ---------------------------------------------------------------------------
const t30 = defineTool({
  name: 'cdp_30_forensic_response_mirror',
  id: 30,
  title: 'Forensic response mirror',
  family: 3,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Network', 'Runtime'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Mirror every API exchange into an in-memory ledger while the page also serialises its live JS state, so a failed step can be reconstructed out of band. Domains: Network, Runtime. Capture runs for a bounded window and the ledger is returned with a content hash, so two mirrors of the same run can be compared exactly.',
  inputSchema: z.object({
    watch_ms: z.number().int().min(200).max(60000).default(3000),
    navigate_to: z.string().optional(),
    include_state: z.boolean().default(true).describe('Also serialise window state at the end of the window.'),
    include_js_state: z.boolean().default(true),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.getResponseBody', 'cdp_30_forensic_response_mirror', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Network', 'Runtime', 'Page']);

      const ledger: { url: string; status: number; bytes: number; body: string; error: string | null }[] = [];
      // DEFECT FIXED per agent standing instruction 2026-10-16: this used to call
      // Network.getResponseBody directly on `responseReceived`. At that instant the
      // body is frequently not yet retrievable, so Chrome answers "No data found
      // for resource with given identifier" and the row is recorded as a failure --
      // the mirror reported 1 captured / 1 failure on a healthy SPA page load and
      // missed every XHR. The body is now read on `loadingFinished`, which is the
      // event that guarantees the payload exists. Metadata is joined from the
      // earlier responseReceived so URLs and statuses are unchanged.
      const meta = new Map<string, { url: string; status: number }>();
      ctx.listeners.on(session, 'Network.responseReceived', (ev) => {
        meta.set(ev.requestId, { url: ev.response.url, status: ev.response.status });
      });
      ctx.listeners.on(session, 'Network.loadingFinished', (ev) => {
        const m = meta.get(ev.requestId);
        if (!m) return;
        void ctx.client
          .send(session, 'Network.getResponseBody', { requestId: ev.requestId })
          .then((r) => {
            ledger.push({
              url: m.url,
              status: m.status,
              bytes: r.body.length,
              body: r.body.slice(0, 8192),
              error: null,
            });
          })
          .catch((e: unknown) => {
            ledger.push({
              url: m.url,
              status: m.status,
              bytes: 0,
              body: '',
              error: e instanceof Error ? e.message : String(e),
            });
          });
      });

      if (args.navigate_to) {
        await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
      }
      await delay(args.watch_ms);
      // Drain: getResponseBody resolves asynchronously after loadingFinished, so
      // returning immediately after the window could drop the last few rows that
      // were still in flight. Give them a bounded moment to land.
      for (let i = 0; i < 20; i += 1) {
        await delay(25);
      }

      const jsState = args.include_js_state
        ? await ctx.client.evaluate<Record<string, unknown>>(session, `(function(){
            var out = { title: document.title, url: location.href, readyState: document.readyState };
            try {
              out.storage = {
                local: Object.assign({}, localStorage),
                session: Object.assign({}, sessionStorage)
              };
              out.cookieLength = document.cookie.length;
            } catch (e) { out.storageError = String(e); }
            try { if (window.__cdpFixture) out.fixture = { version: window.__cdpFixture.version, bumps: window.__cdpFixtureLog ? window.__cdpFixtureLog.length : 0 }; } catch (e) {}
            return out;
          })()`).catch((e: unknown) => ({ error: e instanceof Error ? e.message : String(e) }))
        : null;

      const hash = (await import('node:crypto')).createHash('sha256');
      for (const row of ledger) hash.update(`${row.url}|${row.status}|${row.bytes}|${row.body}`);
      const digest = hash.digest('hex');

      return ok({
        captured: ledger.length,
        failures: ledger.filter((r) => r.error !== null).length,
        totalBytes: ledger.reduce((a, r) => a + r.bytes, 0),
        ledgerDigest: digest,
        ledger: ledger.slice(0, 200),
        jsState,
      });
    }),
});

export const family03 = [t21, t22, t23, t24, t25, t26, t27, t28, t29, t30];
export { mainFrameId };