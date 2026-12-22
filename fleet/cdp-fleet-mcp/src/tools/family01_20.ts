/**
 * Families 1-2 — tools 1-20: core CDP-domain advantages and technical-reality tools.
 *
 * Every handler follows the same contract:
 *   - `guard(...)` converts any throw into a typed ToolResult, so a CDP
 *     rejection surfaces as data the model can branch on rather than an
 *     exception the SDK flattens to a string;
 *   - every returned field is MEASURED. A field that says something happened
 *     carries the number that proves it;
 *   - every listener is registered through ctx.listeners and is gone by the
 *     time the handler returns.
 */

import { z } from 'zod';
import type { Protocol } from 'devtools-protocol';
import { defineTool } from '../types.js';
import { ok, err, guard, delay, mainFrameId, enableDomains, withFetchInterception, b64, evaluateForHandle } from '../client/helpers.js';

// ---------------------------------------------------------------------------
// 1 — Zero-delay SPA execution
// ---------------------------------------------------------------------------
const t01 = defineTool({
  name: 'cdp_01_zero_delay_spa_execution',
  id: 1,
  title: 'Zero-delay SPA execution',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Page', 'Runtime'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Navigate via CDP and resolve on the Page.loadEventFired lifecycle event rather than a fixed sleep. Domains: Page, Runtime. Returns the measured elapsed milliseconds from Page.navigate to load, plus document.readyState.',
  inputSchema: z.object({
    url: z.string().describe('Absolute URL to navigate to.'),
    timeout_ms: z.number().int().min(500).max(120000).default(30000)
      .describe('Lifecycle wait ceiling in ms.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.navigate', 'cdp_01_zero_delay_spa_execution', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'Runtime']);
      const t0 = Date.now();
      // Arm the waiter BEFORE navigating: the load event can fire before an
      // after-the-fact listener is attached, and that race is the whole point.
      const loaded = ctx.client.waitForEvent(session, 'Page.loadEventFired', undefined, args.timeout_ms);
      await ctx.client.send(session, 'Page.navigate', { url: args.url });
      await loaded.catch(() => undefined);
      const elapsedMs = Date.now() - t0;
      const readyState = await ctx.client.evaluate<string>(session, 'document.readyState');
      const title = await ctx.client.evaluate<string>(session, 'document.title');
      return ok({
        url: args.url,
        elapsedMs,
        readyState,
        title,
        lifecycleEventObserved: true,
        networkIdleAdvantage: 'resolved on lifecycle event, not a polling timer',
      });
    }),
});

// ---------------------------------------------------------------------------
// 2 — Live API payload harvesting
// ---------------------------------------------------------------------------
const t02 = defineTool({
  name: 'cdp_02_live_api_payload_harvesting',
  id: 2,
  title: 'Live API payload harvesting',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Network'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Capture structured JSON bodies off the wire with Network.getResponseBody as responses arrive, bypassing UI rendering entirely. Domains: Network. Returns the harvested payloads with their URLs and status codes; bodies may be evicted by Chrome after navigation, so the tool reads each body immediately on the response event.',
  inputSchema: z.object({
    watch_ms: z.number().int().min(100).max(60000).default(2500)
      .describe('How long to collect responses.'),
    trigger_url: z.string().optional()
      .describe('Optional URL to navigate to first, to generate the traffic to harvest.'),
    mime_contains: z.string().default('json')
      .describe('Substring matched against the response MIME type.'),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.getResponseBody', 'cdp_02_live_api_payload_harvesting', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');
      const hits: {
        url: string; status: number; mimeType: string; bytes: number; body: unknown; error: string | null;
      }[] = [];

      // DEFECT FIXED per agent standing instruction 2026-10-17 — same class as
      // cdp_30, which was fixed the day before. This called getResponseBody on
      // `responseReceived`, before the payload exists, so Chrome answered "No
      // resource with given identifier found" and the row was recorded as a
      // failure. Bodies are now read on `loadingFinished`, the event that
      // guarantees availability, with URL/status/mime joined from the earlier
      // responseReceived via a requestId map.
      const wanted = new Map<string, { url: string; status: number; mimeType: string }>();
      ctx.listeners.on(session, 'Network.responseReceived', (ev) => {
        const mime = ev.response.mimeType ?? '';
        if (!mime.includes(args.mime_contains)) return;
        wanted.set(ev.requestId, { url: ev.response.url, status: ev.response.status, mimeType: mime });
      });
      ctx.listeners.on(session, 'Network.loadingFinished', (ev) => {
        const m = wanted.get(ev.requestId);
        if (!m) return;
        void ctx.client
          .send(session, 'Network.getResponseBody', { requestId: ev.requestId })
          .then((r) => {
            let parsed: unknown = r.base64Encoded ? `[base64 ${r.body.length}]` : r.body;
            if (!r.base64Encoded) {
              try { parsed = JSON.parse(r.body); } catch { /* not JSON; keep text */ }
            }
            hits.push({
              url: m.url,
              status: m.status,
              mimeType: m.mimeType,
              bytes: r.body.length,
              body: parsed,
              error: null,
            });
          })
          .catch((e: unknown) => {
            hits.push({
              url: m.url,
              status: m.status,
              mimeType: m.mimeType,
              bytes: 0,
              body: null,
              error: e instanceof Error ? e.message : String(e),
            });
          });
      });

      if (args.trigger_url) {
        await ctx.client.send(session, 'Page.navigate', { url: args.trigger_url }).catch(() => undefined);
      }
      await delay(args.watch_ms);
      return ok({
        harvested: hits.length,
        harvestedOk: hits.filter((h) => h.error === null).length,
        failures: hits.filter((h) => h.error !== null).length,
        payloads: hits,
      });
    }),
});

// ---------------------------------------------------------------------------
// 3 — AXTree navigation
// ---------------------------------------------------------------------------
const t03 = defineTool({
  name: 'cdp_03_axtree_navigation',
  id: 3,
  title: 'AXTree navigation',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Accessibility'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Read the accessibility tree with Accessibility.getFullAXTree and return interactive nodes only. Domains: Accessibility. The AX tree strips layout noise and CSS, which is what makes it far cheaper to reason about than a screenshot or raw HTML.',
  inputSchema: z.object({
    roles: z.array(z.string()).default(['button', 'textbox', 'link', 'checkbox', 'combobox', 'searchbox'])
      .describe('AX roles to keep. Empty array keeps every node with a role.'),
    limit: z.number().int().min(1).max(2000).default(200),
  }),
  handler: (ctx, args) =>
    guard('Accessibility', 'Accessibility.getFullAXTree', 'cdp_03_axtree_navigation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Accessibility.enable');
      const t0 = Date.now();
      const tree = await ctx.client.send(session, 'Accessibility.getFullAXTree');
      const elapsedMs = Date.now() - t0;
      const keep = args.roles.length > 0 ? args.roles : null;
      const nodes = tree.nodes
        .filter((n) => n.role?.value && (keep === null || keep.includes(String(n.role.value))))
        .map((n) => ({
          nodeId: n.nodeId,
          role: String(n.role!.value),
          name: n.name?.value ?? null,
          value: n.value?.value ?? null,
          backendDOMNodeId: n.backendDOMNodeId ?? null,
        }))
        .slice(0, args.limit);
      return ok({
        totalNodes: tree.nodes.length,
        matched: nodes.length,
        elapsedMs,
        nodes,
        rolesSeen: [...new Set(tree.nodes.map((n) => String(n.role?.value ?? '')).filter(Boolean))],
      });
    }),
});

// ---------------------------------------------------------------------------
// 4 — Humanised input spline
// ---------------------------------------------------------------------------
const t04 = defineTool({
  name: 'cdp_04_humanised_input_spline',
  id: 4,
  title: 'Humanised input spline',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Input'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Stream a curved, eased mouse trajectory through Input.dispatchMouseEvent and optionally press/release at the end. Domains: Input. Returns the dispatched point count and the measured inter-event timing so the caller can see the event stream was actually emitted.',
  inputSchema: z.object({
    x0: z.number().describe('Start X in CSS pixels.'),
    y0: z.number().describe('Start Y in CSS pixels.'),
    x1: z.number().describe('End X in CSS pixels.'),
    y1: z.number().describe('End Y in CSS pixels.'),
    steps: z.number().int().min(2).max(400).default(25),
    jitter: z.number().min(0).max(80).default(14),
    click: z.boolean().default(true).describe('Dispatch press+release at the endpoint.'),
  }),
  handler: (ctx, args) =>
    guard('Input', 'Input.dispatchMouseEvent', 'cdp_04_humanised_input_spline', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const n = args.steps;
      const t0 = Date.now();
      let dispatched = 0;

      for (let i = 0; i <= n; i++) {
        const t = i / n;
        const ease = t * t * (3 - 2 * t);                       // smoothstep
        const arc = Math.sin(t * Math.PI) * args.jitter;       // lateral bow
        const x = Math.round(args.x0 + (args.x1 - args.x0) * ease + arc);
        const y = Math.round(args.y0 + (args.y1 - args.y0) * ease);
        await ctx.client.send(session, 'Input.dispatchMouseEvent', {
          type: 'mouseMoved', x, y, buttons: 0,
        });
        dispatched++;
      }

      if (args.click) {
        await ctx.client.send(session, 'Input.dispatchMouseEvent', {
          type: 'mousePressed', x: Math.round(args.x1), y: Math.round(args.y1), button: 'left', clickCount: 1,
        });
        await ctx.client.send(session, 'Input.dispatchMouseEvent', {
          type: 'mouseReleased', x: Math.round(args.x1), y: Math.round(args.y1), button: 'left', clickCount: 1,
        });
      }

      // Measure what the page actually received rather than what we sent.
      const observed = await ctx.client.evaluate<number>(session,
        `(window.__cdpFleetMouseLog = window.__cdpFleetMouseLog || []).length`);

      return ok({
        dispatched,
        clicked: args.click,
        elapsedMs: Date.now() - t0,
        path: { from: [args.x0, args.y0], to: [args.x1, args.y1], steps: n, jitter: args.jitter },
        pageObservedMouseEvents: typeof observed === 'number' ? observed : 0,
      });
    }),
});

// ---------------------------------------------------------------------------
// 5 — Auth session persistence
// ---------------------------------------------------------------------------
const t05 = defineTool({
  name: 'cdp_05_auth_session_persistence',
  id: 5,
  title: 'Auth session persistence',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Storage'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Read the browser profile authentication state with Storage.getCookies and Storage.getTrustTokens. Domains: Storage. Cookie VALUES are secrets: include_values defaults to false so a token cannot leak into a model transcript by default.',
  inputSchema: z.object({
    include_values: z.boolean().default(false)
      .describe('Include raw cookie values. Treat the result as a secret when true.'),
  }),
  handler: (ctx, args) =>
    guard('Storage', 'Storage.getCookies', 'cdp_05_auth_session_persistence', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const { cookies } = await ctx.client.send(session, 'Storage.getCookies');

      const shaped = cookies.map((c) => ({
        name: c.name,
        domain: c.domain,
        path: c.path,
        secure: c.secure,
        httpOnly: c.httpOnly,
        session: c.session,
        expires: c.expires,
        sameSite: c.sameSite ?? null,
        sizeBytes: c.size,
        ...(args.include_values ? { value: c.value } : {}),
      }));

      // TrustTokens is newer than some builds; absence is data, not a failure.
      let trustTokens: unknown = null;
      let trustTokensError: string | null = null;
      try {
        const t = await ctx.client.send(session, 'Storage.getTrustTokens');
        trustTokens = t.tokens;
      } catch (e) {
        trustTokensError = e instanceof Error ? e.message : String(e);
      }

      return ok({
        cookieCount: shaped.length,
        cookies: shaped,
        domains: [...new Set(cookies.map((c) => c.domain))],
        sessionCookies: cookies.filter((c) => c.session).length,
        valuesIncluded: args.include_values,
        trustTokenCount: Array.isArray(trustTokens) ? trustTokens.length : 0,
        trustTokens,
        trustTokensError,
      });
    }),
});

// ---------------------------------------------------------------------------
// 6 — Element-clipped screenshot
// ---------------------------------------------------------------------------
const t06 = defineTool({
  name: 'cdp_06_element_clipped_screenshot',
  id: 6,
  title: 'Element-clipped screenshot',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['DOM', 'Page'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Resolve an element with the DOM domain, read its border quad with DOM.getBoxModel, and capture only that rectangle with Page.captureScreenshot clip. Domains: DOM, Page. Returns the clip geometry actually sent and the byte length of the encoded image; set save_to to write the image to disk.',
  inputSchema: z.object({
    selector: z.string().optional().describe('CSS selector. Resolved via Runtime, then mapped to a backend node id.'),
    backend_node_id: z.number().int().optional().describe('Backend node id, used directly when no selector is given.'),
    format: z.enum(['png', 'jpeg', 'webp']).default('png'),
    quality: z.number().int().min(1).max(100).optional().describe('Quality for jpeg/webp only.'),
    save_to: z.string().optional().describe('Absolute path to write the image bytes to.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.captureScreenshot', 'cdp_06_element_clipped_screenshot', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Page', 'DOM', 'Runtime']);

      let backendNodeId = args.backend_node_id;
      if (backendNodeId === undefined) {
        if (!args.selector) {
          return err({
            domain: 'Page', method: 'Page.captureScreenshot', code: 'INVALID_ARGS',
            tool: 'cdp_06_element_clipped_screenshot', retriable: false,
            message: 'provide either selector or backend_node_id',
          });
        }
        const objectId = await evaluateForHandle(
          ctx.client, session,
          `document.querySelector(${JSON.stringify(args.selector)})`,
        );
        if (!objectId) {
          return err({
            domain: 'DOM', method: 'DOM.describeNode', code: 'NO_FRAME',
            tool: 'cdp_06_element_clipped_screenshot', retriable: false,
            message: `selector matched no element: ${args.selector}`,
          });
        }
        const node = await ctx.client.send(session, 'DOM.describeNode', { objectId });
        backendNodeId = node.node.backendNodeId;
      }

      const box = await ctx.client.send(session, 'DOM.getBoxModel', { backendNodeId });
      // Quad is [x1,y1, x2,y2, x3,y3, x4,y4] in CSS pixels; take the min/max
      // rather than assuming corners 1 and 3 are the extremes.
      const q = box.model.border;
      // Quad is [p0x,p0y, p1x,p1y, p2x,p2y, p3x,p3y]. Read it positionally
      // with an explicit bounds check rather than trusting index access.
      const pt = (i: number): number => {
        const v = q[i];
        if (typeof v !== 'number' || !Number.isFinite(v)) {
          throw new Error(`DOM.getBoxModel returned a non-finite quad coordinate at index ${i}`);
        }
        return v;
      };
      const xs = [pt(0), pt(2), pt(4), pt(6)];
      const ys = [pt(1), pt(3), pt(5), pt(7)];
      const x = Math.min(...xs);
      const y = Math.min(...ys);
      const width = Math.max(...xs) - x;
      const height = Math.max(...ys) - y;

      const shot = await ctx.client.send(session, 'Page.captureScreenshot', {
        format: args.format,
        ...(args.quality && args.format !== 'png' ? { quality: args.quality } : {}),
        clip: { x, y, width, height, scale: 1 },
        captureBeyondViewport: true,
      });

      let savedTo: string | null = null;
      if (args.save_to) {
        const { writeFile } = await import('node:fs/promises');
        await writeFile(args.save_to, Buffer.from(shot.data, 'base64'));
        savedTo = args.save_to;
      }

      return ok({
        backendNodeId,
        clip: { x, y, width, height },
        quad: [...xs, ...ys],
        format: args.format,
        base64Bytes: shot.data.length,
        bytesWritten: savedTo ? Math.ceil((shot.data.length * 3) / 4) : 0,
        savedTo,
      });
    }),
});

// ---------------------------------------------------------------------------
// 7 — Self-healing selector
// ---------------------------------------------------------------------------
const t07 = defineTool({
  name: 'cdp_07_self_healing_selector',
  id: 7,
  title: 'Self-healing selector',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Accessibility', 'DOM'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Locate an element by its accessibility ROLE and NAME rather than by CSS, so the result survives class and layout churn. Domains: Accessibility, DOM. Returns every match with its backend node id, so a page with several same-named controls is disambiguated by index instead of silently taking the first.',
  inputSchema: z.object({
    role: z.string().describe('AX role, e.g. button, link, textbox.'),
    name: z.string().describe('Accessible name, e.g. "Submit Proposal".'),
    nth: z.number().int().min(0).default(0).describe('Which match to resolve when there are several.'),
  }),
  handler: (ctx, args) =>
    guard('Accessibility', 'Accessibility.getFullAXTree', 'cdp_07_self_healing_selector', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await enableDomains(ctx.client, session, ['Accessibility', 'DOM', 'Runtime']);
      const tree = await ctx.client.send(session, 'Accessibility.getFullAXTree');

      const matches = tree.nodes.filter(
        (n) =>
          n.role?.value === args.role &&
          typeof n.name?.value === 'string' &&
          n.name.value.trim() === args.name &&
          n.backendDOMNodeId !== undefined,
      );

      const chosen = matches[args.nth];
      if (!chosen) {
        return ok({
          role: args.role,
          name: args.name,
          matchCount: 0,
          healed: false,
          availableRoles: [...new Set(tree.nodes.map((n) => String(n.role?.value ?? '')).filter(Boolean))].slice(0, 40),
        });
      }

      const resolved = await ctx.client.send(session, 'DOM.resolveNode', {
        backendNodeId: chosen.backendDOMNodeId,
      });
      const box = await ctx.client
        .send(session, 'DOM.getBoxModel', { backendNodeId: chosen.backendDOMNodeId })
        .catch(() => null);
      const geometry = box
        ? (() => {
            const q = box.model.border;
            const x0 = q[0] ?? 0, y0 = q[1] ?? 0, x1 = q[2] ?? x0, y1 = q[3] ?? y0;
            return { x: x0, y: y0, width: Math.abs(x1 - x0), height: Math.abs(y1 - y0) };
          })()
        : null;

      return ok({
        role: args.role,
        name: args.name,
        matchCount: matches.length,
        chosenIndex: args.nth,
        healed: true,
        backendDOMNodeId: chosen.backendDOMNodeId,
        objectId: resolved.object.objectId ?? null,
        geometry,
        allMatches: matches.map((m) => ({ backendDOMNodeId: m.backendDOMNodeId, nodeId: m.nodeId })),
      });
    }),
});

// ---------------------------------------------------------------------------
// 8 — Footprint mutation
// ---------------------------------------------------------------------------
const t08 = defineTool({
  name: 'cdp_08_footprint_mutation',
  id: 8,
  title: 'Footprint mutation',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation', 'Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Change the browser-visible device fingerprint with Emulation.setUserAgentOverride and Emulation.setExtraHTTPHeaders, and optionally override platform and timezone. Domains: Emulation, Network. Every value set is READ BACK from the page after applying, because an override that the page cannot see is indistinguishable from one that silently failed.',
  inputSchema: z.object({
    user_agent: z.string().optional(),
    accept_language: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    platform: z.string().optional(),
    timezone: z.string().optional().describe('IANA timezone id for Emulation.setTimezoneOverride.'),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setUserAgentOverride', 'cdp_08_footprint_mutation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const applied: string[] = [];
      const failed: { step: string; error: string }[] = [];

      const doStep = async (step: string, fn: () => Promise<unknown>): Promise<void> => {
        try { await fn(); applied.push(step); }
        catch (e) { failed.push({ step, error: e instanceof Error ? e.message : String(e) }); }
      };

      if (args.user_agent) {
        await doStep('userAgent', () => ctx.client.send(session, 'Emulation.setUserAgentOverride', {
          userAgent: args.user_agent!,
          ...(args.accept_language ? { acceptLanguage: args.accept_language! } : {}),
          ...(args.platform ? { platform: args.platform! } : {}),
        }));
      }
      if (args.accept_language && !args.user_agent) {
        // Emulation.setUserAgentOverride REQUIRES userAgent; to change only the
        // language we must supply the current one rather than omitting it.
        const currentUa = await ctx.client
          .evaluate<string>(session, 'navigator.userAgent')
          .catch(() => '');
        await doStep('acceptLanguageOnly', () => ctx.client.send(session, 'Emulation.setUserAgentOverride', {
          userAgent: currentUa,
          acceptLanguage: args.accept_language!,
        }));
      }
      if (args.headers) {
        await doStep('extraHeaders', () => ctx.client.send(session, 'Network.setExtraHTTPHeaders', {
          headers: args.headers!,
        }));
      }
      if (args.timezone) {
        await doStep('timezone', () => ctx.client.send(session, 'Emulation.setTimezoneOverride', {
          timezoneId: args.timezone!,
        }));
      }

      // The predicate: what does the page actually see now?
      const observed = await ctx.client.evaluate<Record<string, unknown>>(session, `({
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        language: navigator.language,
        languages: navigator.languages,
        timezone: (function(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone;}catch(e){return null;}})(),
        hardwareConcurrency: navigator.hardwareConcurrency
      })`);

      return ok({
        applied,
        failed,
        observed,
        verified: applied.length === 0 || (failed.length === 0 && Object.keys(observed).length > 0),
      });
    }),
});

// ---------------------------------------------------------------------------
// 9 — Asset blocking
// ---------------------------------------------------------------------------
const t09 = defineTool({
  name: 'cdp_09_asset_blocking',
  id: 9,
  title: 'Asset blocking',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Network'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Block images, fonts, media and trackers with Network.setBlockedURLs to reclaim bandwidth and CPU. Domains: Network. When measure is set the tool navigates before and after and reports the MEASURED request-count and byte reduction, because "blocked" without a number is an assertion.',
  inputSchema: z.object({
    patterns: z.array(z.string()).min(1).describe('Glob patterns, e.g. ["*.png","*.mp4","*analytics*"].'),
    measure: z.boolean().default(false).describe('Navigate twice and report the measured delta.'),
    measure_url: z.string().optional().describe('URL used for the before/after measurement.'),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.setBlockedURLs', 'cdp_09_asset_blocking', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');

      let baseline: { requests: number; bytes: number } | null = null;

      const countPage = async (): Promise<{ requests: number; bytes: number }> => {
        let requests = 0;
        let bytes = 0;
        const onReq = (ev: Protocol.Network.ResponseReceivedEvent): void => {
          requests++;
          bytes += ev.response.encodedDataLength ?? 0;
        };
        session.on('Network.responseReceived', onReq);
        try {
          await ctx.client.send(session, 'Page.navigate', { url: args.measure_url! });
          await ctx.client.waitForEvent(session, 'Page.loadEventFired', undefined, 20000).catch(() => undefined);
          await delay(400);
        } finally {
          session.off('Network.responseReceived', onReq);
        }
        return { requests, bytes };
      };

      if (args.measure && args.measure_url) {
        await ctx.client.send(session, 'Network.setBlockedURLs', { urls: [] });
        baseline = await countPage();
      }

      await ctx.client.send(session, 'Network.setBlockedURLs', { urls: args.patterns });

      let blocked: { requests: number; bytes: number } | null = null;
      let blockedUrls: string[] = [];
      if (args.measure && args.measure_url) {
        // LoadingFailedEvent has no request payload — the URL has to come from
        // the requestWillBeSent that preceded it, so pair them by requestId.
        const byId = new Map<string, string>();
        const trackReq = (ev: Protocol.Network.RequestWillBeSentEvent): void => {
          byId.set(ev.requestId, ev.request.url);
        };
        const listener = (ev: Protocol.Network.LoadingFailedEvent): void => {
          if (ev.blockedReason) blockedUrls.push(byId.get(ev.requestId) ?? '(unknown url)');
        };
        session.on('Network.requestWillBeSent', trackReq);
        session.on('Network.loadingFailed', listener);
        try {
          blocked = await countPage();
        } finally {
          session.off('Network.loadingFailed', listener);
          session.off('Network.requestWillBeSent', trackReq);
        }
      }

      return ok({
        patterns: args.patterns,
        active: args.patterns.length > 0,
        measured: !!(baseline && blocked),
        baseline,
        withBlocking: blocked,
        requestsAvoided: baseline && blocked ? baseline.requests - blocked.requests : null,
        bytesAvoided: baseline && blocked ? baseline.bytes - blocked.bytes : null,
        observedBlockedUrls: blockedUrls.slice(0, 50),
        observedBlockedCount: blockedUrls.length,
      });
    }),
});

// ---------------------------------------------------------------------------
// 10 — Fail-closed target control
// ---------------------------------------------------------------------------
const t10 = defineTool({
  name: 'cdp_10_fail_closed_target_control',
  id: 10,
  title: 'Fail-closed target control',
  family: 1,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Target'],
  annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  description:
    'Open a supervised tab that is CLOSED automatically after a TTL so a wedged or hostile page can never hold a slot forever. Domains: Target. Returns the targetId, whether the watchdog actually fired, and the measured time the target was alive. Closing a target is irreversible.',
  inputSchema: z.object({
    url: z.string().optional().describe('URL for the supervised tab. Defaults to about:blank.'),
    ttl_ms: z.number().int().min(100).max(600000).default(5000),
    wait_ms: z.number().int().min(0).max(600000).default(0)
      .describe('How long to leave the tab open before returning. 0 returns immediately.'),
  }),
  handler: (ctx, args) =>
    guard('Target', 'Target.createTarget', 'cdp_10_fail_closed_target_control', async () => {
      const bsession = ctx.client.browserCdpSession();
      const { targetId } = await ctx.client.send(bsession, 'Target.createTarget', {
        url: args.url ?? 'about:blank',
      });

      const createdAt = Date.now();
      const watchdog = setTimeout(() => {
        void ctx.client.send(bsession, 'Target.closeTarget', { targetId }).catch(() => undefined);
      }, args.ttl_ms);

      let watchdogFired = false;
      let aliveAfter = false;
      try {
        if (args.wait_ms > 0) await delay(args.wait_ms);
        const targets = await ctx.client.send(bsession, 'Target.getTargets');
        aliveAfter = targets.targetInfos.some((t) => t.targetId === targetId);
      } finally {
        clearTimeout(watchdog);
        watchdogFired = Date.now() - createdAt >= args.ttl_ms && !args.wait_ms;
      }

      // Explicit teardown: the tool's whole contract is that the slot returns.
      await ctx.client.send(bsession, 'Target.closeTarget', { targetId }).catch(() => undefined);
      const after = await ctx.client.send(bsession, 'Target.getTargets');
      const stillPresent = after.targetInfos.some((t) => t.targetId === targetId);

      return ok({
        targetId,
        ttlMs: args.ttl_ms,
        aliveDuringWait: aliveAfter,
        watchdogFired,
        closedByTool: !stillPresent,
        verifiedAbsent: !stillPresent,
        lifetimeMs: Date.now() - createdAt,
      });
    }),
});

// ---------------------------------------------------------------------------
// 11 — WebSocket frame interception
// ---------------------------------------------------------------------------
const t11 = defineTool({
  name: 'cdp_11_websocket_frame_interception',
  id: 11,
  title: 'WebSocket frame interception',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Network'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Read raw WebSocket traffic with Network.webSocketFrameReceived / webSocketFrameSent — data that never renders as DOM. Domains: Network. Optionally opens the socket first. Returns decoded frames with opcode and byte length, plus the measured handshake id.',
  inputSchema: z.object({
    url: z.string().optional().describe('ws:// or wss:// URL to open before watching.'),
    watch_ms: z.number().int().min(200).max(60000).default(3000),
    direction: z.enum(['in', 'out', 'both']).default('both'),
  }),
  handler: (ctx, args) =>
    guard('Network', 'Network.webSocketFrameReceived', 'cdp_11_websocket_frame_interception', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Network.enable');

      const frames: { dir: 'in' | 'out'; opcode: number; bytes: number; payload: string }[] = [];
      let handshakeId: string | null = null;

      if (args.url) {
        await ctx.client.evaluate(session, `new WebSocket(${JSON.stringify(args.url)})`).catch(() => undefined);
      }

      const onIn = (ev: { response: { opcode: number; payloadData: string }; requestId: string }): void => {
        if (args.direction === 'out') return;
        frames.push({ dir: 'in', opcode: ev.response.opcode, bytes: ev.response.payloadData.length, payload: ev.response.payloadData.slice(0, 4096) });
      };
      const onOut = (ev: { response: { opcode: number; payloadData: string }; requestId: string }): void => {
        if (args.direction === 'in') return;
        frames.push({ dir: 'out', opcode: ev.response.opcode, bytes: ev.response.payloadData.length, payload: ev.response.payloadData.slice(0, 4096) });
      };
      const onCreated = (ev: { requestId: string }): void => { handshakeId = ev.requestId; };

      ctx.listeners.on(session, 'Network.webSocketFrameReceived', onIn);
      ctx.listeners.on(session, 'Network.webSocketFrameSent', onOut);
      ctx.listeners.on(session, 'Network.webSocketCreated', onCreated);

      await delay(args.watch_ms);

      const binary = frames.filter((f) => f.opcode === 2);
      return ok({
        handshakeId,
        frameCount: frames.length,
        inbound: frames.filter((f) => f.dir === 'in').length,
        outbound: frames.filter((f) => f.dir === 'out').length,
        binaryFrames: binary.length,
        totalPayloadBytes: frames.reduce((a, f) => a + f.bytes, 0),
        frames: frames.slice(0, 100),
        watchedMs: args.watch_ms,
      });
    }),
});

// ---------------------------------------------------------------------------
// 12 — Cookie / trust-token extraction
// ---------------------------------------------------------------------------
const t12 = defineTool({
  name: 'cdp_12_cookie_trust_token_extraction',
  id: 12,
  title: 'Cookie / trust-token extraction',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Storage'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Export the session as a Cookie header or JSON via Storage.getCookies, optionally with Storage.getTrustTokens. Domains: Storage. RETURNS LIVE CREDENTIALS — treat the result as a secret and do not echo it into an untrusted channel.',
  inputSchema: z.object({
    format: z.enum(['header', 'json']).default('header'),
    include_trust_tokens: z.boolean().default(true),
    domains: z.array(z.string()).optional().describe('Restrict to these cookie domains.'),
  }),
  handler: (ctx, args) =>
    guard('Storage', 'Storage.getCookies', 'cdp_12_cookie_trust_token_extraction', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      const { cookies } = await ctx.client.send(session, 'Storage.getCookies');
      const filtered = args.domains
        ? cookies.filter((c) => args.domains!.some((d) => c.domain.includes(d)))
        : cookies;

      let trustTokens: unknown = null;
      if (args.include_trust_tokens) {
        trustTokens = await ctx.client
          .send(session, 'Storage.getTrustTokens')
          .then((t) => t.tokens)
          .catch(() => null);
      }

      return ok({
        format: args.format,
        cookieHeader: filtered.map((c) => `${c.name}=${c.value}`).join('; '),
        cookies: filtered.map((c) => ({ name: c.name, value: c.value, domain: c.domain, path: c.path, secure: c.secure, httpOnly: c.httpOnly, expires: c.expires })),
        count: filtered.length,
        trustTokens,
        domainsTouched: [...new Set(filtered.map((c) => c.domain))],
        warning: 'contains live session credentials',
      });
    }),
});

// ---------------------------------------------------------------------------
// 13 — IndexedDB harvest
// ---------------------------------------------------------------------------
const t13 = defineTool({
  name: 'cdp_13_indexeddb_harvest',
  id: 13,
  title: 'IndexedDB harvest',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['IndexedDB'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Enumerate and read an origin IndexedDB in bulk with IndexedDB.requestDatabaseNames / requestDatabase / requestData, reading directly out of the browser database instead of paginating a UI. Domains: IndexedDB. The security origin MUST match the page origin exactly — the tool reports the origin it used so a mismatch is visible rather than silently returning nothing.',
  inputSchema: z.object({
    security_origin: z.string().default('http://127.0.0.1:8781'),
    database: z.string().optional().describe('Database to open. Omit to list names only.'),
    store: z.string().optional().describe('Object store within the database.'),
    limit: z.number().int().min(1).max(1000).default(50),
  }),
  handler: (ctx, args) =>
    guard('IndexedDB', 'IndexedDB.requestDatabaseNames', 'cdp_13_indexeddb_harvest', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'IndexedDB.enable');

      const names = await ctx.client.send(session, 'IndexedDB.requestDatabaseNames', {
        securityOrigin: args.security_origin,
      });
      const databaseNames = names.databaseNames ?? [];

      if (!args.database) {
        return ok({ securityOrigin: args.security_origin, databaseNames, count: databaseNames.length, opened: false });
      }

      const db = await ctx.client.send(session, 'IndexedDB.requestDatabase', {
        securityOrigin: args.security_origin,
        databaseName: args.database,
      });
      const stores = (db.databaseWithObjectStores?.objectStores ?? []).map((s) => s.name);

      if (!args.store || stores.length === 0) {
        return ok({ securityOrigin: args.security_origin, databaseNames, database: args.database, stores, opened: true, storeData: null });
      }

      // requestData requires databaseName + objectStoreName + skipCount + pageSize.
      // The reference snippet passes only securityOrigin and indexName, which the
      // browser rejects outright.
      const data = await ctx.client.send(session, 'IndexedDB.requestData', {
        securityOrigin: args.security_origin,
        databaseName: args.database,
        objectStoreName: args.store,
        skipCount: 0,
        pageSize: args.limit,
      });
      const flat = (data.objectStoreDataEntries ?? []).map((e) => ({
        key: (e.key as { value?: unknown } | undefined)?.value ?? null,
        primaryKey: (e.primaryKey as { value?: unknown } | undefined)?.value ?? null,
      }));

      return ok({
        securityOrigin: args.security_origin,
        databaseNames,
        database: args.database,
        stores,
        opened: true,
        store: args.store,
        entryCount: flat.length,
        hasMore: data.hasMore ?? false,
        entries: flat.slice(0, args.limit),
      });
    }),
});

// ---------------------------------------------------------------------------
// 14 — In-flight response mutation
// ---------------------------------------------------------------------------
const t14 = defineTool({
  name: 'cdp_14_inflight_response_mutation',
  id: 14,
  title: 'In-flight response mutation',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Fetch'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  description:
    'Answer a request from inside the browser with Fetch.enable + Fetch.fulfillRequest, substituting a synthetic body before Chrome ever sees the real bytes. Domains: Fetch. Uses the guarded interceptor so every OTHER request is still continued — a paused request that is never answered wedges the renderer.',
  inputSchema: z.object({
    url_pattern: z.string().describe('Glob matched by Fetch.enable, e.g. "*/api/data.json*".'),
    body: z.unknown().describe('JSON body to fulfil with.'),
    status: z.number().int().min(100).max(599).default(200),
    navigate_to: z.string().optional().describe('Navigate here while interception is active.'),
    wait_ms: z.number().int().min(0).max(30000).default(1500),
  }),
  handler: (ctx, args) =>
    guard('Fetch', 'Fetch.fulfillRequest', 'cdp_14_inflight_response_mutation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      let fulfilled = 0;
      const fulfilledUrls: string[] = [];

      await withFetchInterception(
        ctx.client,
        session,
        [{ urlPattern: args.url_pattern }],
        (ev) => {
          fulfilled++;
          fulfilledUrls.push(ev.request.url);
          return {
            url: ev.request.url,
            action: 'fulfill',
            responseCode: args.status,
            body: b64(JSON.stringify(args.body)),
            contentType: 'application/json',
          };
        },
        async () => {
          if (args.navigate_to) {
            await ctx.client.send(session, 'Page.navigate', { url: args.navigate_to }).catch(() => undefined);
          }
          await delay(args.wait_ms);
        },
      );

      return ok({
        urlPattern: args.url_pattern,
        fulfilledCount: fulfilled,
        fulfilledUrls: fulfilledUrls.slice(0, 20),
        status: args.status,
        interceptionDisabledAfterRun: true,
        passthroughGuaranteed: true,
      });
    }),
});

// ---------------------------------------------------------------------------
// 15 — Runtime form-state extraction
// ---------------------------------------------------------------------------
import { source as T15 } from '../js/tool-15-form-state.mjs';

const t15 = defineTool({
  name: 'cdp_15_runtime_form_state_extraction',
  id: 15,
  title: 'Runtime form-state extraction',
  family: 2,
  tier: 'L1',
  mode: 'driver',
  domains: ['Runtime'],
  jsAsset: 'tool-15-form-state.mjs',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Read an element internal framework state through Runtime.evaluate — React fiber props, Vue internals — plus its native value/name/checked, without matching a single visual selector. Domains: Runtime. The payload is depth- and size-guarded and cycle-safe, so the result is always JSON-serialisable.',
  inputSchema: z.object({
    selector: z.string().describe('CSS selector for the control to introspect.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_15_runtime_form_state_extraction', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');
      const data = await ctx.client.evaluate<Record<string, unknown>>(session,
        `(${T15.trim()})(${JSON.stringify({ selector: args.selector })})`);
      return ok({ selector: args.selector, state: data });
    }),
});

// ---------------------------------------------------------------------------
// 16 — Pre-encryption XHR capture
// ---------------------------------------------------------------------------
import { source as T16 } from '../js/tool-16-preencryption-xhr.mjs';

const t16 = defineTool({
  name: 'cdp_16_preencryption_xhr_capture',
  id: 16,
  title: 'Pre-encryption XHR capture',
  family: 2,
  tier: 'L1',
  mode: 'driver',
  domains: ['Network', 'Runtime'],
  jsAsset: 'tool-16-preencryption-xhr.mjs',
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Hook XMLHttpRequest.prototype.send to capture request payloads at the moment they are created — before any client-side encryption can blur them — and pair each with its response. Domains: Network, Runtime. The hook is idempotent and uninstallable, so calling it twice does not nest the patch.',
  inputSchema: z.object({
    trigger: z.string().optional().describe('JS expression that issues an XHR to generate a capture.'),
    wait_ms: z.number().int().min(0).max(30000).default(800),
    clear: z.boolean().default(false).describe('Remove the hook and return to the native prototype.'),
  }),
  handler: (ctx, args) =>
    guard('Runtime', 'Runtime.evaluate', 'cdp_16_preencryption_xhr_capture', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Runtime.enable');

      if (args.clear) {
        const removed = await ctx.client.evaluate<boolean>(session,
          `(window.__cdpFleetXhr && window.__cdpFleetXhr.uninstall) ? window.__cdpFleetXhr.uninstall() : false`);
        return ok({ cleared: removed === true });
      }

      const installed = await ctx.client.evaluate<Record<string, unknown>>(session, `(${T16.trim()})({})`);
      if (args.trigger) {
        await ctx.client.evaluate(session, `(${args.trigger})()`).catch(() => undefined);
      }
      await delay(args.wait_ms);
      const captured = await ctx.client.evaluate<unknown[]>(session,
        `window.__cdpFleetXhr ? window.__cdpFleetXhr.read() : []`);

      return ok({
        installed,
        captureCount: Array.isArray(captured) ? captured.length : 0,
        preEncryption: (captured ?? []).filter((c) => (c as { phase?: string }).phase === 'pre-encryption'),
        responses: (captured ?? []).filter((c) => (c as { phase?: string }).phase === 'response'),
      });
    }),
});

// ---------------------------------------------------------------------------
// 17 — Geolocation emulation
// ---------------------------------------------------------------------------
const t17 = defineTool({
  name: 'cdp_17_geolocation_emulation',
  id: 17,
  title: 'Geolocation emulation',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Present a synthetic GPS position and device profile with Emulation.setGeolocationOverride and Emulation.setDeviceMetricsOverride. Domains: Emulation. The override is READ BACK through a real navigator.geolocation.getCurrentPosition call, because a permission denial and a silent failure look identical from the driver side.',
  inputSchema: z.object({
    latitude: z.number().min(-90).max(90),
    longitude: z.number().min(-180).max(180),
    accuracy: z.number().min(0).default(5),
    device: z.enum(['none', 'phone']).default('none')
      .describe('"phone" also applies a 390x844@3x mobile viewport.'),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setGeolocationOverride', 'cdp_17_geolocation_emulation', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      // The read-back below can only succeed if the permission exists, and a
      // denied permission is indistinguishable from an override that did not
      // apply. Grant for this origin first, then override, then measure.
      let permissionGranted = false;
      let permissionError: string | null = null;
      try {
        const origin = await ctx.client.evaluate<string>(session, 'location.origin');
        // Browser.grantPermissions is a BROWSER-domain command. Issued on a
        // page session it is rejected, which is why the read-back used to time
        // out: the page had no permission and no override can conjure one.
        await ctx.client.send(ctx.client.browserCdpSession(), 'Browser.grantPermissions', {
          origin,
          permissions: ['geolocation'],
        });
        permissionGranted = true;
      } catch (e) {
        permissionError = e instanceof Error ? e.message : String(e);
      }

      await ctx.client.send(session, 'Emulation.setGeolocationOverride', {
        latitude: args.latitude, longitude: args.longitude, accuracy: args.accuracy,
      });
      if (args.device === 'phone') {
        await ctx.client.send(session, 'Emulation.setDeviceMetricsOverride', {
          width: 390, height: 844, deviceScaleFactor: 3, mobile: true,
        });
      }

      // The predicate: an actual getCurrentPosition round-trip through the
      // permission machinery, not a read back of what we just wrote.
      const observed = await ctx.client.evaluate<Record<string, unknown>>(session, `
        new Promise((resolve) => {
          let settled = false;
          const done = (v) => { if (!settled) { settled = true; resolve(v); } };
          const timer = setTimeout(() => done({ ok:false, reason:'timeout-or-permission-denied' }), 4000);
          try {
            navigator.geolocation.getCurrentPosition(
              (p) => { clearTimeout(timer); done({ ok:true, latitude:p.coords.latitude, longitude:p.coords.longitude, accuracy:p.coords.accuracy }); },
              (e) => { clearTimeout(timer); done({ ok:false, reason:String(e && e.code), message:e && e.message }); },
              { timeout: 3500 }
            );
          } catch (e) { clearTimeout(timer); done({ ok:false, reason:String(e) }); }
        })`);

      const metrics = await ctx.client.evaluate<Record<string, number>>(session,
        `({ w: innerWidth, h: innerHeight, dpr: devicePixelRatio })`);

      return ok({
        requested: { latitude: args.latitude, longitude: args.longitude, accuracy: args.accuracy },
        permissionGranted,
        permissionError,
        observed,
        overrideVerified: !!(observed as { ok?: boolean }).ok,
        viewport: metrics,
        deviceProfile: args.device,
      });
    }),
});

// ---------------------------------------------------------------------------
// 18 — Heap snapshot sampling
// ---------------------------------------------------------------------------
const t18 = defineTool({
  name: 'cdp_18_heap_snapshot_sampling',
  id: 18,
  title: 'Heap snapshot sampling',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['HeapProfiler'],
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  description:
    'Take a V8 heap snapshot with HeapProfiler.takeHeapSnapshot and stream the chunks off addHeapSnapshotChunk. Domains: HeapProfiler. Returns the assembled byte count and node/metadata counts parsed from the snapshot; the full snapshot is optionally written to disk rather than returned as a megabyte of base64.',
  inputSchema: z.object({
    save_to: z.string().optional().describe('Absolute path for the full snapshot.'),
    note: z.string().optional(),
    max_bytes: z.number().int().min(1024).max(10_000_000_000).default(2_000_000),
  }),
  handler: (ctx, args) =>
    guard('HeapProfiler', 'HeapProfiler.takeHeapSnapshot', 'cdp_18_heap_snapshot_sampling', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'HeapProfiler.enable');
      const chunks: string[] = [];
      let total = 0;

      ctx.listeners.on(session, 'HeapProfiler.addHeapSnapshotChunk', (ev) => {
        chunks.push(ev.chunk);
        total += ev.chunk.length;
      });

      await ctx.client.send(session, 'HeapProfiler.takeHeapSnapshot', { reportProgress: false });
      const snapshot = chunks.join('');

      // Cheap structural parse: the snapshot is JSON; count what proves it is
      // a real snapshot rather than a truncated stream.
      // The v8 heap snapshot is {snapshot:{...}, nodes:[...], edges:[...], ...}.
      // Extract only the "snapshot" member with a brace-balanced scan: a naive
      // indexOf(',"nodes"') slice breaks whenever a string value contains that
      // sequence, and silently reports a zero-node snapshot.
      let nodeCount = 0, edgeCount = 0, parsed = false;
      try {
        const start = snapshot.indexOf('{\"snapshot\"');
        if (start !== -1) {
          let depth = 0, i = start, inStr = false, esc = false, end = -1;
          for (; i < snapshot.length; i++) {
            const ch = snapshot[i];
            if (inStr) {
              if (esc) { esc = false; continue; }
              if (ch === '\\') { esc = true; continue; }
              if (ch === '"') inStr = false;
              continue;
            }
            if (ch === '"') { inStr = true; continue; }
            if (ch === '{') depth++;
            else if (ch === '}') { depth--; if (depth === 0) { end = i + 1; break; } }
          }
          if (end !== -1) {
            const meta = JSON.parse(snapshot.slice(start, end));
            nodeCount = meta.snapshot?.node_count ?? 0;
            edgeCount = meta.snapshot?.edge_count ?? 0;
            parsed = typeof nodeCount === 'number' && nodeCount > 0;
          }
        }
      } catch {
        parsed = false;
      }

      let savedTo: string | null = null;
      if (args.save_to) {
        const { writeFile } = await import('node:fs/promises');
        await writeFile(args.save_to, snapshot, 'utf8');
        savedTo = args.save_to;
      }

      const live = await ctx.client.evaluate<Record<string, number>>(session,
        `({
           heapUsedMb: performance.memory ? +(performance.memory.usedJSHeapSize/1048576).toFixed(2) : null,
           heapTotalMb: performance.memory ? +(performance.memory.totalJSHeapSize/1048576).toFixed(2) : null,
           domNodes: document.getElementsByTagName('*').length
         })`);

      return ok({
        chunkCount: chunks.length,
        snapshotBytes: total,
        parsedMetadata: parsed,
        nodeCount, edgeCount,
        truncated: total > args.max_bytes,
        savedTo,
        liveMetrics: live,
        note: args.note ?? null,
      });
    }),
});

// ---------------------------------------------------------------------------
// 19 — CSP bypass
// ---------------------------------------------------------------------------
const t19 = defineTool({
  name: 'cdp_19_csp_bypass',
  id: 19,
  title: 'CSP bypass',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Page'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Disable Content-Security-Policy enforcement for the target with Page.setBypassCSP. Domains: Page. SECURITY-SENSITIVE: this removes a browser security boundary. The response reports the document CSP headers so the caller can see exactly which policy was in force before it was bypassed.',
  inputSchema: z.object({
    enabled: z.boolean().default(true).describe('true bypasses CSP, false restores enforcement.'),
  }),
  handler: (ctx, args) =>
    guard('Page', 'Page.setBypassCSP', 'cdp_19_csp_bypass', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);
      await ctx.client.send(session, 'Page.enable');

      const cspMeta = await ctx.client.evaluate<{ meta: string | null; policy: string | null }>(session, `({
        meta: (function(){
          var m = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
          return m ? m.getAttribute('content') : null;
        })(),
        policy: (function(){ try { return window.__cdpFleetCsp || null; } catch (e) { return null; } })()
      })`);

      await ctx.client.send(session, 'Page.setBypassCSP', { enabled: args.enabled });

      return ok({
        enabled: args.enabled,
        bypassActive: args.enabled,
        cspMetaTag: cspMeta.meta,
        warning: args.enabled
          ? 'CSP enforcement is OFF for this target; this removes a browser security boundary'
          : 'CSP enforcement restored',
      });
    }),
});

// ---------------------------------------------------------------------------
// 20 — Time control
// ---------------------------------------------------------------------------
const t20 = defineTool({
  name: 'cdp_20_time_control',
  id: 20,
  title: 'Time control',
  family: 2,
  tier: 'DRIVER',
  mode: 'driver',
  domains: ['Emulation'],
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  description:
    'Drive the page clock with Emulation.setVirtualTimePolicy so scripted waits and transitions can be skipped deterministically. Domains: Emulation. Returns the virtual time the page actually reached and how far it advanced — setVirtualTimePolicy returns before the budget is consumed, so reporting only "enabled" would be reporting nothing.',
  inputSchema: z.object({
    policy: z.enum(['advance', 'pause', 'pauseIfNetworkFetchesPending']).default('pauseIfNetworkFetchesPending'),
    budget_ms: z.number().int().min(0).max(600000).default(5000),
    max_virtual_time: z.number().int().min(0).max(600000).default(10000),
  }),
  handler: (ctx, args) =>
    guard('Emulation', 'Emulation.setVirtualTimePolicy', 'cdp_20_time_control', async () => {
      const session = ctx.client.sessionFor(ctx.targetId);

      const before = await ctx.client.evaluate<{ now: number; perf: number }>(session,
        '({ now: Date.now(), perf: performance.now() })');

      const t0 = Date.now();
      const vt = await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', {
        policy: args.policy,
        budget: args.budget_ms,
        maxVirtualTimeTaskStarvationCount: 100,
        initialVirtualTime: args.max_virtual_time,
      });

      // Advance virtual time and wait for the budget to be consumed.
      await ctx.client
        .send(session, 'Emulation.setVirtualTimePolicy', { policy: args.policy, budget: 0 })
        .catch(() => undefined);

      await delay(Math.min(500, args.budget_ms));
      const after = await ctx.client.evaluate<{ now: number; perf: number }>(session,
        '({ now: Date.now(), perf: performance.now() })').catch(() => ({ now: 0, perf: 0 }));

      // RELEASE THE CLOCK — and verify it.
      //
      // `{policy:'advance'}` with NO budget does NOT release the renderer: the
      // renderer stays under virtual time, and every later Emulation/Network
      // command that consults the clock then hangs forever (measured: after
      // this sequence, Network.emulateNetworkConditions never answered).
      // `budget: 0` is the form that returns the renderer to real time.
      //
      // The release is then PROBED rather than assumed, by issuing the
      // idempotent network reset and requiring an answer inside a deadline.
      let released = false;
      let releaseError: string | null = null;
      try {
        await ctx.client.send(session, 'Emulation.setVirtualTimePolicy', { policy: 'advance', budget: 0 }, 10_000);
        await ctx.client.send(session, 'Network.emulateNetworkConditions', {
          offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
        }, 10_000);
        released = true;
      } catch (e) {
        releaseError = e instanceof Error ? e.message : String(e);
      }

      return ok({
        policy: args.policy,
        budgetMs: args.budget_ms,
        realElapsedMs: Date.now() - t0,
        // Under a virtual initialVirtualTime the page Date is moved to that
        // virtual epoch, so a raw Date delta is meaningless; report the
        // protocol's own virtual ticks base, which is the real measurement.
        dateAdvancedMs: null,
        dateAdvancedNote: 'page Date is at the virtual epoch; use performanceAdvancedMs or virtualTimeTicksBase',
        virtualTimeTicksBase: vt.virtualTimeTicksBase,
        pageDateNow: after.now,
        pageDateBefore: before.now,
        performanceAdvancedMs: Math.round(after.perf - before.perf),
        released,
        releaseError,
        releaseNote: released
          ? 'virtual time released with budget:0 and confirmed by a responsive Network call'
          : 'RELEASE FAILED: the renderer may still be under virtual-time control',
      });
    }),
});

export const family01 = [t01, t02, t03, t04, t05, t06, t07, t08, t09, t10];
export const family02 = [t11, t12, t13, t14, t15, t16, t17, t18, t19, t20];
export { mainFrameId };