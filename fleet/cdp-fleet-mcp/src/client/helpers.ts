/**
 * cdp-fleet-mcp — protocol-rail helpers shared by the tool families.
 *
 * The single most important helper here is `withFetchInterception`. The
 * reference snippets enable `Fetch` and then register a listener, and they
 * never guarantee that every paused request gets exactly one of
 * `continueRequest` / `fulfillRequest` / `failRequest`. The protocol is
 * explicit that a request "will be paused until client calls one of
 * failRequest, fulfillRequest or continueRequest" — miss one and the renderer
 * blocks forever. CDP also fires DUPLICATE `Fetch.requestPaused` events for a
 * single request (puppeteer#7802), so answering twice is equally fatal.
 *
 * Three rules follow, and they are enforced structurally rather than by
 * convention:
 *   1. the listener is installed BEFORE `Fetch.enable` (the naive order races);
 *   2. every requestId is answered exactly once, tracked in a Set;
 *   3. `Fetch.disable` runs in a `finally`, so a handler that throws cannot
 *      leave the page permanently paused.
 */

import type { CDPSession } from 'puppeteer-core';
import type { ProtocolMapping } from 'devtools-protocol/types/protocol-mapping.js';
import { RawCdpClient, CdpCallError, asCdpError } from './RawCdpClient.js';
import { CdpError, ok, err, ToolResult } from '../types.js';
import { ENABLE_COMMANDS, EnableCommand } from './generated/enable-commands.js';

type FetchEnableParams = NonNullable<ProtocolMapping.Commands['Fetch.enable']['paramsType'][0]>;
export type FetchPattern = FetchEnableParams['patterns'];

export interface FetchDecision {
  /** URL matched. */
  readonly url: string;
  readonly action: 'continue' | 'fulfill' | 'fail';
  /** HTTP status for a fulfill. */
  readonly responseCode?: number;
  /** Base64 body for a fulfill. */
  readonly body?: string;
  /** Content-Type header for a fulfill. */
  readonly contentType?: string;
  /** errorReason for a fail. */
  readonly errorReason?: 'Failed' | 'Aborted' | 'AccessDenied' | 'BlockedByClient' | 'TimedOut' | 'ConnectionFailed' | 'ConnectionReset' | 'ConnectionRefused' | 'ConnectionAborted' | 'ConnectionClosed' | 'NameNotResolved' | 'InternetDisconnected' | 'AddressUnreachable';
}

/**
 * Run `fn` with `Fetch` interception active on `session`.
 *
 * `decide` is called once per DISTINCT requestId. Returning `undefined`
 * continues the request untouched, which makes the common "intercept one URL
 * and pass the rest" case safe by default rather than by remembering to code
 * the fallthrough.
 */
export async function withFetchInterception<T>(
  client: RawCdpClient,
  session: CDPSession,
  patterns: FetchPattern,
  decide: (event: ProtocolMapping.Events['Fetch.requestPaused'][0]) => Promise<FetchDecision | undefined> | FetchDecision | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const answered = new Set<string>();
  const seen = new Set<string>();

  const handler = (event: ProtocolMapping.Events['Fetch.requestPaused'][0]): void => {
    const id = event.requestId;
    // Duplicate pause for a request we already answered: re-answering is a
    // protocol error and, in practice, wedges the connection.
    if (answered.has(id)) return;
    if (seen.has(id)) return;
    seen.add(id);

    void (async () => {
      let decision: FetchDecision | undefined;
      try {
        decision = await decide(event);
      } catch {
        // A throwing decider must not strand the request. Fail it closed.
        decision = {
          url: event.request.url,
          action: 'fail',
          errorReason: 'Failed',
        };
      }
      if (!decision) decision = { url: event.request.url, action: 'continue' };
      if (answered.has(id)) return;
      answered.add(id);

      try {
        if (decision.action === 'continue') {
          await client.send(session, 'Fetch.continueRequest', { requestId: id });
        } else if (decision.action === 'fail') {
          await client.send(session, 'Fetch.failRequest', {
            requestId: id,
            errorReason: decision.errorReason ?? 'Failed',
          });
        } else {
          await client.send(session, 'Fetch.fulfillRequest', {
            requestId: id,
            responseCode: decision.responseCode ?? 200,
            responseHeaders: [
              { name: 'Content-Type', value: decision.contentType ?? 'application/json' },
              { name: 'Access-Control-Allow-Origin', value: '*' },
            ],
            body: decision.body ?? '',
          });
        }
      } catch {
        // The renderer may already have gone away; nothing left to answer.
        answered.add(id);
      }
    })();
  };

  // Rule 1: listener first, enable second.
  session.on('Fetch.requestPaused', handler as (...a: unknown[]) => void);
  try {
    await client.send(session, 'Fetch.enable', { patterns });
    return await fn();
  } finally {
    // Rule 3: always tear down, so the page is never left paused.
    try {
      session.off('Fetch.requestPaused', handler as (...a: unknown[]) => void);
      await client.send(session, 'Fetch.disable');
    } catch {
      /* session or domain already gone */
    }
  }
}

/** Base64-encode a UTF-8 string without assuming Buffer is global. */
export function b64(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64');
}

/** Run a handler body, converting any throw into a typed ToolResult. */
export async function guard(
  domain: string,
  method: string,
  tool: string,
  // Deliberately widened to ToolResult (the union) rather than ToolResult<T>:
  // a generic here would pin T to whichever `ok()` branch TS saw first and
  // then reject every other branch of the same handler as incompatible.
  fn: () => Promise<ToolResult>,
): Promise<ToolResult> {
  try {
    return await fn();
  } catch (thrown) {
    const e = asCdpError(thrown, domain, method);
    return err({ ...e, tool });
  }
}

/**
 * Evaluate an expression and return a REMOTE HANDLE (objectId) rather than a
 * deep-copied value.
 *
 * This exists because `returnByValue: true` — correct for data, fatal for
 * nodes — serialises a DOM element as `{}`, so every downstream call that
 * expected an objectId silently received undefined. Anything that hands a
 * result to DOM.describeNode / DOM.resolveNode must use this.
 */
export async function evaluateForHandle(
  client: RawCdpClient,
  session: CDPSession,
  expression: string,
  contextId?: number,
): Promise<string | null> {
  const params: ProtocolMapping.Commands['Runtime.evaluate']['paramsType'][0] = {
    expression,
    awaitPromise: true,
    returnByValue: false,
    userGesture: true,
    ...(contextId !== undefined ? { contextId } : {}),
  };
  const res = await client.send(session, 'Runtime.evaluate', params);
  if (res.exceptionDetails) {
    const d = res.exceptionDetails;
    throw new Error(d.exception?.description ?? d.text ?? 'page exception while resolving handle');
  }
  return res.result?.objectId ?? null;
}

/** Sleep, used where the protocol genuinely requires waiting. */
export const delay = (ms: number): Promise<void> =>
  new Promise((r) => setTimeout(r, ms));

/**
 * Get the frame id of the page's main frame, or a typed NO_FRAME error.
 * Several families (isolated worlds, DOMSnapshot scoping, OOPIF work) are
 * meaningless without it, and guessing produces empty results that read as
 * success.
 */
export async function mainFrameId(
  client: RawCdpClient,
  session: CDPSession,
): Promise<string> {
  try {
    const { frameTree } = await client.send(session, 'Page.getFrameTree');
    const id = frameTree.frame.id;
    if (!id) throw new Error('main frame has no id');
    return id;
  } catch (thrown) {
    if (thrown instanceof CdpCallError) throw thrown;
    throw new CdpCallError({
      domain: 'Page',
      method: 'Page.getFrameTree',
      code: 'NO_FRAME',
      message: `could not resolve main frame: ${String(thrown)}`,
      retriable: true,
    });
  }
}

/**
 * Enable a set of domains, tolerating the ones this browser build lacks.
 *
 * A single absent domain should degrade one tool, not abort the tool that
 * happened to batch several enables with it. Each failure is returned so the
 * caller can report what actually ran.
 */
export async function enableDomains(
  client: RawCdpClient,
  session: CDPSession,
  domains: readonly string[],
): Promise<{ enabled: string[]; unsupported: string[] }> {
  const enabled: string[] = [];
  const unsupported: string[] = [];
  for (const d of domains) {
    const candidate = `${d}.enable`;
    // Only a KNOWN enable command is sent. Guessing a method name and having
    // the browser reject it is indistinguishable, in the output, from a
    // domain that genuinely does not exist — so we never guess.
    if (!ENABLE_COMMANDS.includes(candidate as EnableCommand)) {
      unsupported.push(d);
      continue;
    }
    try {
      await client.send(session, candidate as EnableCommand);
      enabled.push(d);
    } catch {
      unsupported.push(d);
    }
  }
  return { enabled, unsupported };
}

/** Re-export for tool modules. */
export { ok, err };
export type { CdpError, ToolResult };