/**
 * RawCdpClient — a typed, fail-closed wrapper over puppeteer-core CDPSession.
 *
 * Why raw CDP rather than Puppeteer's high-level page API (master prompt
 * "Output Request / Briefly explain"):
 *
 *   The high-level API answers "goto this URL" and "click this selector". The
 *   catalog is a catalogue of things the high-level API deliberately
 *   does not expose: a paused Fetch.requestPaused that must be answered before
 *   the renderer continues, an isolated world that shares the DOM but not the
 *   JS heap, a screencast frame that must be acked as real backpressure, a
 *   service-worker target whose lifetime changes the moment you attach to it.
 *   Every one of those is a protocol-rail fact. Once you go through
 *   page.goto()/page.click() you have lost the ability to observe or control
 *   it, because the abstraction has already consumed the event. So we hold the
 *   CDPSession directly and speak the protocol; Puppeteer is used only as a
 *   transport and connection manager.
 */

import type { CDPSession, Browser, Page } from 'puppeteer-core';
import type { ProtocolMapping } from 'devtools-protocol/types/protocol-mapping.js';
import { CdpError, CdpErrorCode } from '../types.js';

type CommandName = keyof ProtocolMapping.Commands;
type CommandParams<M extends CommandName> =
  ProtocolMapping.Commands[M]['paramsType'][0];
type CommandReturn<M extends CommandName> =
  ProtocolMapping.Commands[M]['returnType'];

/** Event names usable with {@link RawCdpClient.on}. */
export type CdpEventName = keyof ProtocolMapping.Events;

/**
 * Scoped listener registration.
 *
 * The reference snippets call `session.on(...)` with no way to remove the
 * handler, so a long-lived fleet grows an unbounded listener set and the same
 * request is mirrored N times. Every handler here receives a scope; listeners
 * registered on it are detached when the tool call settles, pass or fail.
 */
export interface ListenerScope {
  /** Subscribe to a protocol event for the lifetime of this scope. */
  on<M extends CdpEventName>(
    session: CDPSession,
    event: M,
    handler: (params: ProtocolMapping.Events[M][0]) => void,
  ): void;
  /** Detach every listener registered through this scope. Never throws. */
  dispose(): void;
  /** Number of live listeners — reported so a leak is measurable, not assumed. */
  size(): number;
}

/** Converts an unknown throwable into a typed CdpError. */
export function toCdpError(
  thrown: unknown,
  domain: string,
  method: string,
  tool?: string,
): CdpError {
  const base: CdpError = {
    domain,
    method,
    code: 'CDP_REJECTED',
    message: describe(thrown),
    retriable: false,
    ...(tool ? { tool } : {}),
  };

  // Puppeteer rejects with a ProtocolError carrying the CDP message text.
  // Chrome's CDP error strings are stable enough to classify, and classifying
  // them is what makes `retriable` mean something instead of guessing.
  const text = base.message;
  if (/wasn't found|No target with given id|Target closed|Session closed/i.test(text)) {
    return { ...base, code: 'NO_TARGET', retriable: false };
  }
  if (/No frame for given id|Could not find object with given id/i.test(text)) {
    return { ...base, code: 'NO_FRAME', retriable: false };
  }
  if (/Timed out|timeout/i.test(text)) {
    return { ...base, code: 'TIMEOUT', retriable: true };
  }
  if (/not found|Not implemented|Unsupported|Unknown command/i.test(text)) {
    return { ...base, code: 'UNSUPPORTED', retriable: false };
  }
  if (/Invalid parameters|Invalid parameters|invalid value/i.test(text)) {
    return { ...base, code: 'INVALID_ARGS', retriable: false };
  }
  if (/Session with given id not found|Target closed/i.test(text)) {
    return { ...base, code: 'NO_TARGET', retriable: false };
  }
  const protoCode = /^\s*-?\d+/.exec(text);
  return protoCode
    ? { ...base, protocolCode: Number(protoCode[0].trim()) }
    : base;
}

function describe(thrown: unknown): string {
  if (thrown instanceof Error) return thrown.message;
  if (typeof thrown === 'string') return thrown;
  try {
    return JSON.stringify(thrown);
  } catch {
    return String(thrown);
  }
}

/** Raised internally so a `send()` failure becomes a typed CdpError result. */
export class CdpCallError extends Error {
  readonly detail: CdpError;
  constructor(detail: CdpError) {
    super(detail.message);
    this.name = 'CdpCallError';
    this.detail = detail;
  }
}

export interface RawCdpClientOptions {
  /** ws:// or http:// endpoint of an ALREADY-RUNNING Chrome. Never downloads. */
  browserURL: string;
  /** Default CDP command timeout in ms. */
  commandTimeoutMs?: number;
  /** Default waitForEvent timeout in ms. */
  eventTimeoutMs?: number;
  /**
   * Puppeteer connection-wide protocolTimeout in ms. This is the ceiling that
   * the "Increase the 'protocolTimeout' setting" error names; per-call timeouts
   * (commandTimeoutMs) are capped by it, so a large-output command needs BOTH
   * raised. Fixed 2026-11-03: was never passed, so it silently stayed at
   * puppeteer's default while large payload tools (heap snapshot, forensic
   * mirror, flamegraph) hit the 30 s command cap and reported TIMEOUT.
   */
  protocolTimeoutMs?: number;
}

interface AttachedTarget {
  targetId: string;
  session: CDPSession;
  type: string;
  url: string;
  /** True when the target is paused waiting for Runtime.runIfWaitingForDebugger. */
  paused: boolean;
}

export class RawCdpClient {
  private browser: Browser | null = null;
  private browserSession: CDPSession | null = null;
  /** One CDPSession per target. The core invariant of the whole server. */
  private readonly sessions = new Map<string, AttachedTarget>();
  private readonly pendingWaiters = new Map<
    string,
    { resolve: (v: unknown) => void; reject: (e: unknown) => void }
  >();

  private readonly opts: Required<RawCdpClientOptions>;
  private browserVersion: { product: string; protocolVersion: string } | null =
    null;

  constructor(options: RawCdpClientOptions) {
    this.opts = {
      // Fixed 2026-11-03 per operator instruction ("extend the timeout periods
      // to accommodate large outputs"): 30 s could not hold a heap snapshot,
      // forensic mirror or CPU profile round-trip. 5 min command / 1 min event
      // / 10 min protocol ceiling; all three overridable via CDP_*_TIMEOUT_MS.
      commandTimeoutMs: options.commandTimeoutMs ?? 300_000,
      eventTimeoutMs: options.eventTimeoutMs ?? 60_000,
      protocolTimeoutMs: options.protocolTimeoutMs ?? 600_000,
      browserURL: options.browserURL,
    };
  }

  /** True once {@link connect} has resolved and the connection is still up. */
  get connected(): boolean {
    return this.browser?.connected === true;
  }

  get version(): { product: string; protocolVersion: string } | null {
    return this.browserVersion;
  }

  /** targetId -> { type, url } for every attached target. */
  listTargets(): ReadonlyMap<string, { type: string; url: string }> {
    const out = new Map<string, { type: string; url: string }>();
    for (const [id, t] of this.sessions) out.set(id, { type: t.type, url: t.url });
    return out;
  }

  /**
   * Connect to the already-running browser and take ownership of the session
   * map. Chromium is never downloaded: we attach to a live endpoint.
   */
  async connect(): Promise<{ product: string; protocolVersion: string }> {
    if (this.connected) {
      if (this.browserVersion) return this.browserVersion;
    }
    // Dynamic import keeps puppeteer-core out of the module graph until we
    // actually need it, so a `tools/list` never pays the load cost.
    const puppeteer = await import('puppeteer-core');

    let browser: Browser;
    try {
      browser = await puppeteer.connect({
        browserURL: this.opts.browserURL,
        defaultViewport: null,
        // Connection-wide ceiling; without it puppeteer's own default applies
        // and large-output commands die with the protocolTimeout error even
        // when commandTimeoutMs is generous. See RawCdpClientOptions.
        protocolTimeout: this.opts.protocolTimeoutMs,
      });
    } catch (cause) {
      throw new CdpCallError(
        toCdpError(
          cause,
          'Browser',
          'connect',
        ),
      );
    }
    this.browser = browser;

    // A browser-level session. Browser.* domains live here only — a page
    // session has no Browser domain and vice versa.
    this.browserSession = await browser.target().createCDPSession();

    const version = await this.browserSession
      .send('Browser.getVersion')
      .catch(() => null);
    this.browserVersion = {
      product: version?.product ?? 'unknown',
      protocolVersion: version?.protocolVersion ?? 'unknown',
    };

    // Child sessions created by auto-attach surface on the CONNECTION, not on
    // the session that requested them. Without this listener every OOPIF and
    // worker session is invisible and tools 59/73/78 would silently no-op.
    const connection = this.browserSession.connection();
    if (connection) {
      connection.on('sessionattached', (session: CDPSession) => {
        void this.adoptChildSession(session);
      });
      connection.on('sessiondetached', (session: CDPSession) => {
        this.sessions.delete(session.id());
      });
    }

    await this.browserSession.send('Target.setDiscoverTargets', { discover: true });
    // flatten:true is the documented forward-compatible mode: commands carry a
    // sessionId instead of nesting responses. Non-flattened mode is slated for
    // removal (crbug.com/991325), so a non-flattened server would be writing
    // to a deprecated API.
    await this.browserSession.send('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    // Adopt targets that already existed before we attached.
    const { targetInfos } = await this.browserSession.send('Target.getTargets');
    for (const info of targetInfos) {
      if (info.type !== 'page' && info.type !== 'tab') continue;
      try {
        const { sessionId } = await this.browserSession.send(
          'Target.attachToTarget',
          { targetId: info.targetId, flatten: true },
        );
        const child = connection?.session(sessionId);
        if (child) {
          this.sessions.set(info.targetId, {
            targetId: info.targetId,
            session: child,
            type: info.type,
            url: info.url,
            paused: false,
          });
        }
      } catch {
        // A target can vanish between getTargets and attachToTarget. That is a
        // race with the browser, not a server fault; the target is simply not
        // in the pool and the caller gets a typed NO_TARGET for it.
      }
    }

    return this.browserVersion;
  }

  /**
   * Register a freshly auto-attached child session.
   *
   * The service-worker branch is the single most important asymmetry in this
   * file. Puppeteer's own TargetManager silently detaches from service workers
   * because "being attached to service workers will prevent them from ever
   * being destroyed" (and crbug.com/1371432: a paused SW never wakes). So for
   * `service_worker` we deliberately do NOT hold the auto-attach session open
   * and do NOT resume a debugger pause — we hand it back and drive the worker
   * through an explicit attach inside tool 73 where the caller asked for it.
   */
  private async adoptChildSession(session: CDPSession): Promise<void> {
    let info: { targetId: string; type: string; url: string } | null = null;
    try {
      const targets = await this.browserSession!.send('Target.getTargets');
      info =
        targets.targetInfos.find((t) => t.targetId === session.id()) ?? null;
    } catch {
      info = null;
    }
    const type = info?.type ?? 'unknown';
    const url = info?.url ?? '';
    const targetId = info?.targetId ?? session.id();

    if (type === 'service_worker') {
      // Do not keep it: the SW lifetime is owned by the page, not by us.
      void this.browserSession
        ?.send('Target.detachFromTarget', { sessionId: session.id() })
        .catch(() => undefined);
      return;
    }

    this.sessions.set(targetId, {
      targetId,
      session,
      type,
      url,
      paused: true,
    });

    // Recurse: a worker can itself own an OOPIF.
    await Promise.all([
      session
        .send('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: true,
        })
        .catch(() => undefined),
      // Mandatory pair. setAutoAttach with waitForDebuggerOnStart pauses the
      // new target; without this call it never runs a line of script.
      session.send('Runtime.runIfWaitingForDebugger').catch(() => undefined),
    ]);
  }

  /** Explicitly attach to a target id (page, OOPIF, worker). */
  async attachTarget(targetId: string): Promise<CDPSession> {
    const existing = this.sessions.get(targetId);
    if (existing) return existing.session;
    if (!this.browserSession) {
      throw new CdpCallError(
        toCdpError(new Error('not connected'), 'Browser', 'attachTarget'),
      );
    }
    try {
      const { sessionId } = await this.browserSession.send('Target.attachToTarget', {
        targetId,
        flatten: true,
      });
      const connection = this.browserSession.connection();
      const session = connection?.session(sessionId);
      if (!session) {
        throw new Error(`session ${sessionId} did not materialise on connection`);
      }
      this.sessions.set(targetId, { targetId, session, type: 'unknown', url: '', paused: false });
      return session;
    } catch (cause) {
      throw new CdpCallError(toCdpError(cause, 'Target', 'attachToTarget'));
    }
  }

  /**
   * Detach a target this client explicitly attached, leaving it running.
   *
   * Used by cross-target harvesting: the tool attaches to a sub-frame to read
   * it, and MUST give the session back or the frame stays debugger-attached for
   * the life of the server.
   */
  async detachTarget(targetId: string): Promise<void> {
    if (!this.browserSession) return;
    const t = this.sessions.get(targetId);
    if (!t) return;
    try {
      await this.browserSession.send('Target.detachFromTarget', { targetId }, { timeout: 5000 });
    } catch {
      /* the target may already be gone; detaching is best-effort */
    }
    this.sessions.delete(targetId);
  }

  /** The session for a target, or a typed error. Never returns undefined. */
  sessionFor(targetId: string): CDPSession {
    const t = this.sessions.get(targetId);
    if (!t) {
      throw new CdpCallError({
        domain: 'Target',
        method: 'getSession',
        code: 'NO_TARGET',
        message: `target ${targetId} is not attached; call cdp_list_targets or cdp_new_target first`,
        retriable: false,
      });
    }
    return t.session;
  }

  /**
   * Send a protocol command typed against devtools-protocol. Any rejection is
   * converted to a CdpCallError carrying a typed CdpError — it is never
   * swallowed and never becomes a silent default.
   */
  async send<M extends CommandName>(
    session: CDPSession,
    method: M,
    params?: CommandParams<M>,
    timeoutMs?: number,
  ): Promise<CommandReturn<M>> {
    const [domain] = String(method).split('.') as [string];
    try {
      return await session.send(method, params, {
        timeout: timeoutMs ?? this.opts.commandTimeoutMs,
      });
    } catch (cause) {
      if (cause instanceof CdpCallError) throw cause;
      throw new CdpCallError(toCdpError(cause, domain, String(method)));
    }
  }

  /**
   * Is `method` implemented on this browser build?
   *
   * Probes with a real (usually minimal) call rather than a name lookup,
   * because a method can exist in the protocol definition and be absent from a
   * given Chrome. Used to report capability honestly instead of guessing.
   */
  async supports<M extends CommandName>(
    session: CDPSession,
    method: M,
    params?: CommandParams<M>,
  ): Promise<boolean> {
    try {
      await this.send(session, method, params, 8000);
      return true;
    } catch (e) {
      const code = e instanceof CdpCallError ? e.detail.code : 'INTERNAL';
      return !(code === 'UNSUPPORTED' || code === 'NO_TARGET');
    }
  }

  /** Fire-and-forget event subscription for the duration of `scope`. */
  listen<M extends CdpEventName>(
    scope: ListenerScope,
    session: CDPSession,
    event: M,
    handler: (params: ProtocolMapping.Events[M][0]) => void,
  ): void {
    scope.on(session, event, handler);
  }

  /** A fresh scope. Dispose it in a `finally`. */
  newScope(): ListenerScope {
    const entries: { session: CDPSession; event: string; handler: (...a: never[]) => void }[] = [];
    return {
      on(session, event, handler) {
        const wrapped = handler as (...a: never[]) => void;
        session.on(event as string, wrapped as (...a: unknown[]) => void);
        entries.push({ session, event: event as string, handler: wrapped });
      },
      dispose() {
        for (const e of entries) {
          try {
            e.session.off(e.event as string, e.handler as (...a: unknown[]) => void);
          } catch {
            // A detached session rejects off(); the listener is gone with it.
          }
        }
        entries.length = 0;
      },
      size() {
        return entries.length;
      },
    };
  }

  /**
   * Resolve on the next matching event, or reject with a typed TIMEOUT.
   * Always detaches, including on timeout — a leaked one-shot waiter would
   * accumulate for the life of the server.
   */
  waitForEvent<M extends CdpEventName>(
    session: CDPSession,
    event: M,
    predicate?: (p: ProtocolMapping.Events[M][0]) => boolean,
    timeoutMs?: number,
  ): Promise<ProtocolMapping.Events[M][0]> {
    const key = `${session.id()}:${String(event)}`;
    return new Promise<ProtocolMapping.Events[M][0]>((resolve, reject) => {
      const limit = timeoutMs ?? this.opts.eventTimeoutMs;
      const timer = setTimeout(() => {
        cleanup();
        this.pendingWaiters.delete(key);
        reject(
          new CdpCallError({
            domain: String(event).split('.')[0] ?? 'Runtime',
            method: String(event),
            code: 'TIMEOUT',
            message: `timed out after ${limit}ms waiting for ${String(event)}`,
            retriable: true,
          }),
        );
      }, limit);
      const handler = (params: ProtocolMapping.Events[M][0]): void => {
        if (predicate && !predicate(params)) return;
        cleanup();
        this.pendingWaiters.delete(key);
        resolve(params);
      };
      const cleanup = (): void => {
        clearTimeout(timer);
        try {
          session.off(event as string, handler as (...a: unknown[]) => void);
        } catch {
          /* session already gone */
        }
      };
      session.on(event as string, handler as (...a: unknown[]) => void);
      this.pendingWaiters.set(key, {
        resolve: resolve as (v: unknown) => void,
        reject: reject as (e: unknown) => void,
      });
    });
  }

  /**
   * Evaluate an expression and RETURN THE VALUE, surfacing the page-side
   * exception as a typed error.
   *
   * The reference snippets return the whole `Runtime.evaluate` envelope, which
   * means a caller that reads `.result.value` gets `undefined` on a thrown
   * exception and silently treats the failure as a null result. Checking
   * `exceptionDetails` here is what makes "no silent default" true.
   */
  async evaluate<T = unknown>(
    session: CDPSession,
    expression: string,
    opts: {
      awaitPromise?: boolean;
      returnByValue?: boolean;
      contextId?: number;
      userGesture?: boolean;
      timeoutMs?: number;
    } = {},
  ): Promise<T> {
    const params: ProtocolMapping.Commands['Runtime.evaluate']['paramsType'][0] = {
      expression,
      awaitPromise: opts.awaitPromise ?? true,
      returnByValue: opts.returnByValue ?? true,
      userGesture: opts.userGesture ?? true,
      ...(opts.contextId !== undefined ? { contextId: opts.contextId } : {}),
    };
    const res = await this.send(session, 'Runtime.evaluate', params, opts.timeoutMs);
    if (res.exceptionDetails) {
      // `??` is wrong here: Chrome frequently sets `description` to "" and to
      // an object `value`, and an empty CdpError.message is the least useful
      // failure a caller can receive. Walk the chain on truthiness and coerce.
      const d = res.exceptionDetails;
      const candidates: unknown[] = [d.exception?.description, d.exception?.value, d.text, d.url];
      const first = candidates.find((c) => typeof c === 'string' && c.length > 0);
      const detail = first ?? candidates.find((c) => c !== undefined && c !== null);
      const message =
        typeof detail === 'string' && detail.length > 0
          ? detail
          : `page exception without a message (${JSON.stringify(d).slice(0, 400)})`;
      throw new CdpCallError({
        domain: 'Runtime',
        method: 'Runtime.evaluate',
        code: 'EVAL_REJECTED',
        message,
        retriable: false,
      });
    }
    return res.result?.value as T;
  }

  /** Open a fresh page target and return its id. */
  async newTarget(url: string): Promise<string> {
    const session = this.requireBrowserSession();
    // background:true: parallel invocations multiply background tabs on the ONE
    // persistent browser — never focus-stealing popups, never a new window.
    // Fixed per agent standing instruction 2026-10-15.
    const { targetId } = await this.send(session, 'Target.createTarget',
      { url, background: true });
    try {
      await this.attachTarget(targetId);
    } catch {
      // Attach races the target's own creation; the session map is filled by
      // the connection's sessionattached listener a tick later.
    }
    return targetId;
  }

  /** The first page target, creating one if the browser has none. */
  async defaultTarget(): Promise<string> {
    const pages = [...this.sessions.values()].filter(
      (t) => t.type === 'page',
    );
    if (pages.length > 0) return pages[0]!.targetId;
    return this.newTarget('about:blank');
  }

  /**
   * The Puppeteer Page for a target, for the few places that need it.
   *
   * Puppeteer's `Target` does not expose its targetId publicly, so identity is
   * resolved through the protocol instead of through an internal field — an
   * internal field is not part of any compatibility promise.
   */
  async pageFor(targetId: string): Promise<Page | null> {
    if (!this.browser) return null;
    for (const t of this.browser.targets()) {
      if (t.type() !== 'page') continue;
      // Compare via CDP: the page's own target id is what we key our map on.
      const handle = await t.createCDPSession().catch(() => null);
      if (!handle) continue;
      const info = await handle
        .send('Target.getTargetInfo')
        .catch(() => null);
      await handle.detach().catch(() => undefined);
      if (info?.targetInfo?.targetId === targetId) {
        const p = await t.page().catch(() => null);
        if (p) return p;
      }
    }
    return null;
  }

  /** Resolve a target id to its type, or undefined. */
  targetType(targetId: string): string | undefined {
    return this.sessions.get(targetId)?.type;
  }

  /**
   * Drain every attached session and drop the browser connection.
   * Safe to call when never connected.
   */
  async close(): Promise<void> {
    for (const id of [...this.sessions.keys()]) {
      try {
        if (this.browserSession) {
          await this.browserSession.send('Target.detachFromTarget', { targetId: id });
        }
      } catch {
        /* target already gone */
      }
    }
    this.sessions.clear();
    try {
      await this.browser?.disconnect();
    } catch {
      /* already disconnected */
    }
    this.browser = null;
    this.browserSession = null;
    this.browserVersion = null;
  }

  private requireBrowserSession(): CDPSession {
    if (!this.browserSession) {
      throw new CdpCallError({
        domain: 'Browser',
        method: 'requireBrowserSession',
        code: 'NOT_CONNECTED',
        message: 'no browser connection; call cdp_connect first',
        retriable: false,
      });
    }
    return this.browserSession;
  }

  /** Exposed for handlers that legitimately need the browser-level session. */
  browserCdpSession(): CDPSession {
    return this.requireBrowserSession();
  }

  get eventTimeoutMs(): number {
    return this.opts.eventTimeoutMs;
  }
}

/** Unwrap a CdpCallError, or wrap anything else that escaped. */
export function asCdpError(thrown: unknown, domain = 'Internal', method = 'handler'): CdpError {
  if (thrown instanceof CdpCallError) return thrown.detail;
  return toCdpError(thrown, domain, method);
}

/** Re-export so tools need only one import for the error contract. */
export type { CdpError, CdpErrorCode };