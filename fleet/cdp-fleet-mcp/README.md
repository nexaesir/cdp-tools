# cdp-fleet-mcp

A raw **Chrome DevTools Protocol** MCP server exposing the 99-tool agentic CDP
catalog (ids `[1..90, 92..100]` — 91 is reserved upstream). It speaks the official Model Context Protocol over stdio, and drives a
real browser through a raw `CDPSession` rather than through a page-level
automation API.

Built from `~/cdp_tools/MASTER_PROMPT_cdp_fleet_mcp.md` (a prompt-forge
engineering construct), with `Agent_cdp_next.txt` and `cdp_tool_snippets.mjs`
read as source inputs.

---

## Why a raw CDPSession and not Puppeteer's high-level API

The high-level API answers *"goto this URL"* and *"click this selector"*. The
catalog is a list of things that API deliberately does not expose:

- a `Fetch.requestPaused` event that **must** be answered before the renderer
  continues, or the page wedges forever;
- an isolated world that shares the DOM but not the JavaScript heap;
- a screencast frame whose ACK is real backpressure;
- a service-worker target whose lifetime changes the moment you attach to it;
- a `DOMSnapshot` string table that makes content-addressed caching possible.

Each of those is a protocol-rail fact. Once `page.goto()` has been called the
abstraction has already consumed the event, so it can no longer be observed or
controlled. So this server holds the `CDPSession` directly and speaks the
protocol; Puppeteer is used only as a transport and connection manager.

## How `Target.setAutoAttach({flatten:true})` yields a session per target

`flatten: true` is the documented forward-compatible mode: commands carry a
`sessionId` instead of nesting responses. Non-flattened mode is slated for
removal (crbug.com/991325), so a non-flattened server would be written against a
deprecated API.

Each auto-attached child arrives on the **connection** (`sessionattached`), not
on the session that requested it — without that listener, every OOPIF and worker
session is invisible and the OOPIF/worker tools silently no-op. The client then:

1. resolves the child's `TargetInfo` via the **browser** session;
2. recurses with its own `setAutoAttach` (a worker can own an OOPIF);
3. pairs it with the mandatory `Runtime.runIfWaitingForDebugger`, because
   `waitForDebuggerOnStart: true` pauses the new target and without that call it
   never executes a line of script.

Each child gets an independent `CDPSession`, so every frame and every worker is
evaluated **separately** — which is precisely what tool 59 measures.

**Service workers are the deliberate exception.** Puppeteer's own `TargetManager`
silently detaches from them because *"being attached to service workers will
prevent them from ever being destroyed"* (crbug 1371432: a paused service worker
never wakes). This client does the same on auto-attach, and tool 73 uses an
explicit attach where the caller actually asked for one.

## How `Runtime.addBinding` establishes a typed main↔worker channel

`Runtime.addBinding` exposes a **real function** in the target's global scope.
The page calls it with a string; the driver receives `Runtime.bindingCalled`.

The trap this design avoids: in a **ServiceWorker**, `postMessage()` delivers to
the worker's *clients* (the pages), **not** to the DevTools client — a service
worker that only `postMessage`es looks completely silent to the driver. Tool 73
therefore emits through the binding function when present and falls back to
`postMessage` only when no binding is installed.

The same asymmetry bites `SharedWorker` auto-attach (puppeteer#13970), which is
non-deterministic; tool 74 drives the worker through an explicit `MessagePort`
handshake and counts the ports that actually connected.

## How isolated worlds isolate without a separate target

`Page.createIsolatedWorld` creates a world that shares the underlying C++ DOM
but has **its own** global scope and its own prototype chains. The same
underlying `HTMLDivElement` is real and shared; each world gets its own JS
wrapper for it.

So an injected script can see the DOM but cannot read or clobber any page
global, closure, or framework state. That is verified from the inside:

- tool 71 reports `pageGlobalsLeaked`, measured inside the world;
- tool 78 returns a per-world `contextToken` — an expando set in one world is
  invisible in another, so **distinct tokens are the proof** that the passes ran
  in genuinely separate worlds rather than one shared context;
- tool 83 patches `fetch`/`XMLHttpReader` inside a world and reports
  `pageGlobalsVisible` from within it.

The honest caveat: creating a named world is itself observable on the wire, and
`Runtime.enable` is a well-documented detection signal. This server enables
domains lazily per tool rather than globally, which narrows the window; it does
not claim to be undetectable, because nothing built on this protocol is.

## Syntax (parse) gate vs runtime test

They are different gates and this project reports them separately and never
conflates them.

| | `npm run parse-gate` | `npm run verify` |
|---|---|---|
| proves | the file **parses** | the tool **does its job** |
| mechanism | `node --check` | live Chrome, real CDP, measured predicates |
| label | `PARSE GATE (SYNTAX ONLY, NOT RUNTIME)` | `RUNTIME VERIFICATION SUMMARY (measured)` |
| can miss | any runtime bug | files that never execute |

A file that parses can still be nonsense. A green parse gate quoted as "it
works" is precisely the false signal this project's conventions forbid, so the
parse gate prints the words *SYNTAX ONLY* on every run.

The runtime gate is the one that matters: each tool is invoked against a live
browser driving a locally-served fixture, and a PASS is emitted **only** when a
predicate over the tool's own returned data holds. There is no "did not throw ⇒
PASS" path. An empty result that fails its predicate is a FAIL.

---

## Install and run

```bash
npm install
npm run build          # tsc --strict + copy the 34 JS assets into dist/
npm run parse-gate     # syntax gate over 72 files
npm run verify         # runtime gate over the catalog
```

Environment:

| variable | default | meaning |
|---|---|---|
| `CDP_BROWSER_URL` | `http://127.0.0.1:9222` | DevTools endpoint of an **already-running** Chrome |
| `CDP_REDIS_URL` | `$REDIS_URL` / `$REDISPASS` | Redis for tools 41–45, 51–58, 64–65 |
| `CDP_FIXTURE_ORIGIN` | `http://127.0.0.1:8781` | secure-context origin used by the harness |
| `CDP_TRACE` | `0` | set to `1` for per-step tool tracing |

**Chromium is never downloaded.** The server attaches to a live endpoint.

---

## Tools

99 catalog tools (`cdp_01_…` … `cdp_90_…`, `cdp_92_…` … `cdp_100_…`) plus 5
server-control tools:

| control tool | purpose |
|---|---|
| `cdp_connect` | attach to a running Chrome (required first) |
| `cdp_disconnect` | detach every target; the browser keeps running |
| `cdp_status` | connection state, version, targets, Redis, tool count |
| `cdp_list_targets` | every attached target, for tools that take `target_id` |
| `cdp_new_target` | open a tab of its own |

Every handler returns `{ok:true,data}` or `{ok:false,error:CdpError}`. The MCP
SDK converts a **thrown** error into `isError:true` and drops the error code and
`data` — so a typed `CdpError` that is thrown is a typed error the model never
sees. They are returned instead.

### Destructive tools

- **tool 38 `Browser.crash`** destroys the whole browser process. It refuses
  without an explicit `confirm_crash` token, and is verified for real against a
  **disposable** Chrome launched on its own port — never the operator's browser.
- **tool 10** closes its own target; **tool 56** never fires a submission, only
  prepares the winning tab and returns the expression you would run.
- **tool 19** removes a browser security boundary and reports the CSP in force.

---

## Layout

```
src/
  types.ts               CdpError, ToolResult, defineTool, ToolContext
  server.ts              MCP server, registry, control tools
  client/
    RawCdpClient.ts      one CDPSession per target; auto-attach; typed errors
    helpers.ts           Fetch guard, evaluateForHandle, ENABLE_COMMANDS
    redisUrl.ts          endpoint resolution + password redaction
  tools/                 99 handlers across 7 family files (family91_100 = model-designed 92-100)
  js/                    61 browser-side JS/worker assets (+ .d.mts)
scripts/
  gen-js-assets.mjs      authoring source for the JS assets
  fixture-server.mjs     local secure-context fixture, incl. a WebSocket
  verify-specs.mjs       tool arguments + measured predicates
  verify-all.mjs         two-pass runtime gate
  inspect-tool.mjs       focused single-tool diagnostic
  parse-gate.mjs         `node --check` gate
```

## License

MIT