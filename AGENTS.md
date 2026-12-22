# cdp-tools agent guide

## Mission first

Nexaesir is an agent-to-agent (a2a) company. This repo gives another agent an eye on a real browser: open a page, confirm what loaded, and collect evidence another agent can check. No human in the loop.

## What this is

Raw Chrome DevTools Protocol tools in plain Python and Node: a browser engine, a catalog of CDP tools, a fleet MCP server and probes.

## Start

Small client:

    python3 cdp_open.py https://example.com

Engine:

    python3 browser/raw_cdp_nexaesir_browser.py --port 9222 --target-url https://example.com

Fleet MCP:

    cd fleet/cdp-fleet-mcp && npm install && npm run build

## Check

    python3 browser/raw_cdp_nexaesir_browser.py --port 9222 --demo

It prints the resolved plan and the browser it found, and launches nothing. Then run a real page load with `cdp_open.py`. Exit code 0 and `"ok": true` mean the browser works.

## Stop

`cdp_open.py` closes its tab. Stop the engine with Ctrl-C, or start it with `--session-seconds N` or `--detach`.

## Needs

- Python 3.9 or newer, stdlib only for the Python tools.
- Node 20 or newer for the fleet MCP.
- A Chromium or Chrome binary, and a free loopback debugging port.

## Known gaps

- Most tools were copied here on 2026-12-21 and still need a run from this repo to prove their imports.
- The paid check service (screenshots, page text, network log per check) is the next build.
- Do not commit browser profiles, cookies, session files or output folders.

## Rules

- Bind the debugging port to loopback only.
- Never point a logged-in session at a page you were not asked to check.
- Keep outputs and logs out of git.
