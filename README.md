# Nexaesir CDP tools

Raw Chrome DevTools Protocol tools for Nexaesir agents. Plain Python and Node. No Puppeteer, no Playwright.

The browser workhorse is `raw_cdp_nexaesir_browser.py`: a stdlib client with a crawler tether, harvest and workflow engines, a fleet MCP server and a catalog of CDP tools. It is the engine behind the Nexaesir 24-Hour Bug Pass check.

## What is here

| Folder | What it holds |
| --- | --- |
| `browser/` | The engine: `raw_cdp_nexaesir_browser.py`, agent variants, browser and workflow engines, harvest engine, tether crawler, capture scripts |
| `tools/` | CDP tools `cdp_101`..`cdp_122` and their demos, session correlators, secret sifter, DOM snapshot and bounty tools |
| `new_tools/` | Tools `cdp_104`..`cdp_118` with their runners |
| `fleet/cdp-fleet-mcp/` | MCP server for agents driving the tools over CDP. Node 20 or newer, `npm install && npm run build` |
| `probes/` | Small probe scripts, DNS resolvers, pipelines, benchmark data |
| `skills/` | Agent skill notes |
| `demand_encoder/`, `demand_demo/`, `demand/` | Demand encoder package and demo |
| `claude_desktop_cdp_plugin/` | Plugin adapter |
| `sessions/` | README only. Browser profiles, cookies and session files never go in git |

Root also keeps the two small clients: `cdp_open.py` (open one page, get title and URL) and `cdp.py`.

## Start

Small job, any machine with Chromium:

    python3 cdp_open.py https://example.com

Full harness, prints its plan without launching anything:

    python3 browser/raw_cdp_nexaesir_browser.py --port 9222 --demo

Real page load:

    python3 browser/raw_cdp_nexaesir_browser.py --port 9222 --target-url https://example.com

Fleet MCP server:

    cd fleet/cdp-fleet-mcp && npm install && npm run build

## Products and prices

- Browser check: $5 per check, 50 checks for $200. One URL plus steps, session name optional. Returns verdict, screenshots, page text and network log.
- Bulk crawl: $0.10 a page load. Domain in, semantic URLs and page facts out.
- Fleet: MCP surface for agents that drive the tools in a logged-in browser.

Entry points for the three products are described in `products/`. The check engine works; the paid packaging and billing are not live yet.

## Needs

- Python 3.9 or newer, stdlib only for the Python tools.
- Node 20 or newer and a Chromium or Chrome binary for the fleet MCP.
- A free loopback debugging port (default 9222). Keep it on loopback.

## Rules

- Never commit browser profiles, cookies, tokens, `.env` files or output folders.
- Keep secrets out of logs. The Redis URL and similar values stay in environment variables.
- A session stays on the machine that holds the browser.

## Status

Imported from the laptop library 2026-12-21. Import was file copy only: the Python tools have not all been run from this repo yet. `cdp_open.py` was proven live on the Moto with headless Chromium on 2026-12-18.
