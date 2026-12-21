# Nexaesir CDP tools

Raw Chrome DevTools Protocol tools for Nexaesir. Plain Python. No Puppeteer, no Playwright, no outside packages.

Two tools live here. Pick by size of the job.

| Tool | Use it when | Entry |
| --- | --- | --- |
| Minimal client | You need a page opened and its title and final URL back. Works on a small machine or a phone. | `cdp_open.py` |
| Full harness | You need a long observed session: a chosen port, a live log tab, navigation capture, DOM snapshots, optional crawler layers. | `harness/raw_cdp_browser.py` |

## Minimal client

    python3 cdp_open.py https://example.com

It opens the page over raw CDP and prints one JSON line:

    {"ok": true, "title": "Example Domain", "url": "https://example.com/", "target": "..."}

It uses a browser that already listens on `127.0.0.1:9222`. If none listens, it starts headless Chromium itself. It closes its tab when done.

Needs Python 3.9 or newer and a Chromium binary (`CHROMIUM_BIN`, or `chromium` / `chromium-browser` on PATH). On a phone with proot, set `INTENT_ROUTER_CHROMIUM_CMD` to the full launch command. All settings are environment variables:

- `INTENT_ROUTER_CDP_PORT`: debugging port, default `9222`
- `CHROMIUM_BIN`: browser binary
- `INTENT_ROUTER_CHROMIUM_CMD`: full browser launch command, overrides `CHROMIUM_BIN`

## Full harness

    python3 harness/raw_cdp_browser.py --port 9222 --target-url https://example.com

It launches Chrome or Chromium on the port you name, opens your page and a second tab that shows the live log, follows every page, and writes its artifacts under the output folder. Add `--demo` to print the plan and the browser it found without launching anything.

The harness can also load helper layers from the laptop `cdp_tools` project: harvest engine, workflow engine, fleet MCP harness and the forever tether crawler. They are not in this repo. Each layer is skipped cleanly when its file is missing. See [harness/README.md](harness/README.md) for flags and outputs.

## History

`raw_cdp_nexaesir_browser.py` was the same harness saved twice into one file. It is dropped. `harness/raw_cdp_browser.py` is the one copy to keep.
