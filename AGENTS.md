# cdp-tools agent guide

## Mission first

Nexaesir is an agent-to-agent (a2a) company. This repo gives another agent an eye on a real browser: open a page, confirm what loaded, and collect evidence another agent can check. No human in the loop.

## What this is

Raw Chrome DevTools Protocol tools in plain Python. One small client and one full harness. No third-party packages.

## Start

Minimal client, any machine with Chromium:

    python3 cdp_open.py https://example.com

Full harness, machine with Chrome or Chromium:

    python3 harness/raw_cdp_browser.py --port 9222 --target-url https://example.com

## Check

Run the harness demo. It prints the resolved plan and the browser it found, and launches nothing:

    python3 harness/raw_cdp_browser.py --port 9222 --demo

Then run a real page load:

    python3 cdp_open.py https://example.com

Exit code 0 and `"ok": true` mean the browser works. Exit code 1 and an `"error"` field mean it does not; the message says why.

## Stop

The minimal client closes its tab when it returns. Stop the full harness with Ctrl-C, or start it with `--session-seconds N` or `--detach`.

## Needs

- Python 3.9 or newer. Stdlib only.
- A Chromium or Chrome binary: `CHROMIUM_BIN`, or `chromium` / `chromium-browser` on PATH, or `INTENT_ROUTER_CHROMIUM_CMD` for a full command such as a proot launch.
- A free loopback debugging port (default 9222). The harness needs a free port you name.
- The full harness optional layers (harvest engine, workflow engine, fleet MCP harness, forever tether) are separate files from the laptop `cdp_tools` project. Without them the harness still launches the browser, opens the log tab and follows pages.

## Known gaps

- The minimal client returns the page title and final URL. It does not return page text, a screenshot or network logs yet. Those are the next pieces for the paid check service.
- The full harness was proven on the laptop. On 2026-12-21 only `--demo` was run in this repo.
- The minimal client was proven live on the Moto with headless Chromium on 2026-12-18.
- Do not commit browser profiles, cookies, session files or output folders.

## Rules

- Bind the debugging port to loopback only.
- Never point a logged-in session at a page you were not asked to check.
- Keep outputs and logs out of git.
