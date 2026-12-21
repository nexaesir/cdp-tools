# Full harness: raw_cdp_browser.py

One command that starts a browser on a port you pick and keeps it under observation.

## Run

    python3 raw_cdp_browser.py --port 9222 --target-url https://example.com

Common flags:

- `--port PORT`: debugging port to use (required)
- `--target-url URL`: page to open first (default https://example.com)
- `--output-dir DIR`: where run folders go (default `~/output`)
- `--headless` / `--headed`: window mode
- `--chrome-binary PATH`: explicit browser binary
- `--launch-mode project_cdp_browser|wsl2_dbus_safe|minimal`: launch flags. `wsl2_dbus_safe` adds D-Bus and shared-memory workarounds for WSL2.
- `--profile MAX_CAPACITY_EQUIPPED|WSL2_DBUS_SAFE_EQUIPPED|PASSIVE_EQUIPPED`
- `--no-harvester`, `--no-workflow`, `--no-harness`, `--no-forever-tether`: skip a layer
- `--detach`: exit right after setup
- `--session-seconds N`: stop following after N seconds
- `--demo`: print the resolved plan and browser, launch nothing

## What it does

1. Finds a Chrome or Chromium binary (`CDP_BROWSER_BIN`, extracted `~/.local/opt`, `which`, WSL paths).
2. Starts it with a remote debugging port on `127.0.0.1` and an isolated profile folder.
3. Opens the target page and a second tab named `<PORT>.log` that shows the live log.
4. Attaches to every page: navigation, DOM capture, link extraction, optional MHTML snapshots.
5. Starts the optional layers it can find next to the script.

## Outputs

Each run writes `<output-dir>/nexaesir_<port>_<timestamp>/` with the launch and tether manifests, component logs, browser snapshots and `live/browse_links.jsonl`.

## Optional layers

These files belong to the laptop `cdp_tools` project. When one is missing, its layer is skipped:

- `cdp_deterministic_harvest_engine.py`: harvest engine
- `cdp_browser_workflow_engine.py`: workflow engine
- `cdp_harness/cdp-fleet-mcp`: fleet MCP harness (needs a built dist and node)
- `cdp_forever_tether_crawler.py`: forever tether crawler (Redis optional)
- `cdp_dom_bounty_mcp.py`: DOM analyzer surface

## Check

Run with `--demo`. It prints the plan, the resolved browser and whether Redis is listening, then exits.
