# Claude Desktop CDP Plugin (MCP) — Nexaesir `cdp_tools`

This package configures **Claude Desktop (Windows)** to access the **implemented** CDP tooling in this repository over MCP (stdio), tethered to a Chrome DevTools **port**.

It exposes the project’s CDP servers to Claude so Claude can **review, call, and utilize** them against a live, debuggable Chrome instance (same `http://127.0.0.1:<port>` tether described in `cdp_port_tether_max.py` / the stacked-browser playbook).

## What you get (implemented surfaces)

| MCP server | Transport | What it provides | Port binding |
|---|---|---|---|
| `cdp-fleet-mcp` (Phase 01, implemented) | stdio (`node dist/server.js`) | Raw-CDPSession MCP server over the typed 90-tool fleet catalog with generated protocol/routing (`ENABLE_COMMANDS`, `listPageTargets/resolveWsUrl/use/waitFor`, ghost-target filtering). `cdp_harness/cdp-fleet-mcp`. | `CDP_BROWSER_URL=http://127.0.0.1:<port>` (attach to already-running Chrome; no browser download). |
| `cdp-dom-bounty` (implemented module) | stdio (`python3 cdp_dom_bounty_mcp.py`) | DOM/attack-surface analyzers and `cdp_101`–`cdp_118` isolated-world/origin/secret/session tools (read-only analysis over snapshots and live CDP sessions, per tool). `felipe_arroyo/cdp_tools/cdp_dom_bounty_mcp.py`. | Tools that take live sessions target CDP; some handlers default to `127.0.0.1:9222` internally—run Chrome/tether on the port your tools expect (commonly 9222) or use the fleet harness for port-bound driving. Prefer passing/aligning endpoint where supported. |

> Phases 02–07 are specified buildouts (not claimed live here). Use `python3 felipe_arroyo/cdp_tools/cdp_port_tether_max.py --demo` to see dynamic phase/inventory detection; landings are picked up additively when present.

## Prerequisites

1. **Chrome with remote debugging enabled** on a known port (an ordinary open Chrome window has no CDP port). Determine/verify the port:
   - Probe: `curl -s http://127.0.0.1:<port>/json/version` and `curl -s http://127.0.0.1:<port>/json/list` (match the target tab, e.g. `chat.deepseek.com`).
   - Windows profile hint: `%LOCALAPPDATA%\Google\Chrome\User Data\DevToolsActivePort` (first line = port). WSL: `/mnt/c/Users/<YOU>/AppData/Local/Google/Chrome/User Data/DevToolsActivePort`.
   - Linux cmdline: `grep -a -- '--remote-debugging-port' /proc/*/cmdline 2>/dev/null | tr '\0' ' '`.
   - If none: launch stacked/debuggable Chrome, e.g. `python3 felipe_arroyo/cdp_tools/stacked_cdp_browser.py 9222 --headed --url https://chat.deepseek.com/` or start Chrome with `--remote-debugging-port=9222`.
2. **Phase-01 harness built** (for `cdp-fleet-mcp`): in `felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp` run `npm install`, `npm run build` (and optionally `npm run parse-gate`). Requires Node >= 20.
3. **Python 3** available to run `cdp_dom_bounty_mcp.py` and its tool modules (dependencies as used by this repo).
4. **Claude Desktop for Windows** installed. Config file: `%APPDATA%\Claude\claude_desktop_config.json`.

## Install (Windows + tools in WSL) — recommended

Claude Desktop runs on Windows; this repo lives in WSL. Use `wsl.exe` to launch the servers inside WSL and pass the port via env.

1. Pick your port (e.g. `9222`) and confirm `curl`/probe works against it.
2. Generate a config snippet (from WSL or any Python):  
   `python3 felipe_arroyo/cdp_tools/claude_desktop_cdp_plugin/generate_claude_desktop_config.py --port 9222 --distro Ubuntu --mode wsl`
   This prints a JSON fragment you can merge into `%APPDATA%\Claude\claude_desktop_config.json` (it preserves the `mcpServers` shape Claude expects).
3. Or copy/edit `claude_desktop_config.wsl.example.json`: replace `<PORT>`, `<DISTRO>` (e.g. `Ubuntu`), and the WSL repo path if different.
4. Merge into `%APPDATA%\Claude\claude_desktop_config.json` under `"mcpServers"` (create the file/object if missing). **Restart Claude Desktop** fully after changes.
5. (Optional, max local collection on the same port) run the tether/engines alongside:  
   `python3 felipe_arroyo/cdp_tools/cdp_port_tether_max.py --port <PORT> --target-match chat.deepseek.com`  
   (harvester/workflow persist artifacts under `~/cdp_artifacts/cdp_tether_<port>_<ts>/` while you navigate).

## Install (Windows-native node/python)

If Node/Python run natively on Windows and you reference Windows paths to this checkout, use `claude_desktop_config.windows-native.example.json` / `--mode windows` with adjusted paths.

## How Claude uses it

- With `cdp-fleet-mcp` connected, Claude can discover/call the fleet tools against the Chrome attached at `CDP_BROWSER_URL` (MCP `tools/list` / tool calls). Ensure the browser is running and debuggable on `<port>` before invoking.
- With `cdp-dom-bounty` connected, Claude can analyze DOM snapshots and invoke `cdp_101`–`cdp_118` analyzers (subject to each tool’s inputs/endpoint assumptions).
- For highest target-relevant harvesting/saving across navigation, keep `cdp_deterministic_harvest_engine.py` and/or `cdp_browser_workflow_engine.py` attached to the same port (via `stacked_cdp_browser.py` or `cdp_port_tether_max.py`); engines write ordered artifacts to their output/run directories on disk.

## Troubleshooting

- **Server fails to start:** run the command manually (e.g. `wsl.exe -d Ubuntu -- bash -lc "cd /home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp && CDP_BROWSER_URL=http://127.0.0.1:9222 node dist/server.js"`) and check stderr/logs. Build the harness if `dist/server.js` missing.
- **No CDP connection:** verify `curl http://127.0.0.1:<port>/json/version` from the environment that can reach the port; confirm Chrome was launched with `--remote-debugging-port`.
- **Port mismatch:** set the same `<port>` in config/env as the running Chrome/tether; some `cdp-dom-bounty` live tools default to 9222.
- **Restricted pages:** `chrome://` and some pages limit attach/capture/harvest.

## Files

- `claude_desktop_config.wsl.example.json` — example MCP config (WSL).
- `claude_desktop_config.windows-native.example.json` — example (Windows-native).
- `generate_claude_desktop_config.py` — deterministic config generator/merger.
- `generate_claude_desktop_config.ps1` — PowerShell helper to write/merge on Windows.
