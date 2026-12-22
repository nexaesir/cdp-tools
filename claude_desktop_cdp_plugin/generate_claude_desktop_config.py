# 1. VERBOSE NARRATIVE INTRODUCTION
#    Reusable tool: deterministic generator/merger for Claude Desktop MCP config
#    that grants Claude access to Nexaesir/Codebuff CDP tools over a chosen port.
#    Category: developer tooling / MCP integration. Technology: Python 3 stdlib
#    (argparse, json, pathlib, os). Outputs: a Claude Desktop-compatible
#    `mcpServers` JSON config (stdout and/or written file) binding implemented
#    MCP servers (cdp-fleet-mcp, cdp-dom-bounty) to http://127.0.0.1:<port> via
#    WSL or Windows-native commands. High value: one-step, reproducible wiring of
#    Claude to the live CDP port so Claude can list/call/review/utilize
#    implemented tools; safe merge preserves unrelated servers. Output form: JSON
#    object/file (claude_desktop_config.json shape). Default save target when
#    --write: %APPDATA%/Claude/claude_desktop_config.json (Windows) or the path
#    provided. Use cases: (1) attach Claude to an existing debuggable Chrome on
#    9222 for live tool use, (2) reproducible team setup across ports/distros,
#    (3) CI/local bootstrap of Claude+CDP workflows. Three fully implemented
#    alternatives commented at end/config (wsl, windows, merge-into-existing).
#    Logging prints to terminal and can be saved via --log.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any, Dict

# 3. CONFIGURATION_KEY
CONFIGURATION_KEY: Dict[str, Any] = {
    "logging": {"verbose": True, "save_log": False},
    "log_name": "generate_claude_desktop_config_log",
    "output_dir": "claude_desktop_cdp_plugin_output_dir",
    "output_filename": "claude_desktop_config.json",
    "default_port": 9222,
    "default_distro": "Ubuntu",
    "default_mode": "wsl",  # wsl | windows
    "wsl_repo_root": "/home/felipe_arroyo/cdp_tools",
    "wsl_harness_dir": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp",
    "wsl_dom_bounty": "/home/felipe_arroyo/cdp_tools/cdp_dom_bounty_mcp.py",
    "windows_repo_root": r"C:\path\to\repo\felipe_arroyo\cdp_tools",
    "windows_harness_entry": r"C:\path\to\repo\felipe_arroyo\cdp_tools\cdp_harness\cdp-fleet-mcp\dist\server.js",
    "windows_dom_bounty": r"C:\path\to\repo\felipe_arroyo\cdp_tools\cdp_dom_bounty_mcp.py",
    "include_fleet": True,
    "include_dom_bounty": True,
}

# 4. ALTERNATIVE CONFIGURATIONS (fully implemented, selectable via flags)
# ALTERNATIVE 1 -- WSL mode (default): Windows Claude Desktop launches servers inside WSL via wsl.exe.
#   python3 generate_claude_desktop_config.py --port 9222 --distro Ubuntu --mode wsl
# ALTERNATIVE 2 -- Windows-native mode: node/python run on Windows with Windows paths.
#   python3 generate_claude_desktop_config.py --port 9222 --mode windows --windows-repo-root C:\path\to\repo\felipe_arroyo\cdp_tools
# ALTERNATIVE 3 -- Merge into existing Claude config and write in-place (backup):
#   python3 generate_claude_desktop_config.py --port 9222 --merge --write "$APPDATA/Claude/claude_desktop_config.json"


def log(msg: str, verbose: bool = True) -> None:
    if verbose:
        print(f"[claude-cdp-plugin] {msg}", file=sys.stderr)


def build_config(port: int, mode: str, distro: str, wsl_repo: str, wsl_harness: str, wsl_dom: str,
                 win_harness: str, win_dom: str, include_fleet: bool, include_dom: bool) -> Dict[str, Any]:
    servers: Dict[str, Any] = {}
    if mode == "wsl":
        if include_fleet:
            servers["cdp-fleet-mcp"] = {
                "command": "wsl.exe",
                "args": ["-d", distro, "--", "bash", "-lc",
                         f"cd {wsl_harness} && CDP_BROWSER_URL=http://127.0.0.1:{port} node dist/server.js"],
                "env": {}
            }
        if include_dom:
            servers["cdp-dom-bounty"] = {
                "command": "wsl.exe",
                "args": ["-d", distro, "--", "bash", "-lc",
                         f"cd {wsl_repo} && python3 cdp_dom_bounty_mcp.py"],
                "env": {}
            }
    elif mode == "windows":
        if include_fleet:
            servers["cdp-fleet-mcp"] = {
                "command": "node",
                "args": [win_harness],
                "env": {"CDP_BROWSER_URL": f"http://127.0.0.1:{port}"}
            }
        if include_dom:
            servers["cdp-dom-bounty"] = {
                "command": "python",
                "args": [win_dom],
                "env": {}
            }
    else:
        raise ValueError(f"unknown mode: {mode}")
    return {"mcpServers": servers}


def merge_configs(base: Dict[str, Any], add: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    base_servers = dict(base.get("mcpServers") or {})
    base_servers.update((add.get("mcpServers") or {}))
    out["mcpServers"] = base_servers
    return out


def default_claude_config_path() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Claude" / "claude_desktop_config.json"
    # non-Windows fallback
    return Path.home() / ".config" / "Claude" / "claude_desktop_config.json"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Generate/merge Claude Desktop MCP config for CDP tools on a given port.")
    ap.add_argument("--port", type=int, default=CONFIGURATION_KEY["default_port"], help="CDP port (http://127.0.0.1:<port>)")
    ap.add_argument("--mode", choices=["wsl", "windows"], default=CONFIGURATION_KEY["default_mode"])
    ap.add_argument("--distro", default=CONFIGURATION_KEY["default_distro"], help="WSL distro name (wsl mode)")
    ap.add_argument("--wsl-repo", default=CONFIGURATION_KEY["wsl_repo_root"])
    ap.add_argument("--wsl-harness", default=CONFIGURATION_KEY["wsl_harness_dir"])
    ap.add_argument("--wsl-dom-bounty", default=CONFIGURATION_KEY["wsl_dom_bounty"])
    ap.add_argument("--windows-harness", default=CONFIGURATION_KEY["windows_harness_entry"])
    ap.add_argument("--windows-dom-bounty", default=CONFIGURATION_KEY["windows_dom_bounty"])
    ap.add_argument("--no-fleet", action="store_true", help="Omit cdp-fleet-mcp")
    ap.add_argument("--no-dom-bounty", action="store_true", help="Omit cdp-dom-bounty")
    ap.add_argument("--merge", action="store_true", help="Merge into existing config (see --merge-file/--write)")
    ap.add_argument("--merge-file", help="Existing config JSON to merge into (defaults to --write target or Claude default path)")
    ap.add_argument("--write", nargs="?", const="__DEFAULT__", help="Write JSON to file (default: Claude config path)")
    ap.add_argument("--log", help="Also save a log of generation to this path")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    verbose = not args.quiet
    cfg = build_config(
        port=args.port, mode=args.mode, distro=args.distro,
        wsl_repo=args.wsl_repo, wsl_harness=args.wsl_harness, wsl_dom=args.wsl_dom_bounty,
        win_harness=args.windows_harness, win_dom=args.windows_dom_bounty,
        include_fleet=not args.no_fleet, include_dom=not args.no_dom_bounty,
    )

    target_path = None
    if args.write == "__DEFAULT__":
        target_path = default_claude_config_path()
    elif args.write:
        target_path = Path(args.write)

    merge_source = None
    if args.merge:
        merge_source = Path(args.merge_file) if args.merge_file else (target_path or default_claude_config_path())
        if merge_source.exists():
            try:
                base = json.loads(merge_source.read_text(encoding="utf-8"))
            except Exception as e:
                log(f"failed to read merge source {merge_source}: {e}; starting fresh", verbose)
                base = {}
        else:
            base = {}
        cfg = merge_configs(base, cfg)
        log(f"merged mcpServers into base from {merge_source}", verbose)

    text = json.dumps(cfg, indent=2, ensure_ascii=False)
    print(text)

    if target_path:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if args.merge and target_path.exists():
            backup = target_path.with_suffix(target_path.suffix + ".bak")
            try:
                backup.write_text(target_path.read_text(encoding="utf-8"), encoding="utf-8")
                log(f"backup written: {backup}", verbose)
            except Exception as e:
                log(f"backup failed ({e})", verbose)
        target_path.write_text(text + "\n", encoding="utf-8")
        log(f"wrote: {target_path}", verbose)

    if args.log:
        lp = Path(args.log)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lp.write_text(text + "\n", encoding="utf-8")
        log(f"log/config saved: {lp}", verbose)

    log(f"done (port={args.port}, mode={args.mode}, servers={list((cfg.get('mcpServers') or {}).keys())})", verbose)
    log("Restart Claude Desktop after updating its config.", verbose)
    return 0


# 5. DEMO / BENCHMARK (commented alternative run): live generation preview without writing
#   python3 generate_claude_desktop_config.py --port 9222 --mode wsl --demo  (not implemented as flag;
#   equivalent: run without --write to print to stdout)

if __name__ == "__main__":
    raise SystemExit(main())
