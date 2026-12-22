# 1. VERBOSE NARRATIVE INTRODUCTION
#    System: a generic stdio MCP (Model Context Protocol) client that lets any
#    shell command invoke a tool on any local MCP server over its stdio transport.
#    Problem: opencode sessions occasionally fail to expose a registered MCP
#    server's tools (the server itself is healthy — it answers initialize and
#    tools/list over stdio). When that happens an agent wrongly concludes the
#    tool is "unavailable" and substitutes weaker evidence, degrading the
#    cdp_browser_launch playbook (CDP_BROWSER_LAUNCH_PLAYBOOK.md Step 5).
#    Approach: speak JSON-RPC 2.0 over the child process's stdin/stdout —
#    initialize -> notifications/initialized -> tools/call -> read result —
#    so the tool is reachable regardless of the host session's tool exposure.
#    Tech: Python 3 stdlib only (subprocess, json, argparse, threading, time).
#    Inputs: --server-cmd (command to spawn the MCP server), --tool (tool name),
#    --args (JSON object of tool arguments), --timeout (seconds).
#    Use cases: invoke cdp_connect/cdp_status on cdp-fleet-mcp when the session
#    does not expose them; generic MCP tool invocation for any local server.
#    Outputs: the tool result JSON on stdout; exit 0 on success, 1 on failure.
#    Save location: /home/felipe_arroyo/cdp_tools/mcp_call.py
#
# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Optional

# 3. CONFIGURATION_KEY (ALL config concentrated here)

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "11_10_2026_mcp_call_log",
    "output_dir": "mcp_call_output_dir",
    "output_filename": "11_10_2026_mcp_call",
    "default_timeout_s": 30.0,
    "default_server_cmd": [
        "node",
        "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
    ],
    "protocol_version": "2024-11-05",
    "client_info": {"name": "mcp-call-cli", "version": "1.0.0"},
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
#
# ALTERNATIVE 1 -- cdp_status probe (diagnose a NOT_CONNECTED fleet):
# CONFIGURATION_KEY["default_tool"] = "cdp_status"
# CONFIGURATION_KEY["default_args"] = {}
# Use value: one-shot health check of the cdp-fleet server without a session.
#
# ALTERNATIVE 2 -- cdp_connect to a specific browser endpoint:
# CONFIGURATION_KEY["default_tool"] = "cdp_connect"
# CONFIGURATION_KEY["default_args"] = {"browser_url": "http://127.0.0.1:9200"}
# Use value: attach the fleet to a freshly launched browser on a chosen port.
#
# ALTERNATIVE 3 -- marketing_cdp mock server:
# CONFIGURATION_KEY["default_server_cmd"] = ["python3",
#     "/home/felipe_arroyo/marketing_suite/mcp_serve_cdp.py"]
# Use value: invoke tools on a non-node MCP server.


class McpStdioClient:
    """Minimal synchronous MCP stdio client: initialize, then tools/call."""

    def __init__(self, server_cmd: list, timeout_s: float, verbose: bool = True):
        self.server_cmd = server_cmd
        self.timeout_s = timeout_s
        self.verbose = verbose
        self._id = 0
        self.proc: Optional[subprocess.Popen] = None
        self._pending: Dict[int, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._reader: Optional[threading.Thread] = None

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[mcp_call] {msg}", file=sys.stderr, flush=True)

    def _next_id(self) -> int:
        with self._lock:
            self._id += 1
            return self._id

    def start(self) -> None:
        self._log(f"spawning: {' '.join(self.server_cmd)}")
        self.proc = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            mid = msg.get("id")
            if mid is None:
                continue  # notification
            with self._lock:
                self._pending[mid] = msg

    def _send(self, payload: Dict[str, Any]) -> None:
        assert self.proc and self.proc.stdin
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def _request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        mid = self._next_id()
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                if mid in self._pending:
                    return self._pending.pop(mid)
            time.sleep(0.02)
        raise TimeoutError(f"no response to {method} within {self.timeout_s}s")

    def initialize(self) -> Dict[str, Any]:
        cfg = CONFIGURATION_KEY
        resp = self._request(
            "initialize",
            {
                "protocolVersion": cfg["protocol_version"],
                "capabilities": {},
                "clientInfo": cfg["client_info"],
            },
        )
        if "error" in resp:
            raise RuntimeError(f"initialize failed: {resp['error']}")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._log(f"initialized: {resp.get('result', {}).get('serverInfo')}")
        return resp.get("result", {})

    def list_tools(self) -> list:
        resp = self._request("tools/list", {})
        if "error" in resp:
            raise RuntimeError(f"tools/list failed: {resp['error']}")
        return resp.get("result", {}).get("tools", [])

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        resp = self._request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            raise RuntimeError(f"tools/call {name} failed: {resp['error']}")
        return resp.get("result", {})

    def close(self) -> None:
        if self.proc:
            try:
                self.proc.stdin.close()
            except Exception:
                pass
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


def run_mcp_call(server_cmd: list, tool: str, args: Dict[str, Any],
                 timeout_s: float, verbose: bool = True) -> Dict[str, Any]:
    """Full lifecycle: start server, initialize, call tool, return result."""
    client = McpStdioClient(server_cmd, timeout_s, verbose=verbose)
    try:
        client.start()
        client.initialize()
        if tool == "__list__":
            tools = client.list_tools()
            return {"tools": [t.get("name") for t in tools], "count": len(tools)}
        result = client.call_tool(tool, args)
        # Extract text content if present
        content = result.get("content") or []
        texts = [c.get("text", "") for c in content if isinstance(c, dict)]
        parsed: Any = result
        if texts:
            joined = "\n".join(texts)
            try:
                parsed = json.loads(joined)
            except (json.JSONDecodeError, ValueError):
                parsed = joined
        return {"tool": tool, "ok": not result.get("isError", False), "result": parsed}
    finally:
        client.close()


def run_mcp_sequence(server_cmd: list, steps: list, timeout_s: float,
                     verbose: bool = True) -> Dict[str, Any]:
    """Run several tool calls in ONE server session (state shared between
    steps — e.g. cdp_connect then cdp_status must see the same connection)."""
    client = McpStdioClient(server_cmd, timeout_s, verbose=verbose)
    results: list = []
    try:
        client.start()
        client.initialize()
        for step in steps:
            name = step.get("tool") or step.get("name")
            step_args = step.get("args") or step.get("arguments") or {}
            result = client.call_tool(name, step_args)
            content = result.get("content") or []
            texts = [c.get("text", "") for c in content if isinstance(c, dict)]
            parsed: Any = result
            if texts:
                joined = "\n".join(texts)
                try:
                    parsed = json.loads(joined)
                except (json.JSONDecodeError, ValueError):
                    parsed = joined
            entry = {"tool": name,
                     "ok": not result.get("isError", False),
                     "result": parsed}
            results.append(entry)
            if entry["ok"] is False:
                break  # fail fast: later steps would build on a failed state
        return {"sequence_ok": all(r["ok"] for r in results), "results": results}
    finally:
        client.close()


# 5. DEMO SCRIPT: run_mcp_call_demo.py
def run_mcp_call_demo() -> int:
    """Deterministic LIVE demo: list tools, then call cdp_status on cdp-fleet."""
    cfg = CONFIGURATION_KEY
    print("=== DEMO: mcp_call.py against cdp-fleet-mcp ===")
    listing = run_mcp_call(cfg["default_server_cmd"], "__list__", {}, 20.0)
    print(f"tools available: {listing.get('count')}")
    print(f"has cdp_connect: {'cdp_connect' in listing.get('tools', [])}")
    print(f"has cdp_status: {'cdp_status' in listing.get('tools', [])}")
    status = run_mcp_call(cfg["default_server_cmd"], "cdp_status", {}, 20.0)
    print(f"cdp_status result: {json.dumps(status.get('result'), indent=2)[:800]}")
    return 0 if status.get("ok") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Invoke an MCP tool over stdio")
    parser.add_argument("--server-cmd", nargs="+", default=None,
                        help="command to spawn the MCP server")
    parser.add_argument("--tool", default=None, help="tool name (or __list__)")
    parser.add_argument("--args", default="{}", help="JSON object of tool arguments")
    parser.add_argument("--sequence", default=None,
                        help='JSON array of {"tool":..,"args":..} steps run in '
                             'ONE server session (shared state between steps)')
    parser.add_argument("--timeout", type=float,
                        default=CONFIGURATION_KEY["default_timeout_s"])
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--demo", action="store_true", help="run the live demo")
    ns = parser.parse_args()

    if ns.demo:
        sys.exit(run_mcp_call_demo())

    cmd = ns.server_cmd or CONFIGURATION_KEY["default_server_cmd"]

    if ns.sequence:
        try:
            steps = json.loads(ns.sequence)
        except json.JSONDecodeError as e:
            print(f"invalid --sequence JSON: {e}", file=sys.stderr)
            sys.exit(2)
        if not isinstance(steps, list) or not steps:
            print("--sequence must be a non-empty JSON array", file=sys.stderr)
            sys.exit(2)
        try:
            out = run_mcp_sequence(cmd, steps, ns.timeout, verbose=not ns.quiet)
        except Exception as e:
            print(json.dumps({"ok": False, "error": str(e)}))
            sys.exit(1)
        print(json.dumps(out, indent=2, default=str))
        sys.exit(0 if out.get("sequence_ok") else 1)

    if not ns.tool:
        print("error: --tool is required unless --demo or --sequence is given",
              file=sys.stderr)
        sys.exit(2)

    try:
        tool_args = json.loads(ns.args)
    except json.JSONDecodeError as e:
        print(f"invalid --args JSON: {e}", file=sys.stderr)
        sys.exit(2)
    try:
        out = run_mcp_call(cmd, ns.tool, tool_args, ns.timeout, verbose=not ns.quiet)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(1)
    print(json.dumps(out, indent=2, default=str))
    sys.exit(0 if out.get("ok", True) else 1)
