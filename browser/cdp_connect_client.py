# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_connect_client.py — a multi-port Chrome instance connection pool
# manager that tethers CDP tools to the cdp-fleet cdp_connect connection
# manager. Each Chrome instance on a separate port gets its own dedicated
# CDP connection, and all CDP tools are available on every port.
#
# Problem: The previous cdp_connect_client.py only supported a single Chrome
# instance connection at a time. To support multiple Chrome instances on
# separate ports (each equipped with all cdp_tools), we need a connection
# pool keyed by port.
#
# Solution: A Python MCP client pool that:
#   1. Maintains a pool of CdpConnectClient instances keyed by port
#   2. Each client spawns its own cdp-fleet MCP server subprocess
#   3. Each client calls cdp_connect to attach to one Chrome instance
#   4. Connections are kept alive for reuse across tool calls
#   5. Provides disconnect_port() and disconnect_all() for cleanup
#
# Usage:
#   client = await pool.get_client("http://127.0.0.1:9225")
#   ws_url = client.get_page_target_url()
#   session = CdpSession(ws_url)
#   await session.connect()
#   result = await callback(session, ws_url)
#   await session.close()
#   # Connection stays alive for reuse; use pool.disconnect_port(port) to cleanup
#
# Tech: Python 3.14 stdlib only (json, asyncio, subprocess, os, sys,
# pathlib, argparse, typing, re). Third-party: `mcp` for MCP client protocol.
#
# Inputs:  browser_url (Chrome DevTools endpoint per port), target selection
#          criteria.
# Outputs: webSocketDebuggerUrl for page targets, connection status.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_connect_client.py
#
# Determinism: Same inputs produce same connection sequence per port.
# Safety (fail-closed): Only connects to local Chrome; no remote connections;
# no credentials; connections terminated via disconnect_port() or
# disconnect_all().

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import atexit
import json
import os
import re
from mcp import ClientSession, StdioServerParameters, stdio_client

from cdp_phase_manager import CdpSession

CDP_FLEET_SERVER_JS = "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js"
CDP_BROWSER_URL_DEFAULT = "http://127.0.0.1:9222"

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    "cdp_fleet_server_js": CDP_FLEET_SERVER_JS,
    "browser_url": CDP_BROWSER_URL_DEFAULT,
    "command_timeout_ms": 30000,
    "event_timeout_ms": 30000,
    "protocol_timeout_ms": 30000,
}

# ---------------------------------------------------------------------------
# Core: CdpConnectClient — MCP client for a single Chrome instance
# ---------------------------------------------------------------------------


class CdpConnectClient:
    """MCP client that tethers CDP tools to cdp_connect for ONE Chrome
    instance on one port.

    Usage:
        client = CdpConnectClient({"browser_url": "http://127.0.0.1:9225"})
        await client.connect("http://127.0.0.1:9225")
        await client.list_targets()
        ws_url = client.get_page_target_url()
        # Use ws_url for CDP WebSocket operations
        await client.disconnect()
    """

    def __init__(self, cfg: dict | None = None):
        self.cfg = cfg or CONFIGURATION_KEY
        self._session: ClientSession | None = None
        self._stdio_context = None
        self._connected = False
        self._targets: list[dict] = []

    async def __aenter__(self):
        """Async context manager entry: connect to Chrome."""
        url = self.cfg["browser_url"]
        await self.connect(url)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit: keep connection alive for reuse.
        
        Disconnect is handled explicitly via disconnect() or disconnect_all(),
        not here, to avoid issues with asyncio.run() shutdown and cancel scopes.
        """
        pass

    async def connect(self, browser_url: str | None = None) -> dict:
        """Establish managed connection to Chrome via cdp_connect.

        Spawns the cdp-fleet MCP server, initializes MCP session, calls
        cdp_connect to attach to Chrome and begin tracking targets.
        """
        url = browser_url or self.cfg["browser_url"]
        self.cfg["browser_url"] = url  # Store for get_page_target_url()

        server_params = StdioServerParameters(
            command="node",
            args=[self.cfg["cdp_fleet_server_js"]],
            env={**os.environ, "CDP_BROWSER_URL": url},
        )

        self._stdio_context = stdio_client(server_params)
        read, write = await self._stdio_context.__aenter__()
        self._session = ClientSession(read, write)
        await self._session.__aenter__()

        # Initialize MCP session
        await self._session.initialize()

        # Call cdp_connect
        result = await self._session.call_tool(
            "cdp_connect",
            {"browser_url": url, "make_default_target": True},
        )

        self._connected = True

        # Parse result: { tool, ok, data: {...}, measured_at }
        content = result.content[0] if result.content else None
        if content and hasattr(content, "text"):
            payload = json.loads(content.text)
        else:
            payload = result

        return payload

    async def list_targets(self) -> list[dict]:
        """Discover targets via cdp_list_targets.

        Returns list of target descriptors with targetId, type, url,
        webSocketDebuggerUrl, etc.
        """
        if not self._connected or not self._session:
            raise RuntimeError("Not connected. Call connect() first.")

        result = await self._session.call_tool("cdp_list_targets", {})

        content = result.content[0] if result.content else None
        if content and hasattr(content, "text"):
            payload = json.loads(content.text)
        else:
            payload = result

        # Response format: { tool, ok, data: { count, targets, ... }, measured_at }
        data = payload.get("data", {}) if isinstance(payload, dict) else {}
        targets = data.get("targets", []) if isinstance(data, dict) else []
        self._targets = targets
        return targets

    def get_page_targets(self) -> list[dict]:
        """Return page-type targets from the last list_targets call."""
        return [t for t in self._targets if t.get("type") == "page"]

    def get_page_target_url(self) -> str | None:
        """Return webSocketDebuggerUrl for the first page target, or None.

        Constructs the WebSocket URL from the browser URL and target ID,
        matching the cdp-fleet resolveWsUrl pattern:
        ws://<host>:<port>/devtools/page/<targetId>
        """
        pages = self.get_page_targets()
        if pages:
            target_id = pages[0].get("targetId")
            browser_url = self.cfg.get("browser_url", CDP_BROWSER_URL_DEFAULT)
            if target_id and browser_url:
                ws_base = browser_url.replace("http://", "ws://").replace("https://", "wss://")
                return f"{ws_base}/devtools/page/{target_id}"
        return None

    async def disconnect(self) -> None:
        """Clean up connection via cdp_disconnect."""
        if self._session:
            try:
                await self._session.call_tool("cdp_disconnect", {})
            except Exception:
                pass
            try:
                await self._session.__aexit__(None, None, None)
            except Exception:
                pass
            self._session = None
        if self._stdio_context:
            try:
                await self._stdio_context.__aexit__(None, None, None)
            except (RuntimeError, asyncio.CancelledError):
                # anyio cancel scope may not be exit-able from a different
                # task during interpreter shutdown; this is harmless.
                pass
            self._stdio_context = None
        self._connected = False
        self._targets = []


# ---------------------------------------------------------------------------
# Core: CdpConnectPool — manages multiple Chrome instance connections
# ---------------------------------------------------------------------------


class CdpConnectPool:
    """Manages multiple CdpConnectClient instances keyed by port.

    Each Chrome instance on a separate port gets its own dedicated CDP
    connection. All CDP tools are available on every port by specifying
    the appropriate cdp_endpoint.

    Usage:
        pool = CdpConnectPool()
        client = await pool.get_client("http://127.0.0.1:9225")
        ws_url = client.get_page_target_url()
        session = CdpSession(ws_url)
        await session.connect()
        result = await callback(session, ws_url)
        await session.close()
        # Connection stays alive for reuse
        await pool.disconnect_port("http://127.0.0.1:9225")
        # Or disconnect all:
        await pool.disconnect_all()
    """

    def __init__(self):
        self._clients: dict[int, CdpConnectClient] = {}
        # Nesting depth of run_with_cdp_connect scopes. The stdio transport
        # is torn down only when this returns to zero, so nested calls share
        # one connection and teardown stays inside the entering task.
        self._scope_depth = 0

    @staticmethod
    def _port_from_endpoint(cdp_endpoint: str) -> int:
        """Extract port number from CDP endpoint URL like
        http://127.0.0.1:9225."""
        match = re.search(r":(\d+)$", cdp_endpoint)
        return int(match.group(1)) if match else 9222

    async def get_client(self, cdp_endpoint: str) -> CdpConnectClient:
        """Get or create a CdpConnectClient for the given CDP endpoint.

        If a client already exists for this port, it is returned (connection
        is kept alive for reuse). Otherwise, a new client is created and
        connected.
        """
        port = self._port_from_endpoint(cdp_endpoint)
        if port not in self._clients:
            client_cfg = CONFIGURATION_KEY.copy()
            client_cfg["browser_url"] = cdp_endpoint
            client = CdpConnectClient(client_cfg)
            await client.connect(cdp_endpoint)
            await client.list_targets()
            self._clients[port] = client
        return self._clients[port]

    async def disconnect_port(self, cdp_endpoint: str) -> None:
        """Disconnect a specific port's client."""
        port = self._port_from_endpoint(cdp_endpoint)
        if port in self._clients:
            await self._clients[port].disconnect()
            del self._clients[port]

    async def disconnect_all(self) -> None:
        """Disconnect all clients."""
        for client in list(self._clients.values()):
            await client.disconnect()
        self._clients.clear()

    def get_connected_ports(self) -> list[int]:
        """Return list of ports that currently have active connections."""
        return list(self._clients.keys())


# ---------------------------------------------------------------------------
# Global pool instance
# ---------------------------------------------------------------------------

_pool: CdpConnectPool | None = None


def _cleanup_pool():
    global _pool
    if _pool is not None:
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                pass  # Can't run async cleanup from running loop
            else:
                asyncio.run(_pool.disconnect_all())
        except Exception:
            pass


# Register cleanup but don't fail if it can't run
atexit.register(_cleanup_pool)


def get_pool() -> CdpConnectPool:
    """Get or create the global CdpConnectPool instance."""
    global _pool
    if _pool is None:
        _pool = CdpConnectPool()
    return _pool


async def run_with_cdp_connect(
    cfg: dict,
    target_url: str,
    callback,
) -> dict:
    """Run a callback with a cdp_connect-managed CDP session.

    Connects to Chrome via cdp_connect (reusing an existing connection if
    available for this port), discovers the page target, creates a
    CdpSession, calls the callback with (session, ws_url), and cleans up
    the session.

    Teardown contract (defect fix, 2026-11-09): the MCP stdio transport is
    an anyio task group that MUST be entered and exited from the same task.
    When the outermost scope finishes we therefore disconnect here, while
    the caller's asyncio.run() loop and task are still alive. Leaving the
    transport suspended until asyncio.run() returns makes
    loop.shutdown_asyncgens() close it from a different task, which anyio
    rejects with "Attempted to exit cancel scope in a different task than it
    was entered in". Nested calls share one transport via the scope counter.

    The callback should be an async function with signature:
        async def callback(session: CdpSession, ws_url: str) -> dict

    Returns the callback's result dict, or an error dict if connection
    fails.
    """
    pool = get_pool()
    pool._scope_depth += 1
    session: CdpSession | None = None
    try:
        client = await pool.get_client(cfg["cdp_endpoint"])
        ws_url = client.get_page_target_url()
        if ws_url is None:
            return {
                "error": "no page target found via cdp_connect",
                "cdp_endpoint": cfg["cdp_endpoint"],
            }

        session = CdpSession(ws_url)
        await session.connect()
        return await callback(session, ws_url)
    finally:
        if session is not None:
            await session.close()
        pool._scope_depth -= 1
        if pool._scope_depth <= 0:
            pool._scope_depth = 0
            # Same task/loop that entered the stdio context — see docstring.
            await pool.disconnect_all()


# ---------------------------------------------------------------------------
# Demo script
# ---------------------------------------------------------------------------


async def run_cdp_connect_client_demo():
    """Demo: connect to Chrome on multiple ports, list targets on each."""
    pool = CdpConnectPool()
    try:
        # Connect to two Chrome instances on different ports
        for port in [9225, 9226]:
            url = f"http://127.0.0.1:{port}"
            try:
                client = await pool.get_client(url)
                targets = await client.list_targets()
                pages = [t for t in targets if t.get("type") == "page"]
                ws_url = client.get_page_target_url()
                print(f"Port {port}: {len(pages)} page(s), WS URL: {ws_url}")
            except Exception as exc:
                print(f"Port {port}: connection failed - {exc}")
    finally:
        await pool.disconnect_all()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CDP Connect Client — multi-port MCP client for cdp-fleet "
        "connection management"
    )
    parser.add_argument(
        "--browser-url", default=CDP_BROWSER_URL_DEFAULT,
        help="Chrome DevTools endpoint URL"
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="Run demo: connect to multiple ports, list targets on each"
    )
    args = parser.parse_args(argv)

    if args.demo:
        asyncio.run(run_cdp_connect_client_demo())
        return 0

    cfg = CONFIGURATION_KEY.copy()
    cfg["browser_url"] = args.browser_url

    async def _run():
        client = CdpConnectClient(cfg)
        try:
            result = await client.connect(args.browser_url)
            print(json.dumps({
                "connected": result.get("connected"),
                "browserURL": result.get("browserURL"),
            }, indent=2))

            targets = await client.list_targets()
            print(f"\nTargets: {len(targets)}")
            for t in targets:
                print(f"  {t.get('type')} {t.get('url', '')[:50]}")
        finally:
            await client.disconnect()

    asyncio.run(_run())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
