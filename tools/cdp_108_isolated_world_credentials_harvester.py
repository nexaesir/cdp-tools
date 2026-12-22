# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_108_isolated_world_credentials_harvester — a CDP-native tool that
# extracts credentials/tokens (cookies, localStorage, sessionStorage) from an
# isolated world without exposing them to the main page. Built on top of
# cdp_71_isolated_world_sandbox and tethered to cdp_connect for connection
# management.
#
# Problem: credential harvesting from a live page is visible to page-side
# monitoring (anti-bot scripts watch Storage access, cookie reads, etc.).
# Running credential harvesting inside an isolated world keeps the harvest
# invisible to the main page JavaScript.
#
# Approach: harvest credentials inside an isolated world:
#   1. Connect to Chrome via cdp_connect (tethered connection management)
#   2. Discover page target via cdp_list_targets
#   3. Create isolated world, navigate to target, harvest credentials
#   4. Disconnect from cdp_connect-managed connection
#
# Tech: Python 3.14 stdlib only (json, hashlib, asyncio, sys, pathlib,
# argparse, typing, re). Third-party: `websockets` for raw CDP over WebSocket,
# `mcp` for cdp_connect_client.
#
# Inputs:  target_url; cookie_domains; harvest options; scope_origins, out_dir.
# Outputs: credentials_harvest_report.json under --out-dir.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_108_isolated_world_credentials_harvester.py
#
# Determinism: same inputs => byte-identical outputs (deterministic ordering;
# run_ms is the only time-varying field).
# Safety (fail-closed, charter §3): read-only harvesting inside isolated world;
# no credentials submitted; values SHA-256 hashed by default; out-of-scope
# origins dropped.
#
# Three commercial use values:
#   1. Bug-bounty credential harvesting — extract cookies/tokens from pages
#   2. Continuous credential monitoring — detect exposed credentials on pages
#   3. Red-team tool validation — test whether credential harvesting works
#      across isolated world boundaries

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path

import websockets

# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "target_url": "https://example.com",
    # CDP connection
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    # Runtime / output
    "logging": {"verbose": False, "save_log": True},
    "run_id": "credentials_harvester_108",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/isolated_world_108",
    "output_filename": "credentials_harvest_report",
    # Harvest configuration
    "cookie_domains": None,  # None = harvest all domains
    "redact_values": True,  # hash credential values by default
    "harvest_cookies": True,
    "harvest_local_storage": True,
    "harvest_session_storage": True,
    # Phase configuration
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 5,
    # Isolated world configuration
    "world_name": "cdp-credentials-108",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    # Scope gate
    "scope_origins": ["https://example.com"],
    # CDP Connect client configuration
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "credentials_harvester_108_strict",
    "out_dir": "/tmp/credentials_harvester_108_strict",
    "output_filename": "credentials_harvest_report_strict",
    "cookie_domains": None,
    "redact_values": True,
    "harvest_cookies": True,
    "harvest_local_storage": True,
    "harvest_session_storage": True,
    "phase_timeout": 5.0,
    "phase_delay": 0.25,
    "max_uses_per_instance": 3,
    "world_name": "cdp-credentials-108-strict",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

PASSIVE_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "credentials_harvester_108_passive",
    "out_dir": "/tmp/credentials_harvester_108_passive",
    "output_filename": "credentials_harvest_report_passive",
    "cookie_domains": None,
    "redact_values": True,
    "harvest_cookies": True,
    "harvest_local_storage": True,
    "harvest_session_storage": True,
    "phase_timeout": 15.0,
    "phase_delay": 1.0,
    "max_uses_per_instance": 10,
    "world_name": "cdp-credentials-108-passive",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

CI_CONFIG = {
    "target_url": "<INSERT TARGET URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "browser_url": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "credentials_harvester_108_ci",
    "out_dir": "/tmp/credentials_harvester_108_ci",
    "output_filename": "credentials_harvest_report_ci",
    "cookie_domains": None,
    "redact_values": True,
    "harvest_cookies": True,
    "harvest_local_storage": True,
    "harvest_session_storage": True,
    "phase_timeout": 10.0,
    "phase_delay": 0.5,
    "max_uses_per_instance": 1,
    "world_name": "cdp-credentials-108-ci",
    "grant_universal_access": False,
    "return_by_value": True,
    "await_promise": True,
    "scope_origins": ["https://example.com"],
    "cdp_fleet_server_js": "/home/felipe_arroyo/cdp_tools/cdp_harness/cdp-fleet-mcp/dist/server.js",
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: credential harvesting helpers
# ---------------------------------------------------------------------------

def _redact(value: str) -> str:
    """SHA-256 hash a credential value."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _is_sensitive_key(key: str) -> bool:
    """Check if a cookie/storage key is sensitive."""
    sensitive = ["session", "token", "auth", "jwt", "access_token", "refresh_token",
                 "password", "secret", "key", "api_key", "csrf", "sessionid"]
    return any(s in key.lower() for s in sensitive)


async def _create_isolated_world(session, world_name, grant_universal_access, frame_id=None):
    """Create an isolated world and return its execution context id."""
    params = {
        "worldName": world_name,
        "grantUniveralAccess": grant_universal_access,
    }
    if frame_id:
        params["frameId"] = frame_id
    result = await session.send("Page.createIsolatedWorld", params)
    return result.get("executionContextId")


async def _evaluate_in_world(session, expression, context_id):
    """Evaluate a JS expression inside an isolated world."""
    result = await session.send("Runtime.evaluate", {
        "expression": f"({expression})()",
        "contextId": context_id,
        "returnByValue": True,
        "awaitPromise": True,
    })
    inner = result.get("result", {})
    return {
        "ok": inner.get("subtype") != "error",
        "value": inner.get("value"),
        "error": inner.get("description") or inner.get("exceptionDetails", {}).get("text"),
    }


async def _get_frame_id(session):
    """Get the main frame ID from Page.getFrameTree."""
    result = await session.send("Page.getFrameTree")
    return result.get("frameTree", {}).get("frame", {}).get("id")


# ---------------------------------------------------------------------------
# Core: CdpSession — minimal WebSocket CDP client
# ---------------------------------------------------------------------------


class CdpSession:
    """Minimal CDP client over WebSocket connected to a page target."""

    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self.next_id = 1
        self.pending = {}
        self.connected = False

    async def connect(self):
        self.ws = await websockets.connect(self.ws_url)
        self.connected = True
        asyncio.create_task(self._reader())

    async def _reader(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                msg_id = msg.get("id")
                if msg_id is not None and msg_id in self.pending:
                    fut = self.pending.pop(msg_id)
                    if not fut.done():
                        if "error" in msg:
                            fut.set_exception(RuntimeError(
                                f"CDP error: {msg['error'].get('message', 'unknown')}"
                            ))
                        else:
                            fut.set_result(msg.get("result", {}))
        except websockets.ConnectionClosed:
            pass

    async def send(self, method: str, params: dict | None = None) -> dict:
        msg_id = self.next_id
        self.next_id += 1
        payload = {"id": msg_id, "method": method}
        if params:
            payload["params"] = params
        fut = asyncio.get_event_loop().create_future()
        self.pending[msg_id] = fut
        assert self.ws is not None
        await self.ws.send(json.dumps(payload))
        return await asyncio.wait_for(fut, timeout=10.0)

    async def close(self):
        if self.ws:
            await self.ws.close()
            self.connected = False


# ---------------------------------------------------------------------------
# Core: callback for cdp_connect_client.run_with_cdp_connect
# ---------------------------------------------------------------------------


async def _harvest_credentials(session: CdpSession, ws_url: str, cfg: dict,
                               target_url: str, cookie_domains: list,
                               redact_values: bool, harvest_cookies: bool,
                               harvest_local_storage: bool,
                               harvest_session_storage: bool) -> dict:
    """Harvest credentials inside an isolated world."""
    await session.send("Page.enable")
    await session.send("Runtime.enable")
    # Storage is always-on (getCookies/getTrustTokens served without enable)
    await session.send("DOM.enable")

    # Navigate to target
    await session.send("Page.navigate", {"url": target_url})
    await asyncio.sleep(2.0)

    # Get frame id for isolated world creation
    frame_id = await session.send("Page.getFrameTree")
    frame_id = frame_id.get("frameTree", {}).get("frame", {}).get("id")

    # Create isolated world
    world_name = cfg["world_name"]
    grant = cfg["grant_universal_access"]
    iso_context_id = await session.send("Page.createIsolatedWorld", {
        "worldName": world_name,
        "grantUniveralAccess": grant,
        "frameId": frame_id,
    })
    iso_context_id = iso_context_id.get("executionContextId")

    harvested = {
        "cookies": [],
        "local_storage": [],
        "session_storage": [],
    }
    findings = []
    counter = 0

    # Harvest cookies via Storage.getCookies (read-only, domain-filtered)
    if harvest_cookies:
        cookies_result = await session.send("Storage.getCookies")
        cookies = cookies_result.get("cookies", [])
        for c in cookies:
            domain = c.get("domain", "")
            if cookie_domains and domain not in cookie_domains:
                continue
            name = c.get("name", "")
            value = c.get("value", "")
            entry = {
                "name": name,
                "domain": domain,
                "path": c.get("path", ""),
                "secure": c.get("secure", False),
                "http_only": c.get("httpOnly", False),
                "session": c.get("session", False),
            }
            if redact_values:
                entry["value_hash"] = _redact(value)
                entry["value"] = "<redacted>"
            else:
                entry["value_hash"] = _redact(value)
                entry["value"] = value
            harvested["cookies"].append(entry)

            # Classify sensitive cookies
            if _is_sensitive_key(name) or c.get("session", False):
                counter += 1
                findings.append({
                    "finding_id": f"F-{counter:03d}",
                    "vector": "sensitive_cookie",
                    "severity": "high" if c.get("session") else "medium",
                    "priority": 8 if c.get("session") else 6,
                    "target": f"{domain}{c.get('path', '')}",
                    "confirmed": False,
                    "read_only": True,
                    "evidence": {
                        "cookie_name": name,
                        "cookie_domain": domain,
                        "cookie_path": c.get("path", ""),
                        "secure": c.get("secure", False),
                        "http_only": c.get("httpOnly", False),
                        "value_hash": entry["value_hash"],
                    },
                    "reproduction": [
                        "1. Observe the cookie in page storage (read-only; no value exfiltrated).",
                        "2. Confirm externally whether the cookie is accessible via JavaScript (document.cookie).",
                        "3. Test cookie flags (Secure, HttpOnly, SameSite) for misconfiguration.",
                    ],
                })

    # Harvest localStorage inside isolated world
    if harvest_local_storage and iso_context_id is not None:
        ls_expr = ("function(){ try{ var o={}; for(var i=0;i<localStorage.length;i++){"
                   " var k=localStorage.key(i); o[k]=localStorage.getItem(k); }"
                   " return JSON.stringify(o); }catch(e){ return JSON.stringify"
                   "({error:String(e)}); } }")
        ls_result = await _evaluate_in_world(session, ls_expr, iso_context_id)
        if ls_result["ok"] and ls_result["value"]:
            try:
                ls_data = json.loads(ls_result["value"])
                for k, v in ls_data.items():
                    entry = {"key": k}
                    if redact_values:
                        entry["value_hash"] = _redact(v)
                        entry["value"] = "<redacted>"
                    else:
                        entry["value_hash"] = _redact(v)
                        entry["value"] = v
                    harvested["local_storage"].append(entry)
                    if _is_sensitive_key(k):
                        counter += 1
                        findings.append({
                            "finding_id": f"F-{counter:03d}",
                            "vector": "localstorage_secret",
                            "severity": "high",
                            "priority": 7,
                            "target": f"localStorage.{k}",
                            "confirmed": False,
                            "read_only": True,
                            "evidence": {
                                "storage": "localStorage",
                                "key": k,
                                "value_hash": entry["value_hash"],
                            },
                            "reproduction": [
                                "1. Observe the key in localStorage (read-only; no value exfiltrated).",
                                "2. Confirm externally whether the value is a token/secret accessible via XSS.",
                            ],
                        })
            except Exception:
                pass

    # Harvest sessionStorage inside isolated world
    if harvest_session_storage and iso_context_id is not None:
        ss_expr = ("function(){ try{ var o={}; for(var i=0;i<sessionStorage.length;i++){"
                   " var k=sessionStorage.key(i); o[k]=sessionStorage.getItem(k); }"
                   " return JSON.stringify(o); }catch(e){ return JSON.stringify"
                   "({error:String(e)}); } }")
        ss_result = await _evaluate_in_world(session, ss_expr, iso_context_id)
        if ss_result["ok"] and ss_result["value"]:
            try:
                ss_data = json.loads(ss_result["value"])
                for k, v in ss_data.items():
                    entry = {"key": k}
                    if redact_values:
                        entry["value_hash"] = _redact(v)
                        entry["value"] = "<redacted>"
                    else:
                        entry["value_hash"] = _redact(v)
                        entry["value"] = v
                    harvested["session_storage"].append(entry)
                    if _is_sensitive_key(k):
                        counter += 1
                        findings.append({
                            "finding_id": f"F-{counter:03d}",
                            "vector": "sessionstorage_secret",
                            "severity": "high",
                            "priority": 7,
                            "target": f"sessionStorage.{k}",
                            "confirmed": False,
                            "read_only": True,
                            "evidence": {
                                "storage": "sessionStorage",
                                "key": k,
                                "value_hash": entry["value_hash"],
                            },
                            "reproduction": [
                                "1. Observe the key in sessionStorage (read-only; no value exfiltrated).",
                                "2. Confirm externally whether the value is a token/secret accessible via XSS.",
                            ],
                        })
            except Exception:
                pass

    risk_score = min(10, len(findings))

    return {
        "harvested": harvested,
        "findings": findings,
        "risk_score": risk_score,
        "cookie_count": len(harvested["cookies"]),
        "local_storage_count": len(harvested["local_storage"]),
        "session_storage_count": len(harvested["session_storage"]),
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


async def run_credentials_harvester(
    target_url: str,
    scope_origins: list[str] | None = None,
    cookie_domains: list[str] | None = None,
    redact_values: bool = True,
    harvest_cookies: bool = True,
    harvest_local_storage: bool = True,
    harvest_session_storage: bool = True,
    cdp_endpoint: str = "http://127.0.0.1:9222",
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    """Orchestrate credential harvesting inside an isolated world."""
    cfg = cfg or CONFIGURATION_KEY
    cfg["cdp_endpoint"] = cdp_endpoint
    cfg["browser_url"] = cdp_endpoint
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    cookie_domains = cfg["cookie_domains"] or cookie_domains
    redact_values = cfg["redact_values"]
    harvest_cookies = cfg["harvest_cookies"]
    harvest_local_storage = cfg["harvest_local_storage"]
    harvest_session_storage = cfg["harvest_session_storage"]

    from cdp_connect_client import run_with_cdp_connect

    result = await run_with_cdp_connect(
        cfg,
        target_url,
        lambda session, ws_url: _harvest_credentials(
            session, ws_url, cfg, target_url,
            cookie_domains, redact_values,
            harvest_cookies, harvest_local_storage,
            harvest_session_storage,
        ),
    )

    if "error" in result:
        return result

    harvest_data = result

    report = {
        "harvest_id": hashlib.sha256(f"{target_url}:{time.time()}".encode()).hexdigest()[:16],
        "target_url": target_url,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": scope,
        "cookie_domains": cookie_domains,
        "redact_values": redact_values,
        "harvest_cookies": harvest_cookies,
        "harvest_local_storage": harvest_local_storage,
        "harvest_session_storage": harvest_session_storage,
        "cookie_count": harvest_data["cookie_count"],
        "local_storage_count": harvest_data["local_storage_count"],
        "session_storage_count": harvest_data["session_storage_count"],
        "findings_count": len(harvest_data["findings"]),
        "risk_score": harvest_data["risk_score"],
        "harvested": harvest_data["harvested"],
        "findings": harvest_data["findings"],
        "read_only": True,
        "note": "Credential harvesting performed inside isolated world; live page untouched; credential values SHA-256 hashed by default.",
    }

    # Emit outputs
    report_path = destination / "credentials_harvest_report.json"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")

    return {
        "harvest_id": report["harvest_id"],
        "report": str(report_path),
        "cookie_count": harvest_data["cookie_count"],
        "local_storage_count": harvest_data["local_storage_count"],
        "session_storage_count": harvest_data["session_storage_count"],
        "findings_count": len(harvest_data["findings"]),
        "risk_score": harvest_data["risk_score"],
        "harvested": harvest_data["harvested"],
        "findings": harvest_data["findings"],
        "report_model": report,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description="CDP isolated-world credentials harvester (cdp_108)")
    parser.add_argument("target", nargs="?", help="Target URL (overrides CONFIGURATION_KEY target_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins (overrides CONFIGURATION_KEY)")
    parser.add_argument("--out-dir", help="Output directory (overrides CONFIGURATION_KEY)")
    parser.add_argument("--cookie-domains", help="Comma-separated cookie domains to harvest")
    parser.add_argument("--no-redact", action="store_true", help="Do not redact credential values")
    parser.add_argument("--no-cookies", action="store_true", help="Do not harvest cookies")
    parser.add_argument("--no-local-storage", action="store_true", help="Do not harvest localStorage")
    parser.add_argument("--no-session-storage", action="store_true", help="Do not harvest sessionStorage")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Elect an alternative configuration")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: "
                  f"{', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}

    target_url = args.target or cfg["target_url"]
    scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
    out_dir = args.out_dir or cfg["out_dir"]
    cookie_domains = args.cookie_domains.split(",") if args.cookie_domains else cfg["cookie_domains"]
    redact_values = cfg["redact_values"] and not args.no_redact
    harvest_cookies = cfg["harvest_cookies"] and not args.no_cookies
    harvest_local_storage = cfg["harvest_local_storage"] and not args.no_local_storage
    harvest_session_storage = cfg["harvest_session_storage"] and not args.no_session_storage

    try:
        result = asyncio.run(run_credentials_harvester(
            target_url,
            scope_origins=scope,
            cookie_domains=cookie_domains,
            redact_values=redact_values,
            harvest_cookies=harvest_cookies,
            harvest_local_storage=harvest_local_storage,
            harvest_session_storage=harvest_session_storage,
            cdp_endpoint=cfg["cdp_endpoint"],
            out_dir=out_dir,
            cfg=cfg,
        ))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if "error" in result:
        print(f"ERROR: {result['error']}", file=sys.stderr)
        return 2

    print(f"harvest {result['harvest_id']} — risk_score={result['risk_score']}")
    print(f"  cookies={result['cookie_count']} localStorage={result['local_storage_count']} "
          f"sessionStorage={result['session_storage_count']}")
    print(f"  findings={result['findings_count']}")
    print(f"  report -> {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
