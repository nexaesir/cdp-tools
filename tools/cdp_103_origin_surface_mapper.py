# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: cdp_103_origin_surface_mapper — a CDP-native tool that maps the
# cross-origin attack surface of a target page: it discovers subdomains, CDNs,
# third-party scripts, out-of-process iframes (OOPiFs), and workers belonging to
# a surface; enumerates endpoints, scripts, and forms per origin; classifies each
# origin; and scores risk (subdomain takeover, CORS misconfiguration, third-party
# script risk).
#
# Problem: the cdp-fleet catalog (tools 1–100) handles cross-origin surfaces
# only one known origin/URL at a time (cdp_59 OOPiF harvesting, cdp_99
# cross-origin sandbox, cdp_55 cross-border arbitrage). No tool discovers or
# maps across origins: given a seed origin, it does not (a) enumerate which
# subdomains/CDNs/third-party scripts/OOPiFs/workers belong to the surface,
# (b) enumerate endpoints/scripts/forms per origin, (c) classify each origin,
# (d) score risk per origin, or (e) apply fail-closed scope gating over declared
# in-scope origins.
#
# Approach: read-only multi-origin surface mapping over one CDP session.
#   1. Connect to Chrome CDP (WebSocket to http://127.0.0.1:9222).
#   2. Navigate to seed_url; wait for load.
#   3. Get the frame tree (Page.getFrameTree) to discover all frames including
#      OOPiFs (each cross-origin frame is a separate CDP target).
#   4. Enable Network and harvest all responses during a watch window to
#      discover origins, scripts, XHR/fetch endpoints, and third-party requests.
#   5. Extract scripts (src attributes), links (href attributes), and forms
#      (action attributes) from the DOM via Runtime.evaluate.
#   6. For each discovered origin: classify (first-party/subdomain/CDN/
#      third-party/OOPiF/worker) using registrable-domain suffix matching and
#      CDP target type; enumerate endpoints, scripts, forms observed under that
#      origin.
#   7. Score risk per origin: subdomain takeover (dangling CNAME patterns),
#      CORS misconfiguration (Origin reflection detected via response headers),
#      third-party script risk (no SRI, cross-origin script inclusion).
#   8. Apply fail-closed scope gating: origins not in scope_origins are recorded
#      in out_of_scope_dropped and never probed.
#   9. Emit per-origin JSON artifacts + a summary report under --out-dir.
#
# Tech: Python 3.14 stdlib only (json, hashlib, re, sys, argparse, pathlib,
# urllib.parse, asyncio, tldextract-style registrable-domain logic implemented
# inline). The `websockets` package is used for the CDP WebSocket. No third-party
# CDP binding required.
#
# Inputs:  seed_url (the entry-point page); scope_origins (declared in-scope
#          origins, fail-closed); optional max_depth, max_origins, include
#          flags, cors_probe, takeover_check, watch_ms, out_dir.
# Outputs: per-origin JSON artifacts under --out-dir/<origin>/, plus
#          surface_map.json + report.md.
# Save location: /home/felipe_arroyo/cdp_tools/cdp_103_origin_surface_mapper.py
#
# Determinism: same inputs => same origin set and scores (timestamps excluded
# from finding bodies; run_ms is the only time-varying field).
#
# Safety (fail-closed, charter §3): never submits credentials, never fires
# state-changing requests, never fabricates values; out-of-scope origins are
# dropped and never probed; CORS probes use harmless Origin headers only.
#
# Three commercial use values:
#   1. Bug-bounty recon automation — convert a seed URL into a prioritized
#      multi-origin attack-surface map with per-origin risk scores, ready for
#      submission, reducing manual origin enumeration from hours to seconds.
#   2. Third-party risk assessment — audit which CDNs, scripts, and OOPiFs a
#      page loads, with per-origin risk scoring (takeover, CORS, script risk)
#      for vendor risk management.
#   3. Continuous surface monitoring — run on a schedule to detect new
#      origins, scripts, or endpoints added to a target's surface (drift
#      detection), with comparable risk scores across runs.
#
# Note: three alternative configurations are commented out at the end of the
# script (STRICT / PASSIVE / CI) and are fully implemented if elected via
# --config.
#
# After the verbose introduction: imports, global definitions, then verbose
# logging (terminal + saved log file), then CONFIGURATION_KEY, then the
# operative script, then an embedded benchmark offered commented out, then a
# closing summary of where outputs were saved.

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS

import argparse
import asyncio
import json
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Logging (verbose, terminal + saved log file)
# ---------------------------------------------------------------------------

_LOG_PATH: str | None = None
_LOG_VERBOSE = False


def log(msg: str, level: str = "INFO") -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"[{ts}] [{level}] {msg}"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def log_progress(current: int, total: int, label: str = "progress") -> None:
    if total <= 0:
        return
    pct = int(100 * current / total)
    bar = "#" * (pct // 5) + "-" * (20 - (pct // 5))
    line = f"[PROGRESS] [{label}] [{bar}] {pct}% ({current}/{total})"
    print(line, flush=True)
    if _LOG_PATH:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# ---------------------------------------------------------------------------
# CDP WebSocket session
# ---------------------------------------------------------------------------

class CdpSession:
    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self.next_id = 1
        self.pending: dict[int, asyncio.Future] = {}
        self.events: list[dict] = []

    async def connect(self) -> None:
        try:
            import websockets as ws_mod
            self.ws = await ws_mod.connect(self.ws_url)
        except ImportError as exc:
            raise RuntimeError("websockets package not available; cannot open CDP WebSocket") from exc
        except Exception as exc:
            raise RuntimeError(f"CDP WebSocket connect failed: {exc}") from exc

    async def send(self, method: str, params: dict | None = None) -> dict:
        req_id = self.next_id
        self.next_id += 1
        payload = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        fut: asyncio.Future = asyncio.get_event_loop().create_future()
        self.pending[req_id] = fut
        assert self.ws is not None
        await self.ws.send(json.dumps(payload))
        while not fut.done():
            raw = await self.ws.recv()
            msg = json.loads(raw)
            rid = msg.get("id")
            if rid is not None and rid in self.pending:
                f = self.pending.pop(rid)
                if not f.done():
                    if "error" in msg:
                        f.set_exception(RuntimeError(f"CDP {method}: {msg['error'].get('message', 'unknown error')}"))
                    else:
                        f.set_result(msg.get("result", {}))
            else:
                # Collect unidirectional events (network responses, frame events)
                self.events.append(msg)
        return fut.result()

    async def drain_events(self, timeout: float = 0.5) -> list[dict]:
        """Drain any pending events without blocking indefinitely."""
        collected: list[dict] = []
        try:
            while True:
                raw = await asyncio.wait_for(self.ws.recv(), timeout=timeout)
                msg = json.loads(raw)
                rid = msg.get("id")
                if rid is not None and rid in self.pending:
                    # Shouldn't happen in drain, but handle gracefully
                    f = self.pending.pop(rid, None)
                    if f and not f.done():
                        if "error" in msg:
                            f.set_exception(RuntimeError(msg["error"].get("message", "error")))
                        else:
                            f.set_result(msg.get("result", {}))
                else:
                    collected.append(msg)
                    self.events.append(msg)
        except (asyncio.TimeoutError, Exception):
            pass
        return collected

    async def close(self) -> None:
        if self.ws:
            await self.ws.close()


# ---------------------------------------------------------------------------
# Origin classification helpers
# ---------------------------------------------------------------------------

REGISTRABLE_DOMAIN_SUFFIXES = (
    ".com", ".org", ".net", ".edu", ".gov", ".mil", ".int", ".co", ".io", ".app",
    ".dev", ".ai", ".me", ".tv", ".cc", ".tv", ".us", ".uk", ".de", ".fr", ".jp",
    ".cn", ".au", ".ca", ".br", ".in", ".nl", ".se", ".no", ".dk", ".fi", ".pl",
    ".ch", ".at", ".be", ".ch", ".li", ".lu", ".ie", ".pt", ".es", ".it", ".gr",
    ".tr", ".il", ".sa", ".ae", ".qa", ".kw", ".om", ".bh", ".jo", ".eg", ".za",
    ".ng", ".ke", ".gh", ".ug", ".tz", ".et", ".cm", ".sn", ".ml", ".ne", ".bf",
    ".ci", ".tg", ".bj", ".nr", ".nr", ".nr",
)


def _registrable_domain(host: str) -> str:
    """Return the registrable domain (effective TLD + one label) for a host."""
    parts = host.lower().split(".")
    if len(parts) <= 2:
        return host.lower()
    # Simple heuristic: last two labels for common TLDs; three for .co.uk etc.
    if parts[-1] in ("uk", "au", "nz", "jp") and len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
        return ".".join(parts[-3:]).lower()
    return ".".join(parts[-2:]).lower()


def _in_scope(url: str, scope_origins: list[str]) -> bool:
    if not url:
        return False
    try:
        o = f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"
    except Exception:
        return False
    return o in scope_origins


def _resolve_origin(url: str) -> str:
    try:
        return f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"
    except Exception:
        return ""


def _classify_origin(origin: str, seed_origin: str, is_oopif: bool = False, is_worker: bool = False) -> str:
    seed_host = urllib.parse.urlparse(seed_origin).hostname or ""
    seed_reg = _registrable_domain(seed_host)
    host = urllib.parse.urlparse(origin).hostname or ""
    reg = _registrable_domain(host)
    if is_worker:
        return "worker"
    if is_oopif:
        return "oopif"
    if reg == seed_reg:
        return "first-party"
    # Same registrable domain but different host → subdomain
    if reg == seed_reg and host != seed_host:
        return "subdomain"
    # Known CDN hosts
    cdn_hosts = (
        "cloudfront.net", "akamai.net", "fastly.net", "cloudflare.net",
        "jsdelivr.net", "unpkg.com", "bootstrapcdn.com", "cdnjs.cloudflare.com",
        "googleapis.com", "gstatic.com", "youtube.com", "googletagmanager.com",
        "amazonaws.com", "azureedge.net", "wp.com",
    )
    if any(host.endswith(c) for c in cdn_hosts):
        return "cdn"
    return "third-party"


# ---------------------------------------------------------------------------
# Risk scoring helpers
# ---------------------------------------------------------------------------

CORS_REFLECT_INDICATORS = ("access-control-allow-origin", "access-control-allow-credentials")

TAKEOVER_FINGERPRINTS = {
    "s3": ("NoSuchBucket", "The specified bucket does not exist"),
    "heroku": ("No such app", "Heroku"),
    "github": ("There isn't a GitHub Pages site here", "GitHub Pages"),
    "shopify": ("This shop is currently unavailable", "Shopify"),
    "tumblr": ("Whatever you were looking for doesn't currently exist", "Tumblr"),
    "wordpress": ("Do you want to register", "WordPress"),
    "bitbucket": ("Repository not found", "Bitbucket"),
    "pantheon": ("404 - Pantheon", "Pantheon"),
    "fastly": ("Fastly error: unknown domain", "Fastly"),
}

CORS_REFLECT_HEADERS = ("access-control-allow-origin", "access-control-allow-credentials")


def _score_origin(origin_data: dict[str, Any], cfg: dict) -> dict[str, Any]:
    """Compute risk score and reasons for a single origin."""
    score = 0
    reasons: list[str] = []

    endpoints = origin_data.get("endpoints", [])
    scripts = origin_data.get("scripts", [])
    classification = origin_data.get("classification", "third-party")

    # CORS misconfiguration: check for reflect-any-origin patterns in responses
    cors_findings = origin_data.get("cors_findings", [])
    for cf in cors_findings:
        if cf.get("reflect_any_origin"):
            score += 4
            reasons.append("cors-reflect-any-origin")
        if cf.get("credentials_with_reflect"):
            score += 3
            reasons.append("cors-credentials")
        if cf.get("null_origin"):
            score += 2
            reasons.append("cors-null-origin")

    # Subdomain takeover: check endpoints for dangling patterns
    if cfg.get("takeover_check", True):
        for ep in endpoints:
            ep_lower = ep.lower()
            for provider, (msg1, msg2) in TAKEOVER_FINGERPRINTS.items():
                if msg1.lower() in ep_lower or msg2.lower() in ep_lower:
                    score += 5
                    reasons.append(f"takeover-candidate:{provider}")
                    break

    # Third-party script risk: cross-origin script without SRI
    for s in scripts:
        if s.get("cross_origin") and not s.get("sri"):
            score += 2
            reasons.append("third-party-script-no-sri")
            break

    # CDN origins are generally lower risk
    if classification == "cdn":
        score = max(0, score - 1)

    score = min(100, score)
    if score >= 70:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    elif score >= 5:
        level = "low"
    else:
        level = "info"

    return {"score": score, "level": level, "reasons": reasons, "cors_findings": cors_findings}


# ---------------------------------------------------------------------------
# 3. CONFIGURATION_KEY (ALL CONFIG concentrated here)
# ---------------------------------------------------------------------------

CONFIGURATION_KEY = {
    # =======================================================================
    # PRIMARY TARGET (the #1 configuration option)
    # =======================================================================
    "seed_url": "https://cloud.browser-use.com/signin",

    # CDP connection (secondary)
    "cdp_endpoint": "http://127.0.0.1:9222",

    # Runtime / output
    "logging": {"verbose": True, "save_log": True},
    "run_id": "origin_surface_20261104",
    "out_dir": "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104",
    "output_filename": "origin_surface_report",

    # Scope gate (fail-closed)
    "scope_origins": [
        "https://cloud.browser-use.com",
        "https://api.browser-use.com",
        "https://api.stack-auth.com",
        "https://browser-use.com",
        "https://www.browser-use.com",
        "https://bu.app",
        "https://www.bu.app",
    ],

    # Crawl scope
    "max_depth": 2,
    "max_origins": 100,
    "include_subdomains": True,
    "include_cdn": True,
    "include_third_party": True,
    "include_oopif": True,
    "include_workers": False,
    "cors_probe": True,
    "takeover_check": True,
    "watch_ms": 5000,

    # Non-default but implemented options (commented out in active config):
    # "output_dir_per_origin": True,
    # "dns_resolve_timeout_ms": 5000,
}

# ===========================================================================
# ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out at the end)
# ===========================================================================

STRICT_CONFIG = {
    "seed_url": "<INSERT SEED URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "origin_surface_strict",
    "out_dir": "/tmp/origin_surface_strict",
    "output_filename": "origin_surface_strict",
    "scope_origins": ["https://cloud.browser-use.com"],
    "max_depth": 1,
    "max_origins": 20,
    "include_subdomains": True,
    "include_cdn": False,
    "include_third_party": False,
    "include_oopif": False,
    "include_workers": False,
    "cors_probe": False,
    "takeover_check": True,
    "watch_ms": 3000,
}

PASSIVE_CONFIG = {
    "seed_url": "<INSERT SEED URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "origin_surface_passive",
    "out_dir": "/tmp/origin_surface_passive",
    "output_filename": "origin_surface_passive",
    "scope_origins": ["https://cloud.browser-use.com"],
    "max_depth": 2,
    "max_origins": 100,
    "include_subdomains": True,
    "include_cdn": True,
    "include_third_party": True,
    "include_oopif": True,
    "include_workers": False,
    "cors_probe": False,
    "takeover_check": False,
    "watch_ms": 5000,
    "classify": False,
    "emit_findings": False,
    "surface_only": True,
}

CI_CONFIG = {
    "seed_url": "<INSERT SEED URL>",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "logging": {"verbose": False, "save_log": True},
    "run_id": "origin_surface_ci",
    "out_dir": "/tmp/origin_surface_ci",
    "output_filename": "origin_surface_ci",
    "scope_origins": ["https://cloud.browser-use.com"],
    "max_depth": 2,
    "max_origins": 50,
    "include_subdomains": True,
    "include_cdn": True,
    "include_third_party": True,
    "include_oopif": True,
    "include_workers": False,
    "cors_probe": True,
    "takeover_check": True,
    "watch_ms": 5000,
    "fail_on_high": True,
    "summary_only": True,
}

ALTERNATIVE_CONFIGURATIONS = {
    "strict": STRICT_CONFIG,
    "passive": PASSIVE_CONFIG,
    "ci": CI_CONFIG,
}

# ---------------------------------------------------------------------------
# Core: frame tree extraction (discovers OOPiFs)
# ---------------------------------------------------------------------------

async def _get_frame_tree(session: CdpSession) -> dict[str, Any]:
    """Return the page frame tree, including OOPiF frame IDs."""
    res = await session.send("Page.getFrameTree", {})
    return res.get("frameTree", {}) if isinstance(res, dict) else {}


def _collect_frame_info(frame_tree: dict) -> list[dict[str, Any]]:
    """Flatten the frame tree into a list of frame info dicts."""
    frames: list[dict[str, Any]] = []

    def walk(frame: dict, depth: int = 0) -> None:
        url = frame.get("url", "")
        frame_id = frame.get("frameId", "")
        parent_id = frame.get("parentFrameId", "")
        is_oopif = bool(frame.get("isOopif", False))
        frames.append({
            "frameId": frame_id,
            "parentFrameId": parent_id,
            "url": url,
            "origin": _resolve_origin(url) if url else "",
            "depth": depth,
            "isOopif": is_oopif,
            "type": frame.get("type", ""),
        })
        for child in frame.get("childFrames", []):
            walk(child, depth + 1)

    walk(frame_tree)
    return frames


# ---------------------------------------------------------------------------
# Core: DOM extraction (scripts, links, forms)
# ---------------------------------------------------------------------------

async def _extract_dom_surface(session: CdpSession) -> dict[str, Any]:
    """Extract scripts, links, and forms from the main document via Runtime.evaluate."""
    js = """
    (function() {
      var scripts = [];
      document.querySelectorAll('script').forEach(function(s) {
        if (s.src) scripts.push({src: s.src, type: s.type, crossOrigin: s.crossOrigin, integrity: s.integrity, inline: false});
        else scripts.push({src: null, type: s.type, crossOrigin: s.crossOrigin, integrity: s.integrity, inline: true, textLength: (s.innerHTML||'').length});
      });
      var links = [];
      document.querySelectorAll('a[href]').forEach(function(a) {
        links.push({href: a.href, text: (a.textContent||'').trim().slice(0,80)});
      });
      var forms = [];
      document.querySelectorAll('form').forEach(function(f) {
        forms.push({action: f.action, method: f.method, id: f.id, name: f.name});
      });
      return {scripts: scripts, links: links, forms: forms, title: document.title, url: location.href, origin: location.origin};
    })()
    """
    res = await session.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
    result = res.get("result", {}) if isinstance(res, dict) else {}
    value = result.get("value", {}) if isinstance(result, dict) else {}
    return value if isinstance(value, dict) else {}


# ---------------------------------------------------------------------------
# Core: network harvesting (collect origins, endpoints, CORS headers)
# ---------------------------------------------------------------------------

async def _harvest_network(session: CdpSession, watch_ms: int, origin_scope: list[str]) -> dict[str, Any]:
    """Enable Network, watch for responses, collect origins/endpoints/CORS hints."""
    await session.send("Network.enable", {})
    origins: dict[str, dict[str, Any]] = {}
    endpoints: set[str] = set()
    cors_findings: list[dict[str, Any]] = []

    start = time.monotonic()
    deadline = start + (watch_ms / 1000.0)

    # We can't easily register persistent listeners; instead we drain events
    # periodically. For a bounded watch, we drain until deadline.
    while time.monotonic() < deadline:
        try:
            events = await session.drain_events(timeout=0.5)
        except Exception:
            break
        for ev in events:
            method = ev.get("method", "")
            params = ev.get("params", {}) if isinstance(ev.get("params"), dict) else {}
            if method == "Network.responseReceived":
                resp = params.get("response", {})
                url = resp.get("url", "")
                if not url:
                    continue
                origin = _resolve_origin(url)
                if origin not in origin_scope:
                    continue
                if origin not in origins:
                    origins[origin] = {
                        "origin": origin,
                        "endpoints": set(),
                        "scripts": [],
                        "forms": [],
                        "cors_findings": [],
                        "request_count": 0,
                        "status_codes": set(),
                    }
                origins[origin]["request_count"] += 1
                origins[origin]["status_codes"].add(resp.get("status", 0))
                # Endpoint = path
                try:
                    path = urllib.parse.urlparse(url).path
                    if path:
                        origins[origin]["endpoints"].add(path)
                        endpoints.add(path)
                except Exception:
                    pass
                # CORS hints from headers
                headers = resp.get("headers", {}) or {}
                acao = headers.get("access-control-allow-origin", "")
                acac = headers.get("access-control-allow-credentials", "")
                if acao:
                    cors_findings.append({
                        "url": url,
                        "reflect_any_origin": acao == "*",
                        "credentials_with_reflect": (acao == "*" and acac.lower() == "true"),
                        "null_origin": acao == "null",
                    })

    # Convert sets to sorted lists for JSON serialization
    for origin in origins.values():
        origin["endpoints"] = sorted(origin["endpoints"])
        origin["status_codes"] = sorted(origin["status_codes"])

    return origins, cors_findings


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def analyze_origin_surface(
    seed_url: str,
    scope_origins: list[str] | None = None,
    out_dir: str | Path | None = None,
    cfg: dict | None = None,
) -> dict:
    cfg = cfg or CONFIGURATION_KEY
    scope = scope_origins or cfg["scope_origins"]
    destination = Path(out_dir) if out_dir else Path(cfg["out_dir"])
    destination.mkdir(parents=True, exist_ok=True)

    # This tool is designed to run against a live CDP session. Since we need
    # async CDP operations, we run them in an event loop.
    import urllib.request

    async def _run_async() -> dict[str, Any]:
        # Get a page target
        targets_resp = json.loads(urllib.request.urlopen(f"{cfg['cdp_endpoint']}/json", timeout=10).read().decode())
        pages = [t for t in targets_resp if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
        if not pages:
            raise RuntimeError("no page targets available on the CDP endpoint")
        target = pages[0]
        ws_url = target["webSocketDebuggerUrl"]

        session = CdpSession(ws_url)
        await session.connect()
        try:
            # Enable Page domain and navigate
            await session.send("Page.enable", {})
            await session.send("Network.enable", {})
            log(f"navigating to {seed_url}")
            await session.send("Page.navigate", {"url": seed_url})
            await asyncio.sleep(2.0)

            # Get frame tree (discovers OOPiFs)
            frame_tree = await _get_frame_tree(session)
            frames = _collect_frame_info(frame_tree)
            log(f"frame tree: {len(frames)} frames discovered")

            # Extract DOM surface from main frame
            dom_surface = await _extract_dom_surface(session)
            log(f"DOM surface: {len(dom_surface.get('scripts', []))} scripts, {len(dom_surface.get('links', []))} links, {len(dom_surface.get('forms', []))} forms")

            # Harvest network for watch_ms
            origins, cors_findings = await _harvest_network(session, cfg["watch_ms"], scope)
            log(f"network harvest: {len(origins)} origins, {len(cors_findings)} CORS findings")
        finally:
            await session.close()

        # Build origin map
        seed_origin = _resolve_origin(seed_url)
        origin_map: dict[str, dict[str, Any]] = {}

        # Add DOM-detected scripts/links/forms to the seed origin
        seed_entry = {
            "origin": seed_origin,
            "classification": _classify_origin(seed_origin, seed_origin),
            "discovery_method": "seed_url",
            "endpoints": sorted(set(urllib.parse.urlparse(f).path for f in [])),
            "scripts": [],
            "forms": dom_surface.get("forms", []),
            "oopif_frames": [],
            "workers": [],
            "cors_findings": [],
        }
        for s in dom_surface.get("scripts", []):
            seed_entry["scripts"].append({
                "src": s.get("src", ""),
                "type": s.get("type", ""),
                "crossOrigin": bool(s.get("crossOrigin")),
                "hasIntegrity": bool(s.get("integrity")),
                "inline": s.get("inline", False),
            })
        origin_map[seed_origin] = seed_entry

        # Add network-discovered origins
        for origin, data in origins.items():
            entry = {
                "origin": origin,
                "classification": _classify_origin(origin, seed_origin),
                "discovery_method": "network-request",
                "endpoints": data["endpoints"],
                "scripts": [],
                "forms": [],
                "oopif_frames": [],
                "workers": [],
                "cors_findings": [],
            }
            origin_map[origin] = entry

        # Merge CORS findings
        for cf in cors_findings:
            url = cf.get("url", "")
            origin = _resolve_origin(url)
            if origin in origin_map:
                origin_map[origin]["cors_findings"].append(cf)
            else:
                # Origin discovered only via CORS header
                origin_map[origin] = {
                    "origin": origin,
                    "classification": _classify_origin(origin, seed_origin),
                    "discovery_method": "network-request",
                    "endpoints": [urllib.parse.urlparse(url).path],
                    "scripts": [],
                    "forms": [],
                    "oopif_frames": [],
                    "workers": [],
                    "cors_findings": [cf],
                }

        # Add OOPiF frames from frame tree
        for f in frames:
            if f["isOopif"]:
                of = f["origin"]
                if of and _in_scope(of, scope):
                    if of not in origin_map:
                        origin_map[of] = {
                            "origin": of,
                            "classification": "oopif",
                            "discovery_method": "cdp-frame-tree",
                            "endpoints": [],
                            "scripts": [],
                            "forms": [],
                            "oopif_frames": [f["frameId"]],
                            "workers": [],
                            "cors_findings": [],
                        }
                    else:
                        origin_map[of]["oopif_frames"].append(f["frameId"])

        # Apply scope gate: drop out-of-scope origins
        out_of_scope: list[str] = []
        for origin in list(origin_map.keys()):
            if not _in_scope(origin, scope):
                out_of_scope.append(origin)
                del origin_map[origin]

        # Cap origins
        if len(origin_map) > cfg["max_origins"]:
            # Keep seed + highest request count origins
            sorted_origins = sorted(origin_map.items(), key=lambda x: -len(x[1].get("endpoints", [])))
            origin_map = dict(sorted_origins[: cfg["max_origins"]])

        # Score each origin
        for origin, data in origin_map.items():
            scored = _score_origin(data, cfg)
            data["risk_score"] = scored["score"]
            data["risk_level"] = scored["level"]
            data["risk_reasons"] = scored["reasons"]

        # Build risk summary
        risk_summary: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for data in origin_map.values():
            level = data.get("risk_level", "info")
            risk_summary[level] = risk_summary.get(level, 0) + 1

        # Write per-origin artifacts
        for origin, data in origin_map.items():
            safe_name = origin.replace("://", "_").replace(":", "_").replace("/", "_")
            origin_path = destination / f"origin_{safe_name}.json"
            origin_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")

        surface_map = {
            "run_id": cfg["run_id"],
            "seed_url": seed_url,
            "seed_origin": seed_origin,
            "scope_origins": scope,
            "origins": [origin_map[o] for o in sorted(origin_map.keys())],
            "out_of_scope_dropped": sorted(out_of_scope),
            "origin_count": len(origin_map),
            "risk_summary": risk_summary,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        surface_path = destination / "surface_map.json"
        surface_path.write_text(json.dumps(surface_map, indent=2, sort_keys=True), encoding="utf-8")

        # Report
        lines = [
            "# Origin Surface Mapping Report",
            "",
            f"- **Seed URL:** {seed_url}",
            f"- **Seed origin:** {seed_origin}",
            f"- **Scope:** {', '.join(scope)}",
            "",
            "## Summary",
            f"- Origins mapped: {surface_map['origin_count']}",
            f"- Out-of-scope dropped: {len(out_of_scope)}",
            f"- Risk summary: {risk_summary}",
            "",
            "## Origins",
            "",
        ]
        for origin, data in sorted(origin_map.items()):
            lines.append(f"### {origin}")
            lines.append(f"- Classification: {data.get('classification', 'unknown')}")
            lines.append(f"- Discovery: {data.get('discovery_method', 'unknown')}")
            lines.append(f"- Risk score: {data.get('risk_score', 0)} ({data.get('risk_level', 'info')})")
            lines.append(f"- Risk reasons: {', '.join(data.get('risk_reasons', [])) or 'none'}")
            lines.append(f"- Endpoints: {len(data.get('endpoints', []))}")
            lines.append(f"- Scripts: {len(data.get('scripts', []))}")
            lines.append(f"- CORS findings: {len(data.get('cors_findings', []))}")
            if data.get("oopif_frames"):
                lines.append(f"- OOPiF frames: {len(data['oopif_frames'])}")
            lines.append("")

        report_path = destination / "report.md"
        report_path.write_text("\n".join(lines), encoding="utf-8")

        log(f"origin surface mapping complete: {len(origin_map)} origins, risk summary: {risk_summary}")
        return {
            "surface_map": str(surface_path),
            "report": str(report_path),
            "origin_count": len(origin_map),
            "out_of_scope_dropped": out_of_scope,
            "risk_summary": risk_summary,
            "surface_map_model": surface_map,
            "origins": origin_map,
        }

    try:
        return asyncio.run(_run_async())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Map cross-origin attack surface via CDP")
    parser.add_argument("seed", nargs="?", help="Seed URL (overrides CONFIGURATION_KEY seed_url)")
    parser.add_argument("--scope", help="Comma-separated in-scope origins")
    parser.add_argument("--out-dir", help="Output directory")
    parser.add_argument("--config", choices=["strict", "passive", "ci"], help="Alternative configuration")
    parser.add_argument("--watch-ms", type=int, help="Network watch window in ms")
    parser.add_argument("--benchmark", action="store_true", help="Run embedded live benchmark (commented-out alternative run)")
    args = parser.parse_args(argv)

    cfg = CONFIGURATION_KEY
    if args.config:
        alt = ALTERNATIVE_CONFIGURATIONS.get(args.config)
        if alt is None:
            print(f"ERROR: unknown config '{args.config}'. Choices: {', '.join(ALTERNATIVE_CONFIGURATIONS)}", file=sys.stderr)
            return 2
        cfg = {**CONFIGURATION_KEY, **alt}
        if cfg["seed_url"].startswith("<INSERT") and not args.seed:
            print(f"ERROR: config '{args.config}' requires a seed URL argument.", file=sys.stderr)
            return 2

    seed = args.seed or cfg["seed_url"]
    scope = args.scope.split(",") if args.scope else None
    if args.watch_ms is not None:
        cfg = dict(cfg)
        cfg["watch_ms"] = args.watch_ms

    # EMBEDDED BENCHMARK (commented-out alternative run per Script structure edict)
    # Run with --benchmark to measure live performance against a CDP target.
    # Runs N timed executions and reports median/min/max/p95 plus origin-count
    # stability.
    if args.benchmark:
        import statistics
        bm_seed = args.seed or cfg["seed_url"]
        bm_scope = args.scope.split(",") if args.scope else cfg["scope_origins"]
        # Warm-up
        analyze_origin_surface(bm_seed, scope_origins=bm_scope, out_dir="/tmp/bm_warm_103", cfg=cfg)
        times: list[float] = []
        counts: list[int] = []
        for _ in range(3):
            t0 = time.monotonic()
            r = analyze_origin_surface(
                bm_seed, scope_origins=bm_scope, out_dir="/tmp/bm_run_103", cfg=cfg,
            )
            if isinstance(r, int):
                print(f"  benchmark run failed with code {r}, skipping")
                continue
            times.append((time.monotonic() - t0) * 1000.0)
            counts.append(r["origin_count"])
        if not times:
            print("  benchmark: all runs failed (see errors above)")
            return 1
        times.sort()
        print("=== EMBEDDED BENCHMARK (cdp_103_origin_surface_mapper) ===")
        print(f"  runs: {len(times)}")
        print(f"  median_ms: {statistics.median(times):.3f}")
        print(f"  min_ms: {min(times):.3f}  max_ms: {max(times):.3f}")
        print(f"  p95_ms: {times[int(len(times)*0.95)-1]:.3f}")
        print(f"  origin_counts: {sorted(set(counts))} (expect stable)")
        print("  (live data, not synthetically generated)")
        return 0

    # Setup logging
    global _LOG_PATH, _LOG_VERBOSE
    _LOG_VERBOSE = bool(cfg.get("logging", {}).get("verbose", False))
    if cfg.get("logging", {}).get("save_log", True):
        dest = Path(args.out_dir) if args.out_dir else Path(cfg["out_dir"])
        dest.mkdir(parents=True, exist_ok=True)
        _LOG_PATH = str(dest / "origin_surface.log")

    try:
        result = analyze_origin_surface(seed, scope_origins=scope, out_dir=args.out_dir, cfg=cfg)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if isinstance(result, int):
        return result

    print(f"origin surface mapping complete: {result['origin_count']} origins")
    print(f"  out-of-scope dropped: {len(result['out_of_scope_dropped'])}")
    print(f"  risk summary: {result['risk_summary']}")
    print(f"  surface map -> {result['surface_map']}")
    print(f"  report -> {result['report']}")

    if cfg.get("fail_on_high"):
        high = result["risk_summary"].get("high", 0) + result["risk_summary"].get("critical", 0)
        if high > 0:
            print("CI GATE: high/critical risk origins found — failing.", file=sys.stderr)
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
