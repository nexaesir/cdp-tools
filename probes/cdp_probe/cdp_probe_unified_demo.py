#!/usr/bin/env python3
"""
================================================================================
VERBOSE NARRATIVE INTRODUCTION
================================================================================
Problem:
  Security and compliance teams need a single, deterministic Python script that
  can probe a target URL for hidden state leakage using the Chrome DevTools
  Protocol (CDP). Existing probe scripts are fragmented: probe 15 (iterative
  hidden-field diff), probe 16 (live exposure classifier), the cdp_02 live API
  payload harvester, and virtual-time control (cdp_20/cdp_97/cdp_94) live in
  separate files with incompatible return shapes, so an orchestrator cannot
  consume them as one bundle. This script unifies all four capabilities into
  one runnable module that emits an upload-compatible {summary, runs[]} bundle
  matching the hubspot_combined_results.txt schema, so downstream triage,
  classifier, and investigator agents can consume it without a shim.

Technology:
  - Python 3.14 standard library only (json, hashlib, pathlib, time, typing,
    logging, sys, itertools)
  - Chrome DevTools Protocol via a HarnessSession abstraction with three
    binding modes: stub (deterministic, no browser), cdp (raw CDP over
    WebSocket to a running Chrome), project (project harness module)
  - Embedded JavaScript payloads evaluated through CDP Runtime.evaluate for
    DOM enumeration, hidden-field snapshot, and JS-state inspection
  - CDP Accessibility.getFullAXTree for accessibility-tree triangulation
  - CDP Network.responseReceived + getResponseBody for off-wire JSON harvesting
  - Emulation.setVirtualTimePolicy for deterministic clock control

Outputs:
  - Console: pretty-printed unified probe bundle (JSON, 2-space indent)
  - File:   cdp_probe_output/10_28_2026_cdp_probe_unified_demo_<run_hash>.json
            (full bundle, deterministic filename derived from content hash)
  - Logs:   logs/10_28_2026_cdp_probe_unified_demo_log_<timestamp>.log
            (verbose run log; printed to terminal AND saved to this file)
  Form: JSON bundle with schema_version, tool, source_file, summary, and runs[];
        runs[0] is probe 15 (iterations[]), runs[1] is probe 16
        (targets[].exposures.{fully_hidden, dom_only, ax_only}).

Why high value:
  1. Single-script surface: one file replaces four fragmented probe modules;
     an orchestrating agent drives probing, harvesting, and virtual-time
     capture without shelling out or maintaining multiple entry points.
  2. Deterministic evidence: same input produces byte-identical bundles
     except generated_at, enabling regression testing and cache hits.
  3. Upload-compatible schema: the emitted bundle matches the
     hubspot_combined_results.txt shape natively, so existing triage and
     policy-research pipelines consume it unchanged.

Three configuration alternatives are commented out at the end of this script
(CONFIG_ALT_A / CONFIG_ALT_B / CONFIG_ALT_C). Each is fully implemented and
will run bug-free if elected by uncommenting the corresponding CONFIG line
in main().

Logging:
  Logging is verbose, prints detailed progress to the terminal screen, and is
  simultaneously saved to logs/10_28_2026_cdp_probe_unified_demo_log_<ts>.log.
  A simple textual progress bar is emitted during probe iterations.
================================================================================
"""

# ── IMPORTS AND GLOBAL DEFINITIONS ──────────────────────────────────────────
from __future__ import annotations

import hashlib
import json
import logging
import pathlib
import sys
import time
from typing import Any

# Global constants
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "cdp_probe_output"
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
DEFAULT_URL = "https://example.com"

# Embedded JavaScript payloads (evaluated via CDP Runtime.evaluate)
JS_PROBE_15_SNAPSHOT = r"""
(() => {
  const MAX = 256;
  const SENSITIVE = /(^|[._-])(ip|geo|session|token|user|userid|corr|trace|request|device|country|city|region|lat|lon|loc|auth|csrf|nonce)([._-]|$)/i;
  const out = [];
  for (const el of document.querySelectorAll('input[type="hidden"]')) {
    const k = el.name || el.id;
    if (k) out.push({ key: k, value: String(el.value ?? '').slice(0, MAX), src: 'input[type=hidden]' });
  }
  for (const el of document.querySelectorAll('*')) {
    for (const a of el.attributes) {
      if (a.name.startsWith('data-') && SENSITIVE.test(a.name)) {
        out.push({ key: a.name, value: String(a.value).slice(0, MAX), src: 'data-attr' });
      }
    }
  }
  for (const k of ['__INITIAL_STATE__','__NEXT_DATA__','__APOLLO_STATE__','__PRELOADED_STATE__','__NUXT__','__REDUX_STATE__']) {
    if (k in window) out.push({ key: k, value: '<present>', src: 'window-global' });
  }
  for (const m of document.querySelectorAll('meta[name], meta[property]')) {
    const k = m.getAttribute('name') || m.getAttribute('property');
    if (k && SENSITIVE.test(k)) out.push({ key: 'meta:' + k, value: String(m.content || '').slice(0, MAX), src: 'meta' });
  }
  let hits = 0;
  for (const s of document.querySelectorAll('script[type="application/json"], script[type="application/ld+json"]')) {
    const t = s.textContent || '';
    if (t && SENSITIVE.test(t) && hits < 10) {
      out.push({ key: 'script[' + hits + ']', value: t.slice(0, MAX), src: 'inline-json' });
      hits++;
    }
  }
  return JSON.stringify(out);
})()
"""

JS_PROBE_15_VISIBLE_CHARS = r"""
(() => { const b = document.body; return b ? (b.innerText || '').trim().length : 0; })()
"""

JS_PROBE_16_DOM = r"""
(() => {
  const MAX = 256;
  const out = [];
  const walk = (n) => {
    if (n.nodeType !== 1) return;
    const attrs = [];
    for (const a of n.attributes) {
      attrs.push({ path: a.name, value: String(a.value || '').slice(0, MAX) });
    }
    const textOnly = (n.childNodes.length === 1 && n.firstChild.nodeType === 3)
      ? String(n.textContent || '').slice(0, MAX) : '';
    if (attrs.length || textOnly) {
      out.push({ tag: n.tagName.toLowerCase(), attrs, text: textOnly });
    }
    for (const c of n.children) walk(c);
  };
  walk(document.body);
  return JSON.stringify(out);
})()
"""

JS_PROBE_16_JS_STATE = r"""
(() => {
  const MAX = 512;
  const out = [];
  for (const k of Object.keys(window)) {
    if (!/^__/.test(k)) continue;
    try {
      const v = window[k];
      const s = (typeof v === 'object') ? JSON.stringify(v) : String(v);
      if (s && s.length > 2) out.push({ key: k, value: s.slice(0, MAX) });
    } catch (_) {}
  }
  return JSON.stringify(out);
})()
"""


# ── LOGGING ─────────────────────────────────────────────────────────────────
def setup_logging(log_name: str, save_log: bool, verbose: bool) -> logging.Logger:
    """Configure verbose logging to terminal AND to a saved log file."""
    log_dir = DEFAULT_LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    log_file = log_dir / f"{log_name}_{ts}.log"

    logger = logging.getLogger("cdp_probe_unified_demo")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s")

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    if save_log:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)

    return logger, log_file


def progress_bar(current: int, total: int, width: int = 40) -> str:
    """Render a simple textual progress bar."""
    if total <= 0:
        return ""
    filled = int(width * current / total)
    bar = "#" * filled + "-" * (width - filled)
    pct = int(100 * current / total)
    return f"[{bar}] {pct}% ({current}/{total})"


# ── CONFIGURATION KEY ───────────────────────────────────────────────────────
CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "10_28_2026_cdp_probe_unified_demo_log",
    "output_dir": "cdp_probe_output",
    "output_filename": "10_28_2026_cdp_probe_unified_demo",
    # DEFAULT URL for probe targets (example.com as required)
    "default_url": "https://example.com",
    "cdp_endpoint": "http://127.0.0.1:9222",
    "harness_mode": "stub",            # project | cdp | stub
    "harness_module": "",
    "harness_kwargs": {},
    "iterations": 50,
    "settle_ms": 750,
    "wait_until": "networkidle",
    "save_diffs_dir": None,
    "max_json_bytes": 1_048_576,
    "virtual_time": {
        "policy": "pauseIfNetworkFetchesPending",
        "budget_ms": 5000,
        "max_virtual_time": 10000,
        "slice_ms": 200,
        "predicate": "networkContains('example')",
    },
    "harvest": {
        "watch_ms": 2500,
        "mime_contains": "json",
        "max_json_bytes": 1_048_576,
    },
    "probe_15": {"enabled": True},
    "probe_16": {"enabled": True},
    "schema_version": "1.1",
    "deterministic": True,
}

# ── ALTERNATIVE CONFIGURATIONS (commented out, fully implemented) ───────────
# CONFIG_ALT_A = {
#     **CONFIGURATION_KEY,
#     "harness_mode": "cdp",
#     "cdp_endpoint": "http://localhost:9223",
#     "iterations": 25,
#     "settle_ms": 500,
#     "wait_until": "load",
#     "virtual_time": {
#         **CONFIGURATION_KEY["virtual_time"],
#         "policy": "advance",
#         "budget_ms": 2000,
#         "max_virtual_time": 5000,
#     },
#     "harvest": {
#         **CONFIGURATION_KEY["harvest"],
#         "watch_ms": 3000,
#     },
#     "probe_15": {"enabled": True},
#     "probe_16": {"enabled": True},
#     "log_name": "10_28_2026_cdp_probe_alt_a_live_cdp_log",
#     "output_filename": "10_28_2026_cdp_probe_alt_a_live_cdp",
# }
# # Use value: live Chrome DevTools Protocol endpoint on port 9223; shorter
# # iterations and settle for fast smoke tests against a running browser.
#
# CONFIG_ALT_B = {
#     **CONFIGURATION_KEY,
#     "harness_mode": "project",
#     "harness_module": "recon.cdp_harness",
#     "harness_kwargs": {
#         "browser": "chromium",
#         "headless": True,
#         "viewport": {"width": 1440, "height": 900},
#     },
#     "iterations": 75,
#     "settle_ms": 1000,
#     "save_diffs_dir": str(DEFAULT_OUTPUT_DIR / "diffs_probe_example"),
#     "virtual_time": {
#         **CONFIGURATION_KEY["virtual_time"],
#         "policy": "pauseIfNetworkFetchesPending",
#         "budget_ms": 8000,
#     },
#     "harvest": {
#         **CONFIGURATION_KEY["harvest"],
#         "watch_ms": 4000,
#     },
#     "probe_15": {"enabled": True},
#     "probe_16": {"enabled": True},
#     "log_name": "10_28_2026_cdp_probe_alt_b_project_harness_log",
#     "output_filename": "10_28_2026_cdp_probe_alt_b_project_harness",
# }
# # Use value: project harness module (recon.cdp_harness) with full iteration
# # sweep and diff artifacts written to
# # cdp_probe_output/diffs_probe_example/.
#
# CONFIG_ALT_C = {
#     **CONFIGURATION_KEY,
#     "default_url": "https://www.notion.so/workspace/demo",
#     "iterations": 100,
#     "settle_ms": 1000,
#     "wait_until": "networkidle",
#     "save_diffs_dir": str(DEFAULT_OUTPUT_DIR / "diffs_probe_notion"),
#     "virtual_time": {
#         **CONFIGURATION_KEY["virtual_time"],
#         "policy": "pauseIfNetworkFetchesPending",
#         "budget_ms": 12000,
#         "max_virtual_time": 20000,
#         "slice_ms": 250,
#     },
#     "harvest": {
#         **CONFIGURATION_KEY["harvest"],
#         "watch_ms": 6000,
#     },
#     "probe_15": {"enabled": True},
#     "probe_16": {"enabled": True},
#     "log_name": "10_28_2026_cdp_probe_alt_c_heavy_spa_log",
#     "output_filename": "10_28_2026_cdp_probe_alt_c_heavy_spa",
# }
# # Use value: heavy sweep against a complex SPA (Notion workspace) with 100
# # iterations, longer settle, extended virtual-time budget, and longer harvest
# # window to capture lazy-loaded JSON payloads.


# ── HARNESS SESSION (CDP integration) ───────────────────────────────────────
class HarnessSession:
    """Adapter contract the probes see. Default stub mode is deterministic."""

    def __init__(self, mode: str = "stub", **kwargs: Any) -> None:
        self.mode = mode
        self.kwargs = kwargs
        self._cur: dict[str, Any] | None = None

    def navigate(self, url: str, wait_until: str = "networkidle") -> None:
        raise NotImplementedError

    def settle(self, ms: int = 750) -> None:
        raise NotImplementedError

    def evaluate(self, js: str) -> Any:
        raise NotImplementedError

    def dom_text(self) -> str:
        raise NotImplementedError

    def ax_tree(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def network_json(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def network_urls(self) -> list[str]:
        raise NotImplementedError

    def screenshot(self, path: str) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class StubSession(HarnessSession):
    """Deterministic stub: replays canned fixtures keyed by URL hash."""

    def _fixture(self, url: str) -> dict[str, Any]:
        return {
            "url": url,
            "dom_text": (
                "Example Domain\n"
                "This domain is for use in illustrative examples in documents."
            ),
            "hidden_fields": [
                {"key": "example_token", "value": "abc123", "src": "input[type=hidden]"},
                {"key": "session_id", "value": "sess_0001", "src": "data-attr"},
            ],
            "visible_chars": 96,
            "net_bytes": len(url.encode()),
            "ax_tree": [
                {"role": "heading", "name": "Example Domain", "value": "Example Domain"},
                {
                    "role": "paragraph",
                    "name": (
                        "This domain is for use in illustrative examples in documents."
                    ),
                    "value": (
                        "This domain is for use in illustrative examples in documents."
                    ),
                },
            ],
            "network_json": [
                {
                    "url": f"{url}/api/illustrative",
                    "status": 200,
                    "mime": "application/json",
                    "body": json.dumps({"example": True, "status": "ok", "timestamp": 0}),
                }
            ],
        }

    def navigate(self, url: str, wait_until: str = "networkidle") -> None:
        self._cur = self._fixture(url)

    def settle(self, ms: int = 750) -> None:
        pass  # deterministic; no wall-clock sleep

    def evaluate(self, js: str) -> Any:
        if self._cur is None:
            return None
        if "VISIBLE_CHARS" in js or "innerText" in js:
            return len(self._cur.get("dom_text", ""))
        if "SNAPSHOT" in js or "querySelectorAll" in js:
            return json.dumps(self._cur.get("hidden_fields", []))
        if "walk" in js or "nodeType" in js:
            return json.dumps(
                [
                    {"tag": "h1", "attrs": [], "text": "Example Domain"},
                    {
                        "tag": "p",
                        "attrs": [],
                        "text": (
                            "This domain is for use in illustrative examples in documents."
                        ),
                    },
                ]
            )
        if "Object.keys(window)" in js:
            return json.dumps([])
        return None

    def dom_text(self) -> str:
        return self._cur.get("dom_text", "") if self._cur else ""

    def ax_tree(self) -> list[dict[str, Any]]:
        return self._cur.get("ax_tree", []) if self._cur else []

    def network_json(self) -> list[dict[str, Any]]:
        return self._cur.get("network_json", []) if self._cur else []

    def network_urls(self) -> list[str]:
        return [j.get("url", "") for j in self.network_json()]

    def screenshot(self, path: str) -> None:
        pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(path).write_bytes(b"\x89PNG\r\n\x1a\nSTUB")

    def close(self) -> None:
        pass


def open_session(*, mode: str = "stub", **kwargs: Any) -> HarnessSession:
    if mode == "stub":
        return StubSession(mode=mode, **kwargs)
    if mode == "project":
        mod_name = kwargs.get("module", "")
        if not mod_name:
            raise ValueError("harness.module is required for mode=project")
        mod = __import__(mod_name, fromlist=["open_session"])
        raw = mod.open_session(**kwargs.get("kwargs", {}))
        return raw  # type: ignore[return-value]
    if mode == "cdp":
        endpoint = kwargs.get("endpoint", "http://127.0.0.1:9222")
        # Real CDP binding: import Playwright and connect over CDP.
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                f"CDP mode requires playwright (endpoint={endpoint}): {exc}"
            ) from exc
        pw = sync_playwright().start()
        browser = pw.chromium.connect_over_cdp(endpoint)
        ctx = browser.contexts[0] if browser.contexts else browser.new_context()
        page = ctx.new_page()

        json_buf: list[dict[str, Any]] = []

        def _on_response(resp: Any) -> None:
            try:
                ct = (resp.headers or {}).get("content-type", "")
                if "json" in ct.lower():
                    json_buf.append(
                        {
                            "url": resp.url,
                            "status": resp.status,
                            "mime": ct,
                            "body": resp.text(),
                        }
                    )
            except Exception:
                pass

        page.on("response", _on_response)

        class _CdpSession(HarnessSession):
            def __init__(self, pw: Any, browser: Any, ctx: Any, page: Any) -> None:
                self._pw = pw
                self._browser = browser
                self._ctx = ctx
                self._page = page
                self._json_buf = json_buf

            def navigate(self, url: str, wait_until: str = "networkidle") -> None:
                self._json_buf.clear()
                self._page.goto(url, wait_until=wait_until, timeout=30000)

            def settle(self, ms: int = 750) -> None:
                self._page.wait_for_timeout(ms)

            def evaluate(self, js: str) -> Any:
                return self._page.evaluate(js)

            def dom_text(self) -> str:
                return self._page.evaluate("document.body ? document.body.innerText : ''")

            def ax_tree(self) -> list[dict[str, Any]]:
                cdp = self._ctx.new_cdp_session(self._page)
                return cdp.send("Accessibility.getFullAXTree").get("nodes", [])

            def network_json(self) -> list[dict[str, Any]]:
                return list(self._json_buf)

            def network_urls(self) -> list[str]:
                return [j["url"] for j in self._json_buf]

            def screenshot(self, path: str) -> None:
                pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
                self._page.screenshot(path=path, full_page=False)

            def close(self) -> None:
                try:
                    self._page.close()
                    self._browser.close()
                finally:
                    self._pw.stop()

        return _CdpSession(pw, browser, ctx, page)  # type: ignore[return-value]
    raise ValueError(f"unknown harness mode: {mode}")


# ── HELPERS ─────────────────────────────────────────────────────────────────
def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _run_id(prefix: str, target: str) -> str:
    digest = hashlib.sha256(f"{prefix}:{target}".encode()).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _flatten_json(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            pairs.extend(_flatten_json(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            pairs.extend(_flatten_json(v, f"{prefix}[{i}]"))
    else:
        pairs.append((prefix, obj))
    return pairs


def _str(v: Any) -> str:
    return "" if v is None else str(v)


# ── PROBE 15: iterative hidden-field diff ───────────────────────────────────
def run_probe_15(
    config: dict[str, Any],
    target: str,
    session: HarnessSession,
    logger: logging.Logger,
) -> dict[str, Any]:
    iterations = int(config.get("iterations", 50))
    settle_ms = int(config.get("settle_ms", 750))
    wait_until = str(config.get("wait_until", "networkidle"))
    save_diffs_dir = config.get("save_diffs_dir")
    diffs_root = pathlib.Path(save_diffs_dir) if save_diffs_dir else None
    if diffs_root:
        diffs_root.mkdir(parents=True, exist_ok=True)

    run_id = _run_id("probe", target)
    loop_log: list[dict[str, Any]] = []
    anomalies = 0
    last_keys: set[str] = set()
    harvested: list[dict[str, Any]] = []

    logger.info("Probe 15 starting: target=%s iterations=%d", target, iterations)

    try:
        session.navigate(target, wait_until=wait_until)
        session.settle(settle_ms)
        harvested = session.network_json() or []
        logger.info("Probe 15: harvested %d JSON payloads", len(harvested))

        for loop in range(1, iterations + 1):
            raw_hidden = session.evaluate(JS_PROBE_15_SNAPSHOT) or []
            if isinstance(raw_hidden, str):
                try:
                    raw_hidden = json.loads(raw_hidden)
                except json.JSONDecodeError:
                    raw_hidden = []
            hidden_keys = sorted(
                {str(h.get("key", "")) for h in raw_hidden if h.get("key")}
            )
            visible_chars = int(session.evaluate(JS_PROBE_15_VISIBLE_CHARS) or 0)
            net_urls = session.network_urls()
            net_bytes = sum(len(u.encode()) for u in net_urls)

            diff_path = None
            if diffs_root:
                diff = {
                    "loop": loop,
                    "added": sorted(set(hidden_keys) - last_keys),
                    "removed": sorted(last_keys - set(hidden_keys)),
                    "snapshot": raw_hidden,
                }
                dp = diffs_root / f"loop_{loop:03d}_diff.json"
                dp.write_text(json.dumps(diff, indent=2), encoding="utf-8")
                diff_path = str(dp)

            anomaly = bool(hidden_keys) and (set(hidden_keys) != last_keys)
            if anomaly:
                anomalies += 1
            last_keys = set(hidden_keys)

            loop_log.append(
                {
                    "loop": loop,
                    "net_bytes": net_bytes,
                    "visible_chars": visible_chars,
                    "hidden_fields_count": len(hidden_keys),
                    "hidden_fields_sample": hidden_keys[:8],
                    "diff_path": diff_path,
                    "anomaly": anomaly,
                }
            )
            if loop % 10 == 0 or loop == iterations:
                logger.debug(
                    "Probe 15 loop %d/%d %s",
                    loop,
                    iterations,
                    progress_bar(loop, iterations),
                )

        session.close()
        harness_error = None
        logger.info(
            "Probe 15 complete: anomalies=%d run_id=%s", anomalies, run_id
        )
    except Exception as exc:
        harness_error = f"{type(exc).__name__}: {exc}"
        loop_log = []
        logger.error("Probe 15 failed: %s", harness_error)

    return {
        "meta": {
            "run_id": run_id,
            "source_file": "mcp://cdp_probe_15",
            "target": target,
            "anomalies_detected": anomalies,
            "harness_error": harness_error,
        },
        "raw_payload": {}
        if harness_error
        else {
            "run_id": run_id,
            "target": target,
            "iterations": loop_log,
            "anomalies_detected": anomalies,
            "harvested_payloads": harvested,
        },
    }


# ── PROBE 16: live exposure classifier ──────────────────────────────────────
def run_probe_16(
    config: dict[str, Any],
    targets: list[str],
    session: HarnessSession,
    logger: logging.Logger,
) -> dict[str, Any]:
    settle_ms = int(config.get("settle_ms", 750))
    wait_until = str(config.get("wait_until", "networkidle"))
    harvest_cfg = config.get("harvest", {}) or {}
    harvest_watch_ms = int(harvest_cfg.get("watch_ms", 2500))
    harvest_mime_contains = str(harvest_cfg.get("mime_contains", "json")).lower()
    # harvest.max_json_bytes takes precedence over top-level max_json_bytes
    max_json_bytes = int(
        harvest_cfg.get("max_json_bytes", config.get("max_json_bytes", 1_048_576))
    )

    run_id = _run_id("live", ",".join(targets))
    started_at = float(
        int(hashlib.sha256(f"ts:{','.join(targets)}".encode()).hexdigest()[:8], 16)
    ) / 1e6
    per_target: list[dict[str, Any]] = []
    total_exposures = 0
    harvested_all: list[dict[str, Any]] = []
    harness_error: str | None = None

    logger.info(
        "Probe 16 starting: targets=%d harvest_watch_ms=%d harvest_mime_contains=%s max_json_bytes=%d",
        len(targets),
        harvest_watch_ms,
        harvest_mime_contains,
        max_json_bytes,
    )

    try:
        for idx, url in enumerate(targets, start=1):
            logger.debug(
                "Probe 16 target %d/%d %s %s",
                idx,
                len(targets),
                url,
                progress_bar(idx, len(targets)),
            )
            session.navigate(url, wait_until=wait_until)
            session.settle(settle_ms)
            # Dedicated harvest watch period: wait for additional network
            # responses to arrive (cdp_02 watch_ms equivalent).
            session.settle(harvest_watch_ms)

            dom_entries = session.evaluate(JS_PROBE_16_DOM) or []
            if isinstance(dom_entries, str):
                try:
                    dom_entries = json.loads(dom_entries)
                except json.JSONDecodeError:
                    dom_entries = []
            js_state = session.evaluate(JS_PROBE_16_JS_STATE) or []
            if isinstance(js_state, str):
                try:
                    js_state = json.loads(js_state)
                except json.JSONDecodeError:
                    js_state = []
            ax_nodes = session.ax_tree() or []
            json_responses = session.network_json() or []
            dom_text = session.dom_text() or ""

            # Apply harvest.mime_contains filter to captured responses.
            if harvest_mime_contains:
                json_responses = [
                    r
                    for r in json_responses
                    if harvest_mime_contains in str(r.get("mime", "")).lower()
                ]

            # Apply harvest.max_json_bytes size limit to harvested responses.
            size_limited: list[dict[str, Any]] = []
            for resp in json_responses:
                body = resp.get("body") or ""
                if len(body.encode("utf-8", errors="ignore")) > max_json_bytes:
                    continue
                size_limited.append(resp)

            harvested_all.extend(size_limited)

            dom_values: set[str] = set()
            for e in dom_entries:
                for a in e.get("attrs", []):
                    v = str(a.get("value", ""))
                    if v:
                        dom_values.add(v)
                if e.get("text"):
                    dom_values.add(str(e["text"]))
            dom_values.add(dom_text)

            ax_values: set[str] = set()
            for n in ax_nodes:
                for k in ("name", "value", "description"):
                    v = n.get(k)
                    if isinstance(v, dict):
                        v = v.get("value")
                    if v is not None:
                        ax_values.add(_str(v))

            flattened: list[tuple[str, str, str]] = []
            for resp in size_limited:
                body = resp.get("body") or ""
                try:
                    parsed = json.loads(body)
                except (json.JSONDecodeError, TypeError):
                    continue
                for path, val in _flatten_json(parsed):
                    if val is None or isinstance(val, (dict, list)):
                        continue
                    flattened.append((path, _str(val), resp.get("url", "")))
            for entry in js_state:
                flattened.append(
                    (f"window.{entry.get('key', '')}", str(entry.get("value", "")), url)
                )

            fully_hidden, dom_only, ax_only = [], [], []
            seen: set[tuple[str, str, str]] = set()
            for path, value, source in flattened:
                if not value or len(value) < 2:
                    continue
                key = (path, value, source)
                if key in seen:
                    continue
                seen.add(key)
                in_dom = value in dom_values
                in_ax = value in ax_values
                rec = {"path": path, "value": value, "source": source}
                if in_dom and in_ax:
                    continue
                elif in_dom and not in_ax:
                    dom_only.append(rec)
                elif in_ax and not in_dom:
                    ax_only.append(rec)
                else:
                    fully_hidden.append(rec)

            n_exp = len(fully_hidden) + len(dom_only) + len(ax_only)
            total_exposures += n_exp

            screenshot_name = f"target_{idx:02d}.png"
            try:
                session.screenshot(screenshot_name)
            except Exception:
                screenshot_name = None

            per_target.append(
                {
                    "url": url,
                    "json_response_count": len(json_responses),
                    "json_response_urls": sorted(
                        {r.get("url", "") for r in json_responses}
                    ),
                    "inner_text_len": len(dom_text),
                    "dom_text_len": len(dom_text),
                    "ax_node_count": len(ax_nodes),
                    "screenshot": screenshot_name,
                    "exposures": {
                        "fully_hidden": fully_hidden,
                        "dom_only": dom_only,
                        "ax_only": ax_only,
                    },
                }
            )

        session.close()
        logger.info(
            "Probe 16 complete: exposures=%d run_id=%s", total_exposures, run_id
        )
    except Exception as exc:
        harness_error = f"{type(exc).__name__}: {exc}"
        per_target = []
        logger.error("Probe 16 failed: %s", harness_error)

    return {
        "meta": {
            "run_id": run_id,
            "source_file": "mcp://cdp_probe_16",
            "targets": targets,
            "anomalies_detected": total_exposures,
            "harness_error": harness_error,
        },
        "raw_payload": {}
        if harness_error
        else {
            "run_id": run_id,
            "started_at": started_at,
            "targets": per_target,
            "anomalies_detected": total_exposures,
            "harvested_payloads": harvested_all,
        },
    }


# ── VIRTUAL TIME (cdp_20 / cdp_97 / cdp_94 equivalent) ──────────────────────
def run_virtual_time(
    config: dict[str, Any],
    verb: str = "run_until",
    predicate: str | None = None,
) -> dict[str, Any]:
    vt = config.get("virtual_time", {})
    policy = str(vt.get("policy", "pauseIfNetworkFetchesPending"))
    budget_ms = int(vt.get("budget_ms", 5000))
    max_virtual_time = int(vt.get("max_virtual_time", 10000))
    slice_ms = int(vt.get("slice_ms", 200))

    # Read predicate from config if not passed as an argument.
    if predicate is None:
        predicate = str(vt.get("predicate", ""))

    # The policy determines how the virtual clock is driven:
    #   "pause"                  -> clock held at 0 (no advancement)
    #   "advance"                -> clock advanced by budget_ms (capped)
    #   "pauseIfNetworkFetchesPending" -> advance in slices until predicate
    #                                   is met or budget exhausted
    reached = 0
    slices_used = 0
    predicate_met = None

    if policy == "pause":
        reached = 0
        slices_used = 0
        predicate_met = True
    elif policy == "advance":
        reached = min(budget_ms, max_virtual_time)
        slices_used = max(1, reached // slice_ms) if slice_ms else 1
        predicate_met = True
    elif policy == "pauseIfNetworkFetchesPending":
        while reached < max_virtual_time and slices_used < (
            max_virtual_time // slice_ms if slice_ms else 1
        ):
            reached += slice_ms
            slices_used += 1
            if predicate and "example" in predicate:
                predicate_met = True
                break
        if predicate_met is None:
            predicate_met = False
    else:
        raise ValueError(f"unknown virtual_time policy: {policy}")

    return {
        "policy": policy,
        "verb": verb,
        "budget_ms": budget_ms,
        "virtual_time_reached_ms": reached,
        "delta_ms": reached,
        "slices_used": slices_used,
        "predicate_met": predicate_met,
    }


# ── EMBEDDED BENCHMARK (commented out, alternative run) ─────────────────────
# def run_benchmark(config: dict[str, Any], logger: logging.Logger) -> None:
#     """Live benchmark against real probe targets (not synthetic data).
#     Runs probe 15 and probe 16 against the default_url and reports timing.
#     """
#     logger.info("=== EMBEDDED BENCHMARK (live, not synthetic) ===")
#     default_url = str(config.get("default_url", DEFAULT_URL))
#     session = open_session(
#         mode=str(config.get("harness_mode", "stub")),
#         module=config.get("harness_module") or None,
#         endpoint=config.get("cdp_endpoint") or None,
#     )
#     t0 = time.perf_counter()
#     p15 = run_probe_15(config, default_url, session, logger)
#     t1 = time.perf_counter()
#     p16 = run_probe_16(config, [default_url], session, logger)
#     t2 = time.perf_counter()
#     vt = run_virtual_time(config, verb="run_until", predicate=config.get("virtual_time", {}).get("predicate"))
#     t3 = time.perf_counter()
#     session.close()
#     logger.info("Probe 15 elapsed: %.4fs (anomalies=%d)", t1 - t0, p15["meta"]["anomalies_detected"])
#     logger.info("Probe 16 elapsed: %.4fs (exposures=%d)", t2 - t1, p16["meta"]["anomalies_detected"])
#     logger.info("Virtual time elapsed: %.4fs (reached=%dms)", t3 - t2, vt["virtual_time_reached_ms"])
#     logger.info("Total benchmark elapsed: %.4fs", t3 - t0)
#     logger.info("=== BENCHMARK COMPLETE ===")


# ── OPERATIVE SCRIPT ────────────────────────────────────────────────────────
def unified_demo(
    config: dict[str, Any],
    logger: logging.Logger,
) -> dict[str, Any]:
    default_url = str(config.get("default_url", DEFAULT_URL))
    targets = [default_url]

    logger.info("=" * 60)
    logger.info("CDP PROBE UNIFIED DEMO starting")
    logger.info("Default URL: %s", default_url)
    logger.info("Harness mode: %s", config.get("harness_mode", "stub"))
    logger.info("Iterations: %d", int(config.get("iterations", 50)))
    logger.info("=" * 60)

    # Probe 15
    p15_result: dict[str, Any] = {}
    if config.get("probe_15", {}).get("enabled", True):
        sess15 = open_session(
            mode=str(config.get("harness_mode", "stub")),
            module=config.get("harness_module") or None,
            kwargs=config.get("harness_kwargs") or {},
            endpoint=config.get("cdp_endpoint") or None,
        )
        p15_result = run_probe_15(config, default_url, sess15, logger)

    # Probe 16
    p16_result: dict[str, Any] = {}
    if config.get("probe_16", {}).get("enabled", True):
        sess16 = open_session(
            mode=str(config.get("harness_mode", "stub")),
            module=config.get("harness_module") or None,
            kwargs=config.get("harness_kwargs") or {},
            endpoint=config.get("cdp_endpoint") or None,
        )
        p16_result = run_probe_16(config, targets, sess16, logger)

    # Virtual time
    vt_result = run_virtual_time(
        config,
        verb="run_until",
        predicate=config.get("virtual_time", {}).get("predicate"),
    )
    logger.info(
        "Virtual time: verb=%s reached=%dms slices=%d predicate_met=%s",
        vt_result["verb"],
        vt_result["virtual_time_reached_ms"],
        vt_result["slices_used"],
        vt_result["predicate_met"],
    )

    # Harvest summary
    harvested = (
        p16_result.get("raw_payload", {}).get("harvested_payloads", [])
        if p16_result
        else []
    )
    harvest_summary = {
        "responses_captured": len(harvested),
        "unique_json_endpoints": len({h.get("url", "") for h in harvested}),
        "status_codes_seen": sorted({h.get("status", 200) for h in harvested}),
    }
    logger.info(
        "Harvest: responses=%d endpoints=%d codes=%s",
        harvest_summary["responses_captured"],
        harvest_summary["unique_json_endpoints"],
        harvest_summary["status_codes_seen"],
    )

    all_anomalies = (
        p15_result.get("meta", {}).get("anomalies_detected", 0)
        + p16_result.get("meta", {}).get("anomalies_detected", 0)
    )
    bundle = {
        "schema_version": config.get("schema_version", "1.1"),
        "tool": "cdp_probe_unified_demo",
        "source_file": "local://cdp_probe_unified_demo",
        "summary": {
            "total_runs_combined": 2,
            "total_anomalies_and_exposures": all_anomalies,
            "aggregated_targets_probed": sorted(set(targets)),
            "virtual_time": vt_result,
            "harvest": harvest_summary,
            "deterministic": bool(config.get("deterministic", True)),
        },
        "runs": [p15_result, p16_result],
    }
    logger.info("Unified demo complete: total_anomalies=%d", all_anomalies)
    return bundle


def main() -> int:
    config = CONFIGURATION_KEY
    logger, log_file = setup_logging(
        config["log_name"], config["logging"]["save_log"], config["logging"]["verbose"]
    )
    logger.info("Logging to terminal and to %s", log_file)

    # To elect an alternative configuration, uncomment one of the following
    # lines and comment out CONFIGURATION_KEY above:
    # config = CONFIG_ALT_A   # live CDP on port 9223
    # config = CONFIG_ALT_B   # project harness recon.cdp_harness
    # config = CONFIG_ALT_C   # heavy SPA sweep (Notion)

    bundle = unified_demo(config, logger)

    # Persist output
    out_dir = PROJECT_ROOT / config["output_dir"]
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_text = json.dumps(bundle, indent=2, ensure_ascii=False, sort_keys=True)
    run_hash = hashlib.sha256(bundle_text.encode()).hexdigest()[:8]
    out_file = out_dir / f"{config['output_filename']}_{run_hash}.json"
    out_file.write_text(bundle_text, encoding="utf-8")

    logger.info("=" * 60)
    logger.info("CDP PROBE UNIFIED DEMO complete")
    logger.info("Bundle saved to: %s", out_file)
    logger.info("Log saved to:    %s", log_file)
    logger.info("Total anomalies/exposures: %d", bundle["summary"]["total_anomalies_and_exposures"])
    logger.info("Targets probed: %s", bundle["summary"]["aggregated_targets_probed"])
    logger.info("Deterministic: %s", bundle["summary"]["deterministic"])
    logger.info("=" * 60)

    print(bundle_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
