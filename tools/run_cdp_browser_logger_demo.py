# run_cdp_browser_logger_demo.py — deterministic live demo of cdp_browser_logger
#
# 1. VERBOSE NARRATIVE INTRODUCTION
#
# Demonstrates cdp_browser_logger end-to-end against the already-running Chrome
# CDP endpoint on http://127.0.0.1:9230:
#   1. Start the logger (CDP listener + live HTTP endpoint on port 9231).
#   2. Record a URL visit (manual) and a cdp_tool invocation (name/args/result).
#   3. Query the live HTTP endpoint (/health, /urls, /tools, /log).
#   4. Stop the logger and report the JSONL + snapshot paths.
#
# Every step is measured; nothing is self-certified. The demo writes JSONL to
# cdp_browser_logger_outputs/runs/<run_id>/ and leaves the log queryable via
# the live endpoint until stopped. Intended to be run while Chrome answers on
# port 9230; the CDP listener auto-captures navigation events and the HTTP
# endpoint surfaces them live.

from __future__ import annotations

import json
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cdp_browser_logger import CdpBrowserLogger, CONFIGURATION_KEY  # noqa: E402


def http_get_json(url: str, timeout: float = 5.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    config = dict(CONFIGURATION_KEY)
    config["cdp_endpoint"] = "http://127.0.0.1:9230"
    config["log_port"] = 9231
    config["run_id"] = f"demo_{int(time.time())}"
    config["logging"]["verbose"] = True
    config["logging"]["save_log"] = True

    logger = CdpBrowserLogger(config)
    logger.start()
    print(f"[demo] logger started, run_id={logger.run_id}")

    # 1. Manual URL visit record (as if the browser just navigated here).
    logger.record_url_visit("https://example.com", cdp_type="demo_navigation")

    # 2. Log a cdp_tool invocation: name, arguments, result, ok/error.
    logger.log_tool_invocation(
        tool_name="cdp_navigate_survey",
        args={"url": "https://example.com", "timeout_ms": 30000},
        result={"readyState": "complete", "title": "Example Domain"},
        ok=True,
        agent_role="seo_specialist",
        server="marketing_cdp",
        duration_ms=2313.0,
    )

    # 3. A failing invocation to exercise the error path.
    logger.log_tool_invocation(
        tool_name="cdp_extract_cookies",
        args={"format": "json"},
        result=None,
        ok=False,
        error="ConnectionRefusedError: browser CDP socket closed",
        agent_role="privacy_specialist",
        server="marketing_cdp",
    )

    # 4. Query the live HTTP endpoint while the logger runs.
    base = f"http://127.0.0.1:{config['log_port']}"
    health = http_get_json(f"{base}/health")
    urls = http_get_json(f"{base}/urls")
    tools = http_get_json(f"{base}/tools")
    print("[demo] /health:", json.dumps(health, indent=2)[:900])
    print("[demo] /urls :", json.dumps(urls, indent=2)[:900])
    print("[demo] /tools:", json.dumps(tools, indent=2)[:900])

    logger.stop()
    print(f"[demo] JSONL: {logger.jsonl_path}")
    print(f"[demo] snapshot: {logger.snapshot_path}")
    print(f"[demo] entries={health.get('entry_count')} "
          f"urls={len(urls.get('urls', []))} tools={sum(v['count'] for v in tools.get('tools', {}).values())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
