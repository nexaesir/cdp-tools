#!/usr/bin/env python3
"""Search the web for URLs that use or expose IndexedDB databases.

Scrapes search engine results for pages that reference IndexedDB, then visits
each candidate URL to verify it actually uses IndexedDB (checks for
indexedDB in the page's JS, DB names in page text, or IndexedDB DevTools
signatures). Writes verified URLs with evidence to a results JSON file.

Usage:
    python3 run_cdp_tool_92_indexeddb_search.py [query] [--pages N]
"""
from __future__ import annotations

import json
import logging
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

name = "run_cdp_tool_92_indexeddb_search"
OUTPUT_DIR = Path(__file__).resolve().parent / "run_cdp_tool_92_indexeddb_search_outputs"

INDEXEDDB_SIGNS = [
    "indexedDB",
    "indexedDB.open",
    "webkitIndexedDB",
    "mozIndexedDB",
    "IDBDatabase",
    "IDBObjectStore",
    "IDBIndex",
    "IDBRequest",
    "IDBCursor",
    "IDBKeyRange",
    "IDBFactory",
    "IDBVersionChangeEvent",
    "indexed database",
    "IDBFactory",
    "openDatabase",  # older
    "webkitIndexedDB",
]

SEARCH_ENGINES = {
    "bing": "https://www.bing.com/search?q={q}",
    "duckduckgo": "https://duckduckgo.com/html/?q={q}",
    "google": "https://www.google.com/search?q={q}",
}

CONFIGURATION_KEY: Dict[str, Any] = {
    "query": "IndexedDB site:*.com \"indexedDB.open\" \"objectStore\"",
    "search_engines": ["bing", "duckduckgo"],
    "max_pages": 3,
    "results_per_engine": 10,
    "timeout": 15.0,
    "retries": 2,
    "retry_wait_s": 1.0,
    "output_dir": "run_cdp_tool_92_indexeddb_search_outputs",
}


def build_logger(output_dir: Path) -> Tuple[logging.Logger, Path]:
    logs = output_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s")
    for handler in (logging.StreamHandler(sys.stdout),
                    logging.FileHandler(log_path, encoding="utf-8")):
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger, log_path


def progress_bar(log: logging.Logger, step: int, total: int, label: str,
                 width: int = 28) -> None:
    total = max(total, 1)
    filled = int(width * step / total)
    bar = "#" * filled + "-" * (width - filled)
    log.info("[%s] %3d%% (%d/%d) %s", bar, round(100 * step / total),
             step, total, label)


def fetch(url: str, timeout: float = 15.0) -> Optional[str]:
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) "
                                   "AppleWebKit/537.36 "
                                   "(KHTML, like Gecko) Chrome/156.0 Safari/537.36"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            body = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            return body.decode(charset, errors="replace")
    except Exception:
        return None


def search_engine_urls(engine: str, query: str, limit: int) -> List[str]:
    base = SEARCH_ENGINES.get(engine)
    if not base:
        return []
    url = base.format(q=urllib.parse.quote(query))
    html = fetch(url)
    if not html:
        return []
    urls: List[str] = []
    # Extract hrefs from result anchors (simple regex, engine-agnostic-ish)
    for m in re.finditer(r'href=["\'](https?://[^"\']+)["\']', html):
        u = m.group(1)
        if any(bad in u for bad in
               ("bing.com", "duckduckgo.com", "google.com",
                "microsoft.com", "support.", "help.", "account.",
                "javascript:", "mailto:")):
            continue
        urls.append(u)
    # dedupe preserving order
    seen = set()
    uniq: List[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq[:limit]


def page_uses_indexeddb(url: str, timeout: float = 15.0) -> Tuple[bool, List[str]]:
    html = fetch(url, timeout=timeout)
    if not html:
        return False, []
    found: List[str] = []
    low = html.lower()
    for sig in INDEXEDDB_SIGNS:
        if sig.lower() in low:
            found.append(sig)
    # Also look for indexedDB.databases / open calls
    if re.search(r"indexeddb\s*\.", low, re.I):
        found.append("indexedDB.method_call")
    return (len(found) > 0), found


def run_search(query: str, engines: List[str], max_pages: int,
               results_per_engine: int) -> List[Dict[str, Any]]:
    log = logging.getLogger(name)
    all_urls: List[str] = []
    for engine in engines:
        urls = search_engine_urls(engine, query, results_per_engine)
        log.info(f"{engine}: {len(urls)} candidate URLs")
        all_urls.extend(urls)
    # dedupe
    seen = set()
    unique: List[str] = []
    for u in all_urls:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    results: List[Dict[str, Any]] = []
    for i, url in enumerate(unique[: max_pages * len(engines)]):
        log.info(f"verifying {i+1}/{len(unique)}: {url}")
        used, evidence = page_uses_indexeddb(url)
        results.append({
            "url": url,
            "uses_indexeddb": used,
            "signals": evidence,
            "checked_at": datetime.now().isoformat(),
        })
        if used:
            log.info(f"  INDEXEDDB USED: {url} ({evidence})")
    return results


def write_results(output_dir: Path, results: List[Dict[str, Any]]) -> Path:
    reports = output_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = reports / f"{name}_results_{stamp}.json"
    payload = {
        "script": name,
        "generated_at": datetime.now().isoformat(),
        "total_checked": len(results),
        "uses_indexeddb": sum(1 for r in results if r["uses_indexeddb"]),
        "results": results,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"results written: {path}")
    return path


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="Search the web for pages that use IndexedDB")
    parser.add_argument("query", nargs="?",
                        default=CONFIGURATION_KEY["query"],
                        help="search query")
    parser.add_argument("--pages", type=int,
                        default=CONFIGURATION_KEY["max_pages"],
                        help="max pages to verify per engine")
    parser.add_argument("--engines", default=",".join(
        CONFIGURATION_KEY["search_engines"]),
                        help="comma-separated search engines")
    cli = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    log, log_path = build_logger(OUTPUT_DIR)
    log.info("=== %s | query=%r ===", name, cli.query)
    log.info("logging saved to %s", log_path)

    engines = [e.strip() for e in cli.engines.split(",") if e.strip()]
    results = run_search(cli.query, engines, cli.pages,
                         CONFIGURATION_KEY["results_per_engine"])

    path = write_results(OUTPUT_DIR, results)
    log.info("results: %d checked, %d use IndexedDB",
             results and len(results) or 0,
             sum(1 for r in results if r["uses_indexeddb"]))
    log.info("evidence written: %s", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
