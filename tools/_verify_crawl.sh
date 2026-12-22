#!/usr/bin/env bash
# Live verification: Redis-backed shared frontier + CDP live-DOM link extraction.
set -u
cd /home/felipe_arroyo/cdp_tools

pkill -f "port=9260" 2>/dev/null
pkill -f "redis-server .*6391" 2>/dev/null
pkill -f "http.server 8799" 2>/dev/null
sleep 1
cd /tmp/nxfix/root && nohup python3 -m http.server 8799 >/tmp/nxfix_http.log 2>&1 &
cd /home/felipe_arroyo/cdp_tools
sleep 1
redis-server --port 6391 --save "" --appendonly no --daemonize yes >/tmp/nx_redis.log 2>&1
~/.local/opt/chrome-stable/extract/opt/google/chrome/chrome --headless=new \
  --remote-debugging-port=9260 --remote-debugging-address=127.0.0.1 \
  --user-data-dir=/tmp/nx_chrome --no-sandbox --disable-gpu --remote-allow-origins=* \
  --no-first-run --no-default-browser-check about:blank >/tmp/nx_chrome.log 2>&1 &
CHROME_PID=$!
sleep 4
echo "chrome_version: $(curl -s http://127.0.0.1:9260/json/version | head -c 90)"
echo "redis_ping: $(redis-cli -p 6391 ping)"
echo "fixture: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8799/sub1/)"

analyze() {
python3 - "$1" <<'PY'
import json, glob, sys
paths = sorted(glob.glob(sys.argv[1] + "/*/logs/*.log"))
if not paths:
    print("  (no log)"); raise SystemExit
lines = []
for p in paths:
    for l in open(p):
        l = l.strip()
        if not l.startswith("{"):
            continue
        try:
            lines.append(json.loads(l))
        except Exception:
            pass
lines.sort(key=lambda r: str(r.get("ts")))
crawled = [l for l in lines if l.get("msg") == "crawled"]
print("  crawled:", len(crawled))
for c in crawled:
    print("   -", c.get("engine"), c.get("status"), c.get("url"), "links=", c.get("links"), "enq=", c.get("enqueued"), "depth=", c.get("depth"))
for k in ("redis_probe", "redis_connected", "split_triggered", "browse_links_ingested",
          "frontier_exhausted", "run_complete", "cdp_engine_status"):
    for l in lines:
        if l.get("msg") == k:
            keep = ("status", "shared_frontier", "workers_mode", "backlog", "workers_before", "workers_after",
                    "note", "queue", "seen", "done", "counts", "available", "enqueued", "discovered")
            print("  ", k, "->", json.dumps({x: y for x, y in l.items() if x in keep}))
PY
}

echo "===== B: shared Redis + cdp engine + queue split ====="
rm -rf /tmp/nx_crawl_redis
timeout 90 python3 cdp_forever_tether_crawler.py --target-url http://127.0.0.1:8799/ \
  --cdp-endpoint http://127.0.0.1:9260 --engine cdp --redis-url redis://127.0.0.1:6391/0 \
  --split-trigger 2 --max-workers 3 --no-fire --output-dir /tmp/nx_crawl_redis >/tmp/nx_crawl_redis.out 2>&1
echo "  exit=$?"
analyze /tmp/nx_crawl_redis

echo "===== C: no Redis (threads share the frontier, must drain) ====="
rm -rf /tmp/nx_crawl_noredis
timeout 90 python3 cdp_forever_tether_crawler.py --target-url http://127.0.0.1:8799/ \
  --cdp-endpoint http://127.0.0.1:9260 --engine cdp --no-redis \
  --split-trigger 2 --max-workers 3 --no-fire --output-dir /tmp/nx_crawl_noredis >/tmp/nx_crawl_noredis.out 2>&1
echo "  exit=$?"
analyze /tmp/nx_crawl_noredis

echo "===== D: http engine only (server HTML, JS links expected missing) ====="
rm -rf /tmp/nx_crawl_http
timeout 90 python3 cdp_forever_tether_crawler.py --target-url http://127.0.0.1:8799/ \
  --cdp-endpoint http://127.0.0.1:9260 --engine http --no-redis --no-fire \
  --output-dir /tmp/nx_crawl_http >/tmp/nx_crawl_http.out 2>&1
echo "  exit=$?"
analyze /tmp/nx_crawl_http

kill $CHROME_PID 2>/dev/null
redis-cli -p 6391 shutdown nosave 2>/dev/null
echo done
