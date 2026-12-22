#!/usr/bin/env bash
# Live verification: launcher browser-follow (navigation into the log tab)
# + browser-discovered URLs becoming crawl work (queue ingest) + clean shutdown.
set -u
cd /home/felipe_arroyo/cdp_tools

pkill -f "port=9255" 2>/dev/null
pkill -f "http.server 8799" 2>/dev/null
redis-cli -p 6391 ping >/dev/null 2>&1 || redis-server --port 6391 --save "" --appendonly no --daemonize yes >/tmp/nx_redis.log 2>&1
redis-cli -p 6391 flushdb >/dev/null 2>&1
python3 _fixture_gen.py >/dev/null
cd /tmp/nxfix/root && nohup python3 -m http.server 8799 >/tmp/nxfix_http.log 2>&1 &
cd /home/felipe_arroyo/cdp_tools
sleep 1.5
echo "fixture: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8799/) redis: $(redis-cli -p 6391 ping) dbsize: $(redis-cli -p 6391 dbsize)"

cat > /tmp/nx_nav.py <<'PY'
import json, time, sys
from urllib.request import urlopen
from websocket import create_connection

def tab_for(pred):
    tabs = json.loads(urlopen("http://127.0.0.1:9255/json/list", timeout=3).read())
    for t in tabs:
        if t.get("type") == "page" and pred(str(t.get("url", ""))):
            return t
    return None

target = sys.argv[1]
page = tab_for(lambda u: u.startswith("http://127.0.0.1:8799"))
if not page:
    print("no fixture page target"); raise SystemExit(3)
ws = create_connection(page["webSocketDebuggerUrl"], timeout=8, enable_multithread=True)
ws.send(json.dumps({"id": 1, "method": "Page.navigate", "params": {"url": target}}))
deadline = time.time() + 8
while time.time() < deadline:
    raw = ws.recv()
    if not raw:
        break
    msg = json.loads(raw)
    if msg.get("id") == 1:
        print("navigated ->", target)
        break
ws.close()

time.sleep(3)
logtab = tab_for(lambda u: u in ("about:blank",) or u.startswith("data:"))
# the log tab keeps about:blank as its URL but is titled 9255.log
tabs = json.loads(urlopen("http://127.0.0.1:9255/json/list", timeout=3).read())
logtab = next((t for t in tabs if str(t.get("title", "")) == "9255.log"), None)
if logtab:
    ws = create_connection(logtab["webSocketDebuggerUrl"], timeout=8, enable_multithread=True)
    expr = ("JSON.stringify({lines: document.querySelectorAll('#logroot div').length,"
            "last: (document.querySelector('#logroot div:last-child')||{}).textContent || ''})")
    ws.send(json.dumps({"id": 2, "method": "Runtime.evaluate",
                        "params": {"expression": expr, "returnByValue": True}}))
    deadline = time.time() + 8
    while time.time() < deadline:
        raw = ws.recv()
        if not raw:
            break
        msg = json.loads(raw)
        if msg.get("id") == 2:
            print("log_tab_dom:", (msg.get("result", {}).get("result") or {}).get("value"))
            break
    ws.close()
else:
    print("log tab target not found")
PY

rm -rf /tmp/nx_live
( sleep 22; python3 /tmp/nx_nav.py http://127.0.0.1:8799/orphan/ >/tmp/nx_nav.out 2>&1 ) &
NAV_PID=$!
timeout 120 python3 raw_cdp_nexaesir_browser.py --port 9255 --headless \
  --target-url http://127.0.0.1:8799/ --output-dir /tmp/nx_live --session-seconds 50 \
  --no-harvester --no-workflow --no-harness --no-tether-fire \
  --redis-url redis://127.0.0.1:6391/0 --crawl-engine cdp >/tmp/nx_live.out 2>&1
echo "launcher exit=$?"
wait $NAV_PID 2>/dev/null
echo "nav: $(cat /tmp/nx_nav.out)"

python3 - <<'PY'
import json, glob, pathlib, collections
run = pathlib.Path(sorted(glob.glob("/tmp/nx_live/nexaesir_9255_*"))[-1])
print("run:", run.name)
m = json.loads((run / "launch_manifest.json").read_text())
print("redis:", m.get("redis", {}).get("status"), "| follow:", m.get("browsing_follow", {}).get("enabled"))
lines = [json.loads(l) for l in (run / "logs/session.log").read_text().splitlines() if l.strip().startswith("{")]
kinds = collections.Counter(l.get("msg") for l in lines)
print("navigations:", [(l.get("kind"), l.get("url")) for l in lines if l.get("msg") == "navigation"])
print("dom_captured:", kinds.get("dom_captured", 0), "| snapshots:", kinds.get("dom_snapshot_saved", 0),
      "| console:", kinds.get("page_console", 0), "| child_log:", kinds.get("child_log", 0))
print("browse_links.jsonl:", sum(1 for _ in open(run / "live/browse_links.jsonl")) if (run / "live/browse_links.jsonl").exists() else "missing")
T = sorted(glob.glob(str(run / "forever_tether_output/*/")))[-1]
tl = [json.loads(l) for l in open(T + "logs/tether.log") if l.strip().startswith("{")]
ing = [l for l in tl if l.get("msg") == "browse_links_ingested"]
print("ingest events:", [(l.get("discovered"), l.get("enqueued")) for l in ing])
print("stop marker seen:", any(l.get("msg") == "ingest_stop_marker_seen" for l in tl))
crawled = []
for p in glob.glob(T + "logs/*.log"):
    for l in open(p):
        if '"msg": "crawled"' in l:
            try:
                r = json.loads(l); crawled.append((r.get("engine"), r.get("url"), r.get("links")))
            except Exception:
                pass
print("crawled:")
for c in sorted(set(crawled)):
    print("   ", c)
print("ORPHAN CRAWLED:", any("orphan/only" in (c[1] or "") for c in crawled))
PY

python3 - <<'PY'
import json, glob, os, signal, pathlib
run = pathlib.Path(sorted(glob.glob("/tmp/nx_live/nexaesir_9255_*"))[-1])
m = json.loads((run / "launch_manifest.json").read_text())
pids = [m.get("chrome", {}).get("pid")] + [v.get("pid") for v in (m.get("layers") or {}).values() if isinstance(v, dict)]
for pid in pids:
    if not pid: continue
    try: os.kill(int(pid), signal.SIGTERM)
    except Exception: pass
print("cleanup done")
PY
