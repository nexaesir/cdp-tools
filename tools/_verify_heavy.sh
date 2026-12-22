#!/usr/bin/env bash
# Verifies: heavy-page (GitHub-shaped) DOM capture no longer drops the session,
# cdp_34 runs against the BROWSED target (not the log tab) and logs a real diff,
# and the MHTML archive is skipped for oversized pages.
set -u
cd /home/felipe_arroyo/cdp_tools

python3 - <<'PY'
import pathlib, shutil
root = pathlib.Path("/tmp/nxfix4/root")
if root.exists(): shutil.rmtree(root)
root.mkdir(parents=True)
parts = ["<html><head><title>Heavy</title></head><body>"]
parts += [f"<a href='/p/{i}/'>link {i}</a>" for i in range(900)]
parts += [f"<div class='card' id='c{i}'>node {i}</div>" for i in range(22000)]
parts.append("</body></html>")
(root/"index.html").write_text("".join(parts))
print("fixture nodes~", 22000 + 900)
PY
cd /tmp/nxfix4/root && nohup python3 -m http.server 8803 >/tmp/nx_http4.log 2>&1 &
cd /home/felipe_arroyo/cdp_tools
sleep 1
echo "fixture: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8803/)"

rm -rf /tmp/nx_live4
timeout 200 python3 raw_cdp_nexaesir_browser.py --port 9370 --headless \
  --target-url http://127.0.0.1:8803/ --output-dir /tmp/nx_live4 --session-seconds 50 \
  --no-harvester --no-workflow --no-harness --no-tether-fire >/tmp/nx_live4.out 2>&1
echo "launcher exit=$?"

R=$(ls -d /tmp/nx_live4/nexaesir_9370_* | tail -1)
python3 - "$R" <<'PY'
import json, sys, pathlib, glob
run = pathlib.Path(sys.argv[1])
recs = [json.loads(l) for l in (run/"logs/session.log").read_text().splitlines() if l.strip().startswith("{")]
def show(msg, keys, limit=3):
    hits = [r for r in recs if r.get("msg") == msg]
    print(f"{msg}: {len(hits)}")
    for r in hits[:limit]:
        print("   ", {k: r.get(k) for k in keys})
show("dom_captured", ("url","nodes","links","status"))
show("dom_capture_timeout", ("url","timeout_s","attempt","note"), 2)
show("dom_capture_degraded", ("url","note"), 2)
show("dom_capture_failed", ("url","error","strikes","session_kept"), 3)
show("page_session_dropped", ("reason","transport_dead","strikes"), 3)
show("mhtml_skipped", ("url","nodes","max_dom_nodes"))
show("cdp_tool_trigger", ("url","tools","target_id"))
show("cdp_tool_result", ("url","ok","failed_tools","target_id"))
show("cdp_snapshot_diff", ("tool","target_id","hash_before","hash_after","changed","cache_hit","strings_before","nodes","vs_previous_capture"))
runs = sorted(glob.glob(str(run/"live/tool_runs/*.json")))
print("tool run files:", len(runs))
if runs:
    d = json.load(open(runs[-1]))
    results = d["result"].get("results") or []
    for r in results:
        body = r.get("result")
        body = body.get("data", body) if isinstance(body, dict) else body
        print("  tool:", r.get("tool"), "ok:", r.get("ok"),
              "keys:", sorted((body or {}).keys())[:8] if isinstance(body, dict) else type(body))
    print("  fired target_id:", [r.get("target_id") for r in results if r.get("tool","").startswith("cdp_34")])
PY

python3 - "$R" <<'PY'
import json, os, signal, sys
m = json.load(open(sys.argv[1] + "/launch_manifest.json"))
for pid in [m.get("chrome", {}).get("pid")] + [v.get("pid") for v in (m.get("layers") or {}).values() if isinstance(v, dict)]:
    if not pid: continue
    try: os.kill(int(pid), signal.SIGTERM)
    except Exception: pass
print("cleanup done")
PY
