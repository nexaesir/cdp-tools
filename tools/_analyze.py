import json, glob, sys

for base in sys.argv[1:]:
    paths = sorted(glob.glob(base + "/*/logs/*.log"))
    print("==", base, f"({len(paths)} logs)")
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
        print("   -", c.get("engine"), c.get("status"), c.get("url"),
              "links=", c.get("links"), "enq=", c.get("enqueued"), "depth=", c.get("depth"))
    for k in ("redis_probe", "redis_connected", "split_triggered", "browse_links_ingested",
              "frontier_exhausted", "run_complete", "cdp_engine_status", "worker_spawned"):
        for l in lines:
            if l.get("msg") == k:
                keep = ("status", "shared_frontier", "workers_mode", "backlog", "workers_before", "workers_after",
                        "note", "queue", "seen", "done", "counts", "available", "enqueued", "discovered", "mode")
                print("  ", k, "->", json.dumps({x: y for x, y in l.items() if x in keep}))
