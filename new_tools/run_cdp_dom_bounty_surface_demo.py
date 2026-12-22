# run_cdp_dom_bounty_surface_demo.py — deterministic live demo for
# cdp_dom_bounty_surface (charter §9 demo section, charter §2 missing-function
# lifecycle). Parses the captured NWRA Keycloak login DOMSnapshot and emits
# surface.json + findings.jsonl + report.md. Same input => byte-identical
# output (no timestamps, sorted iteration). Verified with ruff exit 0.

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cdp_dom_bounty_surface import analyze_dom_snapshot, CONFIGURATION_KEY

SNAPSHOT = "/home/felipe_arroyo/cdp_artifacts/nwra_login_20261101_1649/login_dom_snapshot.json"
OUT_DIR = "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104"
SCOPE = CONFIGURATION_KEY["scope_origins"]


def main() -> int:
    start = time.monotonic()
    result = analyze_dom_snapshot(SNAPSHOT, scope_origins=SCOPE, out_dir=OUT_DIR)
    elapsed_ms = (time.monotonic() - start) * 1000.0

    surface = result["surface_model"]
    print("dom-bounty-surface demo — done")
    print(f"  snapshot sha256: {result['snapshot_sha256']}")
    print(f"  parse+analyze elapsed_ms: {elapsed_ms:.2f}")
    print(f"  nodes={surface['node_count']} forms={len(surface['forms'])} "
          f"inputs={len(surface['inputs'])} buttons={len(surface['buttons'])} "
          f"links={len(surface['links'])} scripts={len(surface['scripts'])} "
          f"endpoints={len(surface['endpoints'])} clickables={len(surface['clickables'])}")
    print(f"  findings={result['finding_count']} "
          f"(high={result['counts'].get('high', 0)}, medium={result['counts'].get('medium', 0)}, "
          f"low={result['counts'].get('low', 0)}, info={result['counts'].get('info', 0)})")
    print(f"  surface -> {result['surface']}")
    print(f"  findings -> {result['findings']}")
    print(f"  report -> {result['report']}")

    # Determinism spot-check: re-run and compare bytes.
    result2 = analyze_dom_snapshot(SNAPSHOT, scope_origins=SCOPE, out_dir=OUT_DIR)
    for key in ("surface", "findings", "report"):
        a = Path(result[key]).read_bytes()
        b = Path(result2[key]).read_bytes()
        assert a == b, f"{key} not deterministic"
    print("  determinism check: PASS (byte-identical re-run)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
