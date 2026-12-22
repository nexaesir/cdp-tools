#!/usr/bin/env python3
"""cdp-tools demand encoder — demand/opportunities -> combined tool -> demand_demo.

SYSTEM  : the cdp-tools demand pipeline (marketing_suite/DEMAND_WORKFLOW.md).
          Marketing-suite demand_scout agents drop opportunity documents into
          ~/cdp_tools/demand/opportunities/ (schema v1.0, see demand/README.md).
          This encoder is the cdp-tools tier: it consumes those captures,
          composes the cdp-fleet tools the opportunities name into ONE combined
          tool, tests that tool for efficacy, and stores the demonstrated
          result under ~/cdp_tools/demand_demo/tools/<demo_id>/.

PROBLEM : a list of "here is a pain point and these tools might solve it" is
          not a tool. Somebody must actually compose the chain, prove the
          names exist in the compiled cdp-fleet catalog, prove the composed
          module runs, and — when a live browser answers — prove the chain
          executes against real Chrome. A self-report from the encoder is not
          that proof; every verdict below is a measured check with an exit code.

APPROACH: three gates, in order, each able to FAIL:
          1. COMPOSE  — group opportunities by their resolved tool chain,
                        generate tools/<demo_id>/tool.py + spec.json.
          2. OFFLINE  — py_compile the generated module; plan() must be
                        byte-stable across two calls; every chain tool must
                        resolve against the compiled catalog parsed from
                        cdp_harness/cdp-fleet-mcp/src/tools/*.ts.
          3. LIVE     — preflight Chrome (CDP_BROWSER_URL /json/version);
                        if reachable, execute the chain's first step through
                        demo_tool_bridge.run_tool and judge ok===True. If the
                        endpoint does NOT answer, the verdict is NOT RUN —
                        an unavailable gate never reports PASS.

TECH    : python3.14 stdlib only (json, re, hashlib, importlib, pathlib,
          argparse, subprocess via demo_tool_bridge). Catalog parse is a
          regex over the harness TypeScript sources — no npm required for the
          offline gates.

INPUTS  : demand/opportunities/*.json with status=captured and confidence >=
          CONFIGURATION_KEY['min_confidence']; or --fixture for the bundled
          synthetic opportunity (demo input, never mixed with real captures).

OUTPUTS : demand_demo/tools/<demo_id>/{tool.py, spec.json, test_report.json,
          DEMO.md}; status stamps on real opportunities (encoded / demoed /
          rejected with rejection_reason); exit 0 only when no gate FAILED.

USE     : python3 demand_encoder.py --real        # consume the drop zone
          python3 demand_encoder.py --fixture     # deterministic demo input
          python3 run_demand_encoder_demo.py      # §9 demo entry point
"""

# ================= dependency imports + global definitions =================
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Repo layout constants — resolved once, never re-derived per call.
ENCODER_ROOT = Path(__file__).resolve().parent
CDP_TOOLS_ROOT = ENCODER_ROOT.parent
DEMAND_DIR = CDP_TOOLS_ROOT / "demand"
DEMO_ROOT = CDP_TOOLS_ROOT / "demand_demo"
HARNESS_TOOLS_SRC = CDP_TOOLS_ROOT / "cdp_harness" / "cdp-fleet-mcp" / "src" / "tools"
FIXTURES = ENCODER_ROOT / "fixtures"
DEMO_FIXTURE = FIXTURES / "synthetic_opportunity.json"

# demo_tool_bridge lives at the cdp_tools root (shared by run_demo_*.py);
# importable regardless of the caller's cwd.
if str(CDP_TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(CDP_TOOLS_ROOT))
from demo_tool_bridge import preflight, run_tool  # noqa: E402  (path bootstrap first)

__all__ = [
    "CDP_TOOLS_ROOT",
    "DEMAND_DIR",
    "DEMO_ROOT",
    "compose_tool_source",
    "demo_id_for",
    "encode",
    "load_catalog",
    "load_opportunities",
    "resolve_candidates",
]

# Marketing cdp_server short names -> compiled fleet tool names. A scout's
# opportunity may name either shape; both must resolve to a catalog id.
SHORT_NAME_MAP: dict[str, str] = {
    "cdp_navigate_survey": "cdp_01_zero_delay_spa_execution",
    "cdp_harvest_api_payloads": "cdp_02_live_api_payload_harvesting",
    "cdp_accessibility_tree": "cdp_03_axtree_navigation",
    "cdp_element_screenshot": "cdp_06_element_clipped_screenshot",
    "cdp_block_assets": "cdp_09_asset_blocking",
    "cdp_extract_cookies": "cdp_12_cookie_trust_token_extraction",
    "cdp_print_pdf": "cdp_52_deterministic_document_factory",
    "cdp_rate_govern": "cdp_53_token_bucket_rate_governor",
    "cdp_mock_response": "cdp_54_inflight_response_mocking",
    "cdp_geo_persona": "cdp_55_cross_border_arbitrage",
    "cdp_race_prepare": "cdp_56_first_responder_race_arbitration",
    "cdp_ax_grammar": "cdp_58_ax_action_grammar_compiler",
    "cdp_harvest_oopif": "cdp_59_cross_origin_oopif_harvesting",
    "cdp_forensic_mirror": "cdp_30_forensic_response_mirror",
    "cdp_inject_js": "cdp_71_isolated_world_sandbox",
    "cdp_measure_ref_stability": "cdp_91_measure_ref_stability",
}

# Per-tool argument hints for chain execution. Tools not listed here run on
# their schema defaults (inspect-tool honours stdin JSON above defaults) —
# recorded as args_hints_used: false in the spec rather than guessed at.
ARG_HINTS: dict[int, dict[str, str]] = {
    1: {"url": "@target"},
    2: {"trigger_url": "@target", "watch_ms": 1500},
    3: {"limit": 120},
    6: {"selector": "body"},
    30: {"navigate_to": "@target", "watch_ms": 1500},
    52: {},
    55: {"url": "@target"},
    59: {"url": "@target"},
    71: {"expression": "document.title"},
}

# ================= CONFIGURATION_KEY =================
CONFIGURATION_KEY = {
    "min_confidence": 0.5,          # below this an opportunity is rejected, not encoded
    "browser_url": "http://127.0.0.1:9222",
    "demo_timeout_s": 90.0,         # per live chain step
    "catalog_glob": "*.ts",         # harness sources that declare defineTool blocks
    "output_root": str(DEMO_ROOT / "tools"),
    "demand_root": str(DEMAND_DIR),
    "demo_id_prefix": "dmo_",
    "demo_id_len": 12,              # sha256 hex chars, mirrors opp_ id shape
    # ALTERNATIVES (implemented, commented):
    #   see ALTERNATIVE_CONFIGURATIONS — 3 ready variants below
}

# ================= 3 ALTERNATIVE CONFIGURATIONS =================
# 1. STRICT-LIVE (default): offline gates always; live gate runs iff Chrome
#    answers, else NOT RUN. Safe in CI without a browser.
# 2. FORCE-LIVE: live gate is mandatory — endpoint down => overall FAIL.
#    Use when proving a demo on a machine that must have Chrome up.
# 3. OFFLINE-ONLY: live gate skipped entirely and reported NOT RUN even if
#    Chrome answers. Use when only compose/offline correctness is at stake
#    (e.g. ruff/pytest runs in the marketing suite tree).
ALTERNATIVE_CONFIGURATIONS = [
    {"label": "STRICT-LIVE", "force_live": False, "skip_live": False},
    {"label": "FORCE-LIVE", "force_live": True, "skip_live": False},
    {"label": "OFFLINE-ONLY", "force_live": False, "skip_live": True},
]


# ================= catalog + input loading =================
def load_catalog(tools_src: Path | None = None) -> dict[str, int]:
    """Parse compiled fleet tool names+ids out of the harness TypeScript.

    Each defineTool block carries `name: 'cdp_NN_...'` followed within a few
    hundred characters by `id: NN`. Pairing is positional per block; a file
    that yields no pairs is reported rather than silently skipped.
    """
    src = tools_src or HARNESS_TOOLS_SRC
    catalog: dict[str, int] = {}
    pattern = re.compile(r"name:\s*'(cdp_\d+_[a-z0-9_]+)'[\s\S]{0,600}?id:\s*(\d+)")
    files = sorted(src.glob(CONFIGURATION_KEY["catalog_glob"])) if src.is_dir() else []
    if not files:
        raise FileNotFoundError(f"no harness tool sources under {src}")
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for name, tid in pattern.findall(text):
            catalog[name] = int(tid)
    if len(catalog) < 90:  # the harness ships 100; a mass parse failure must fail loud
        raise RuntimeError(f"catalog parse yielded {len(catalog)} tools from {src} — expected ~100")
    return catalog


def resolve_candidates(
    candidates: list[str], catalog: dict[str, int]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Map opportunity candidate names -> chain steps. Returns (steps, unresolved).

    Accepts compiled names (cdp_01_...), numeric ids as strings ("2"), and the
    marketing short names (cdp_navigate_survey). Anything else is unresolved —
    an unresolved candidate never reaches the composed chain.
    """
    steps: list[dict[str, Any]] = []
    unresolved: list[str] = []
    seen_ids: set[int] = set()
    for raw in candidates:
        name = str(raw).strip()
        if not name:
            continue
        resolved = name
        if name in SHORT_NAME_MAP:
            resolved = SHORT_NAME_MAP[name]
        elif re.fullmatch(r"\d+", name):
            match = next((n for n, i in catalog.items() if i == int(name)), None)
            if match is None:
                unresolved.append(name)
                continue
            resolved = match
        if resolved not in catalog:
            unresolved.append(name)
            continue
        tid = catalog[resolved]
        if tid in seen_ids:  # dedupe: the same tool twice is one step
            continue
        seen_ids.add(tid)
        steps.append({"tool_id": tid, "tool_name": resolved})
    return steps, unresolved


def load_opportunities(
    *, use_fixture: bool, demand_root: Path | None = None
) -> tuple[list[dict[str, Any]], str]:
    """Captured opportunities from the drop zone, or the synthetic demo fixture.

    Returns (opportunities, input_mode). The fixture path NEVER stamps the
    real store — its opportunities are not in the store to stamp.
    """
    if use_fixture:
        doc = json.loads(DEMO_FIXTURE.read_text(encoding="utf-8"))
        return [doc], "synthetic_fixture"
    root = demand_root or DEMAND_DIR
    out: list[dict[str, Any]] = []
    opp_dir = root / "opportunities"
    if opp_dir.is_dir():
        for path in sorted(opp_dir.glob("opp_*.json")):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(doc, dict) and doc.get("status") == "captured":
                out.append(doc)
    return out, "real_drop_zone"


# ================= compose =================
def demo_id_for(opp_ids: list[str]) -> str:
    """Content-derived demo id: sha256 of the sorted opportunity ids it composes."""
    digest = hashlib.sha256("|".join(sorted(opp_ids)).encode("utf-8")).hexdigest()
    return CONFIGURATION_KEY["demo_id_prefix"] + digest[: CONFIGURATION_KEY["demo_id_len"]]


def group_opportunities(
    opps: list[dict[str, Any]], catalog: dict[str, int], min_confidence: float
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Partition into encode groups (same resolved chain) + rejections.

    Rejections carry a machine-readable reason; they are stamped rejected by
    the caller, never silently dropped.
    """
    groups: dict[tuple[int, ...], dict[str, Any]] = {}
    rejected: list[dict[str, str]] = []
    for opp in opps:
        opp_id = str(opp.get("id") or "")
        try:
            confidence = float(opp.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence < min_confidence:
            rejected.append({"id": opp_id, "reason": f"confidence {confidence} < {min_confidence}"})
            continue
        steps, unresolved = resolve_candidates(list(opp.get("cdp_tools_candidate") or []), catalog)
        if not steps:
            rejected.append(
                {"id": opp_id, "reason": f"no candidate resolves in catalog: {unresolved}"}
            )
            continue
        key = tuple(sorted(s["tool_id"] for s in steps))
        bucket = groups.setdefault(key, {"steps": steps, "opps": []})
        bucket["opps"].append(opp)
    # Deterministic group order: demo id derives from member ids only.
    out = [groups[k] for k in sorted(groups, key=lambda k: demo_id_for([o["id"] for o in groups[k]["opps"]]))]
    return out, rejected


def compose_tool_source(demo_id: str, spec: dict[str, Any]) -> str:
    """Generate the combined tool module source (deterministic text).

    The generated module is plain stdlib Python: SPEC + CHAIN as literals,
    plan() returning the chain, run() driving demo_tool_bridge. Nothing about
    the environment is baked in except paths derived from __file__.
    """
    spec_literal = json.dumps(spec, indent=4, sort_keys=True)
    return f'''#!/usr/bin/env python3
"""Combined cdp tool {demo_id} — generated by demand_encoder, do not hand-edit.

Composed from {len(spec["composed_from"])} opportunity document(s):
  {chr(10).join("  " + o for o in spec["composed_from"])}

Generated: {spec["generated_at"]}
Input mode: {spec["input_mode"]}

plan()  -> the chain (deterministic, offline)
run()   -> execute the chain through demo_tool_bridge (live, needs Chrome)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SPEC: dict[str, Any] = {spec_literal}

CHAIN: list[dict[str, Any]] = SPEC["chain"]

# cdp_tools root: demand_demo/tools/<demo_id>/tool.py -> three parents up.
_CDP_ROOT = Path(__file__).resolve().parents[3]
if str(_CDP_ROOT) not in sys.path:
    sys.path.insert(0, str(_CDP_ROOT))


def plan() -> list[dict[str, Any]]:
    """Return the composed chain. Pure: same input state, same bytes."""
    return [dict(step) for step in CHAIN]


def build_args(tool_id: int, target_url: str) -> dict[str, Any]:
    """Per-tool arg hints; @target is substituted. Unknown tools -> {{}} (defaults)."""
    hints = {{1: {{"url": "@target"}}, 2: {{"trigger_url": "@target", "watch_ms": 1500}},
             3: {{"limit": 120}}, 6: {{"selector": "body"}},
             30: {{"navigate_to": "@target", "watch_ms": 1500}}, 52: {{}},
             55: {{"url": "@target"}}, 59: {{"url": "@target"}},
             71: {{"expression": "document.title"}}}}.get(tool_id, {{}})
    return {{k: (target_url if v == "@target" else v) for k, v in hints.items()}}


def run(target_url: str = "http://127.0.0.1:8781/", dry_run: bool = True) -> dict[str, Any]:
    """Execute the chain. dry_run returns the plan without touching Chrome.

    Returns {{dry_run, steps: [{{tool_id, tool_name, ok, typed_error, elapsed_ms}}]}}.
    A live step failure is DATA in the result, not an exception.
    """
    if dry_run:
        return {{"dry_run": True, "steps": plan()}}
    from demo_tool_bridge import run_tool  # local import: needs the sys.path above

    steps = []
    for step in CHAIN:
        tid = int(step["tool_id"])
        res = run_tool(tid, step["tool_name"], build_args(tid, target_url))
        steps.append({{
            "tool_id": tid,
            "tool_name": step["tool_name"],
            "ok": res.ok,
            "typed_error": res.typed_error,
            "elapsed_ms": res.elapsed_ms,
        }})
    return {{"dry_run": False, "steps": steps}}


if __name__ == "__main__":
    print(json.dumps(run(dry_run=True), indent=2))
'''


# ================= gates =================
def gate_compose(steps: list[dict[str, Any]], opp_ids: list[str]) -> dict[str, Any]:
    """Gate 1: chain non-empty, ids unique, demo id content-derived."""
    ids = [s["tool_id"] for s in steps]
    problems = []
    if not steps:
        problems.append("empty chain")
    if len(ids) != len(set(ids)):
        problems.append("duplicate tool ids in chain")
    if not opp_ids:
        problems.append("no source opportunities")
    return {
        "gate": "compose",
        "verdict": "PASS" if not problems else "FAIL",
        "evidence": {"chain_size": len(steps), "opportunity_ids": sorted(opp_ids)},
        "problems": problems,
    }


def gate_offline(tool_path: Path, spec: dict[str, Any], catalog: dict[str, int]) -> dict[str, Any]:
    """Gate 2: py_compile + plan() determinism + catalog conformance."""
    problems: list[str] = []
    evidence: dict[str, Any] = {}
    try:
        # builtin compile(): a real syntax gate with ZERO file output —
        # py_compile would drop a .pyc into the demo's __pycache__.
        source = tool_path.read_text(encoding="utf-8")
        compile(source, str(tool_path), "exec")
        evidence["py_compile"] = "ok"
    except Exception as exc:  # any compile error is a FAIL, reported
        problems.append(f"py_compile: {type(exc).__name__}: {exc}")

    mod = _import_tool(tool_path)
    if mod is None:
        problems.append("module import failed")
    else:
        try:
            a = json.dumps(mod.plan(), sort_keys=True)
            b = json.dumps(mod.plan(), sort_keys=True)
            evidence["plan_deterministic"] = a == b
            if a != b:
                problems.append("plan() not deterministic across two calls")
        except Exception as exc:
            problems.append(f"plan() raised: {type(exc).__name__}: {exc}")

    unresolved = [
        s["tool_name"] for s in spec["chain"] if s["tool_name"] not in catalog
        or catalog[s["tool_name"]] != s["tool_id"]
    ]
    evidence["catalog_unresolved"] = unresolved
    if unresolved:
        problems.append(f"chain tools not in compiled catalog: {unresolved}")

    return {
        "gate": "offline",
        "verdict": "PASS" if not problems else "FAIL",
        "evidence": evidence,
        "problems": problems,
    }


def gate_live(spec: dict[str, Any], browser_url: str, *, skip: bool, force: bool) -> dict[str, Any]:
    """Gate 3: Chrome preflight, then execute chain step 1. NOT RUN when absent.

    skip=True reports NOT RUN even if Chrome answers (OFFLINE-ONLY variant).
    force=True turns an absent endpoint into FAIL (FORCE-LIVE variant).
    """
    if skip:
        return {
            "gate": "live",
            "verdict": "NOT RUN",
            "evidence": {"reason": "live gate disabled by configuration"},
            "problems": [],
        }
    # demo_tool_bridge.preflight prints status lines; keep stdout pure JSON.
    import contextlib

    with contextlib.redirect_stdout(sys.stderr):
        ok, problems = preflight(browser_url)
    if not ok:
        verdict = "FAIL" if force else "NOT RUN"
        return {
            "gate": "live",
            "verdict": verdict,
            "evidence": {"preflight_problems": problems},
            "problems": problems if force else [],
        }
    step = spec["chain"][0]
    res = run_tool(
        int(step["tool_id"]),
        step["tool_name"],
        {k: ("http://127.0.0.1:8781/" if v == "@target" else v)
         for k, v in ARG_HINTS.get(int(step["tool_id"]), {}).items()},
        timeout_s=CONFIGURATION_KEY["demo_timeout_s"],
    )
    evidence = {
        "step": step,
        "ok": res.ok,
        "typed_error": res.typed_error,
        "elapsed_ms": res.elapsed_ms,
        "forced_fail": res.forced_fail,
    }
    passed = res.ok is True and not res.forced_fail
    return {
        "gate": "live",
        "verdict": "PASS" if passed else "FAIL",
        "evidence": evidence,
        "problems": [] if passed else [f"chain step 1 did not return ok: {res.typed_error or res.why}"],
    }


def _import_tool(tool_path: Path):
    """Import a generated tool module by path; None on any failure.

    Bytecode writing is suppressed so the demo directory holds exactly the
    four contract artifacts (tool.py, spec.json, test_report.json, DEMO.md)
    rather than accumulating __pycache__ litter on every encode.
    """
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(tool_path.stem, tool_path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # the gate below reports the failure
        return None
    finally:
        sys.dont_write_bytecode = prev


# ================= orchestration =================
def encode(
    *,
    use_fixture: bool = False,
    demand_root: Path | None = None,
    output_root: Path | None = None,
    browser_url: str | None = None,
    skip_live: bool = False,
    force_live: bool = False,
    min_confidence: float | None = None,
    catalog: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run compose -> offline -> live for every encode group. Returns a report."""
    started = datetime.now(UTC).isoformat(timespec="seconds")
    cat = catalog if catalog is not None else load_catalog()
    threshold = CONFIGURATION_KEY["min_confidence"] if min_confidence is None else min_confidence
    browser = browser_url or CONFIGURATION_KEY["browser_url"]
    out_root = Path(output_root or CONFIGURATION_KEY["output_root"])

    opps, input_mode = load_opportunities(use_fixture=use_fixture, demand_root=demand_root)
    groups, rejected = group_opportunities(opps, cat, threshold)

    report: dict[str, Any] = {
        "encoder": "demand_encoder/1.0.0",
        "started_at": started,
        "input_mode": input_mode,
        "opportunities_seen": len(opps),
        "groups": [],
        "rejected": rejected,
        "gates_skipped_live": skip_live,
        "gates_force_live": force_live,
        "verdict": "PASS",
    }

    store = None
    if input_mode == "real_drop_zone":
        # Lazy import: the marketing suite tree is a sibling of cdp_tools.
        suite = Path.home() / "marketing_suite"
        if str(suite) not in sys.path:
            sys.path.insert(0, str(suite))
        from demand.demand_store import DemandStore

        store = DemandStore(demand_root or DEMAND_DIR)

    for group in groups:
        opp_ids = [o["id"] for o in group["opps"]]
        demo_id = demo_id_for(opp_ids)
        steps = group["steps"]
        spec = {
            "demo_id": demo_id,
            "composed_from": sorted(opp_ids),
            "chain": steps,
            "sources": sorted(
                {
                    u
                    for o in group["opps"]
                    for u in (o.get("source") or {}).get("urls", [])
                }
            ),
            "input_mode": input_mode,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "min_confidence": threshold,
        }
        g1 = gate_compose(steps, opp_ids)
        g2 = {"gate": "offline", "verdict": "NOT RUN", "evidence": {}, "problems": ["compose failed"]}
        g3 = {"gate": "live", "verdict": "NOT RUN", "evidence": {}, "problems": ["compose failed"]}
        demo_dir = out_root / demo_id
        if g1["verdict"] == "PASS":
            demo_dir.mkdir(parents=True, exist_ok=True)
            tool_path = demo_dir / "tool.py"
            tool_path.write_text(compose_tool_source(demo_id, spec), encoding="utf-8")
            (demo_dir / "spec.json").write_text(
                json.dumps(spec, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            g2 = gate_offline(tool_path, spec, cat)
            g3 = gate_live(spec, browser, skip=skip_live, force=force_live)

        verdicts = [g1["verdict"], g2["verdict"], g3["verdict"]]
        overall = "FAIL" if "FAIL" in verdicts else ("PASS" if "PASS" in verdicts else "NOT RUN")
        if overall == "FAIL":
            report["verdict"] = "FAIL"

        test_report = {
            "demo_id": demo_id,
            "input_mode": input_mode,
            "gates": [g1, g2, g3],
            "overall": overall,
            "demo_status": (
                "DEMO-STRATED" if g3["verdict"] == "PASS"
                else "OFFLINE_VALIDATED" if overall == "PASS"
                else "REJECTED" if overall == "FAIL"
                else "INCOMPLETE"
            ),
        }
        if g1["verdict"] == "PASS":
            (demo_dir / "test_report.json").write_text(
                json.dumps(test_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (demo_dir / "DEMO.md").write_text(_demo_md(spec, test_report), encoding="utf-8")

        # ---- stamp real-store opportunities (fixture has no store) --------
        if store is not None and input_mode == "real_drop_zone":
            for opp in group["opps"]:
                if overall == "FAIL":
                    store.stamp_opportunity(
                        opp["id"],
                        status="rejected",
                        rejection_reason="encoder gate FAIL: "
                        + "; ".join(
                            p for g in (g1, g2, g3) for p in g.get("problems", [])
                        )[:500],
                    )
                else:
                    fields: dict[str, Any] = {
                        "status": "encoded",
                        "encoded_at": datetime.now(UTC).isoformat(timespec="seconds"),
                        "demo_id": demo_id,
                        "demo_status": test_report["demo_status"],
                    }
                    store.stamp_opportunity(opp["id"], **fields)
                    if g3["verdict"] == "PASS":
                        store.stamp_opportunity(opp["id"], status="demoed")

        report["groups"].append(
            {
                "demo_id": demo_id,
                "demo_dir": str(demo_dir),
                "composed_from": sorted(opp_ids),
                "chain": steps,
                "gates": [g1, g2, g3],
                "overall": overall,
                "demo_status": test_report["demo_status"],
            }
        )

    for rej in rejected:
        if store is not None and input_mode == "real_drop_zone" and rej["id"]:
            store.stamp_opportunity(
                rej["id"], status="rejected", rejection_reason=rej["reason"][:500]
            )

    report["finished_at"] = datetime.now(UTC).isoformat(timespec="seconds")
    report["groups_encoded"] = len(report["groups"])
    return report


def _demo_md(spec: dict[str, Any], test_report: dict[str, Any]) -> str:
    """Human-facing demo page: provenance, chain, gate table, honesty notes."""
    sources = spec["sources"] or ["- (none recorded)"]
    lines = [
        f"# {spec['demo_id']} — combined cdp tool",
        "",
        f"- input mode: `{spec['input_mode']}`"
        + (" (SYNTHETIC demo input — not a real captured problem)"
           if spec["input_mode"] == "synthetic_fixture" else ""),
        f"- composed from: {', '.join(spec['composed_from'])}",
        f"- generated: {spec['generated_at']} by demand_encoder/1.0.0",
        f"- overall verdict: **{test_report['overall']}**",
        f"- demo status: **{test_report['demo_status']}**",
        "",
        "## Chain",
        "",
        "| # | tool_id | tool |",
        "|---|---------|------|",
    ]
    for i, step in enumerate(spec["chain"], 1):
        lines.append(f"| {i} | {step['tool_id']} | `{step['tool_name']}` |")
    lines += ["", "## Gates", "", "| gate | verdict | problems |", "|------|---------|----------|"]
    for g in test_report["gates"]:
        problems = "; ".join(g.get("problems", [])) or "—"
        lines.append(f"| {g['gate']} | {g['verdict']} | {problems} |")
    lines += [
        "",
        "## Sources",
        "",
        *[f"- {u}" for u in sources],
        "",
        "## Honesty",
        "",
        "- `NOT RUN` means the gate did not execute — never treat it as PASS.",
        "- A `DEMO-STRATED` status requires the live gate to have executed and passed.",
        "- `OFFLINE_VALIDATED` = compose + offline gates passed; no live proof yet.",
        "",
    ]
    return "\n".join(lines)


# ================= CLI =================
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Encode demand opportunities into a combined cdp tool.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--real", action="store_true", help="consume ~/cdp_tools/demand/opportunities")
    src.add_argument("--fixture", action="store_true", help="consume the bundled synthetic fixture")
    ap.add_argument("--demand-root", default=None, help="override demand drop-zone root")
    ap.add_argument("--output-root", default=None, help="override demand_demo/tools root")
    ap.add_argument("--browser-url", default=None)
    ap.add_argument("--skip-live", action="store_true", help="live gate reports NOT RUN")
    ap.add_argument("--force-live", action="store_true", help="absent Chrome => live gate FAIL")
    ap.add_argument("--min-confidence", type=float, default=None)
    args = ap.parse_args(argv)

    report = encode(
        use_fixture=args.fixture,
        demand_root=Path(args.demand_root) if args.demand_root else None,
        output_root=Path(args.output_root) if args.output_root else None,
        browser_url=args.browser_url,
        skip_live=args.skip_live,
        force_live=args.force_live,
        min_confidence=args.min_confidence,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    # Exit 0 only when nothing FAILED. NOT RUN is honest and not a failure;
    # a run with zero groups is also 0 (nothing to encode is not an error),
    # but it is surfaced in the JSON as groups_encoded: 0.
    return 1 if report["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
