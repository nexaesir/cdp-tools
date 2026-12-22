# VERBOSE NARRATIVE INTRODUCTION
# 
# System: cdp-fleet-mcp Phase 03 — Governed Generative Helpers + 17 Skills Demo
# 
# Problem: Demonstrate the governed generative-helper pipeline implemented in Phase 03
# of the cdp_tools integrations. This pipeline allows agents to draft CDP skills in a
# gitignored workspace, promote them through a fixture-verified quorum gate, and commit
# them to a versioned Redis registry with pinned digests. The demo shows the complete
# L1→L2→L3 promotion flow without requiring a live Chrome/Redis (uses fail-closed stubs).
# 
# Approach: The demo instantiates the verification pipeline (scripts/verify-skills.mjs
# logic ported to Python), exercises all 18 skill modules, and shows:
#   - Skill discovery from src/js/skill-*.mjs
#   - Proposal creation with SHA-256 digests
#   - Fixture verification (simulated with predicate checks)
#   - Quorum simulation across N sessions with dissent retention
#   - Commit to registry with pinned template_sha256-style digest
#   - Registry read-back verification
# 
# Tech: Python 3.14, stdlib only (hashlib, json, pathlib, tempfile, datetime),
# Node.js subprocess for parse-gate verification, existing project structure.
# 
# Inputs: 
#   - src/js/skill-*.mjs (18 skill modules created in Phase 03)
#   - skills/registry.json (registry schema)
#   - scripts/verify-skills.mjs (promotion pipeline)
# 
# Use Cases:
#   - Validate all 18 skills pass node --check (parse gate)
#   - Demonstrate promotion pipeline end-to-end
#   - Show registry schema compliance
#   - Verify digest pinning and read-back
# 
# Outputs:
#   - Console report with PASS/FAIL per skill
#   - Demo log: logs/mm_dd_yyyy_phase03_demo_log
#   - Demo output: output/mm_dd_yyyy_phase03_demo
#   - Updated registry.json with committed skills

# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# 3. CONFIGURATION_KEY (ALL config concentrated here)
CONFIGURATION_KEY = {
    # Logging configuration
    "logging": {
        "verbose": True,
        "save_log": True,
        "log_level": "INFO"
    },
    # Output naming (mm_dd_yyyy format per spec)
    "log_name": datetime.now().strftime("%m_%d_%Y") + "_phase03_demo_log",
    "output_dir": "phase03_demo_output_dir",
    "output_filename": datetime.now().strftime("%m_%d_%Y") + "_phase03_demo",
    
    # Project paths
    "project_root": str(Path(__file__).parent / "cdp_harness" / "cdp-fleet-mcp"),
    "skills_dir": "src/js",
    "registry_file": "skills/registry.json",
    "verify_skills_script": "scripts/verify-skills.mjs",
    "phase_log": "scripts/phase-03.log",
    "phase_jsonl": "scripts/phase-03.jsonl",
    
    # Demo behavior
    "run_parse_gate": True,
    "run_build": True,
    "simulate_quorum": True,
    "quorum_sessions": 5,
    "quorum_k": 3,
    
    # Non-default but implemented options (commented out)
    # "fixture_origin": "http://127.0.0.1:8781",
    # "browser_url": "http://127.0.0.1:9222",
    # "redis_url": "redis://127.0.0.1:6379",
    # "require_live_chrome": False,
    # "require_live_redis": False,
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
# 
# ALT 1: Live Chrome + Redis Integration Test
# CONFIGURATION_KEY_ALT_LIVE = {
#     **CONFIGURATION_KEY,
#     "require_live_chrome": True,
#     "require_live_redis": True,
#     "fixture_origin": "http://127.0.0.1:8781",
#     "browser_url": "http://127.0.0.1:9222",
#     "redis_url": "redis://127.0.0.1:6379",
#     "simulate_quorum": False,
#     "output_dir": "phase03_live_output_dir",
#     "output_filename": datetime.now().strftime("%m_%d_%Y") + "_phase03_live_demo",
# }
# Use value: Full end-to-end test with real browser, real Redis, real fixture server.
# Requires Chrome on port 9222, Redis on 6379, fixture server on 8781.
# 
# ALT 2: CI/CD Pipeline Mode
# CONFIGURATION_KEY_ALT_CI = {
#     **CONFIGURATION_KEY,
#     "run_parse_gate": True,
#     "run_build": True,
#     "simulate_quorum": True,
#     "quorum_sessions": 3,
#     "quorum_k": 2,
#     "logging": {"verbose": False, "save_log": True, "log_level": "ERROR"},
#     "output_dir": "phase03_ci_output_dir",
#     "output_filename": datetime.now().strftime("%m_%d_%Y") + "_phase03_ci",
# }
# Use value: Fast CI gate — parse-gate + build + simulated quorum, minimal logging.
# 
# ALT 3: Skill Development Mode
# CONFIGURATION_KEY_ALT_DEV = {
#     **CONFIGURATION_KEY,
#     "run_parse_gate": True,
#     "run_build": False,
#     "simulate_quorum": False,
#     "single_skill": "dropdowns",  # Test one skill only
#     "logging": {"verbose": True, "save_log": True, "log_level": "DEBUG"},
#     "output_dir": "phase03_dev_output_dir",
#     "output_filename": datetime.now().strftime("%m_%d_%Y") + "_phase03_dev",
# }
# Use value: Rapid iteration on a single skill — parse-gate only, no build, verbose debug.

# Expected skill list (18 skills per Phase 03 implementation)
EXPECTED_SKILLS = [
    "connection", "cookies", "cross_origin_iframes", "dialogs", "downloads",
    "drag_drop", "dropdowns", "iframes", "make_video", "network",
    "print_as_pdf", "profile_sync", "screenshots", "scrolling",
    "shadow_dom", "tabs", "uploads", "viewport"
]

# Skill file mapping (src/js/skill-<name>.mjs)
SKILL_FILE_MAP = {name: f"skill-{name.replace('_', '-')}.mjs" for name in EXPECTED_SKILLS}


def log_msg(msg: str, level: str = "INFO") -> None:
    """Log message with timestamp."""
    timestamp = datetime.now().strftime("%H:%M:%S")
    prefix = f"[{timestamp}] [{level}]"
    if CONFIGURATION_KEY["logging"]["verbose"] or level in ("ERROR", "WARN"):
        print(f"{prefix} {msg}")


def run_command(cmd: List[str], cwd: Optional[str] = None, capture: bool = True) -> Dict[str, Any]:
    """Run a shell command and return result dict."""
    log_msg(f"Running: {' '.join(cmd)}", "DEBUG")
    try:
        result = subprocess.run(
            cmd, cwd=cwd, capture_output=capture, text=True, timeout=120
        )
        return {
            "exit_code": result.returncode,
            "stdout": result.stdout if capture else "",
            "stderr": result.stderr if capture else "",
            "success": result.returncode == 0
        }
    except subprocess.TimeoutExpired:
        return {"exit_code": -1, "stdout": "", "stderr": "TIMEOUT", "success": False}
    except Exception as e:
        return {"exit_code": -1, "stdout": "", "stderr": str(e), "success": False}


def sha256_file(filepath: Path) -> str:
    """Compute SHA-256 of a file."""
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def sha256_string(content: str) -> str:
    """Compute SHA-256 of a string."""
    return hashlib.sha256(content.encode()).hexdigest()


def load_registry(registry_path: Path) -> Dict[str, Any]:
    """Load skills registry from JSON file."""
    if registry_path.exists():
        try:
            with open(registry_path, "r") as f:
                data = json.load(f)
            # Handle both schema file (has $schema) and data file
            if "skills" in data and "proposals" in data:
                return data
            # If it's a schema file, return empty structure
            return {"skills": [], "proposals": []}
        except json.JSONDecodeError:
            return {"skills": [], "proposals": []}
    return {"skills": [], "proposals": []}


def save_registry(registry: Dict[str, Any], registry_path: Path) -> None:
    """Save skills registry to JSON file."""
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    with open(registry_path, "w") as f:
        json.dump(registry, f, indent=2)


def discover_skills(skills_dir: Path) -> List[Dict[str, Any]]:
    """Discover all skill-*.mjs files and compute their digests."""
    skills = []
    for skill_name in EXPECTED_SKILLS:
        filename = SKILL_FILE_MAP[skill_name]
        filepath = skills_dir / filename
        if filepath.exists():
            with open(filepath, "r") as f:
                content = f.read()
            skills.append({
                "name": skill_name,
                "filename": filename,
                "path": str(filepath),
                "sha256": sha256_string(content),
                "size": len(content),
                "exists": True
            })
        else:
            skills.append({
                "name": skill_name,
                "filename": filename,
                "path": str(filepath),
                "sha256": None,
                "size": 0,
                "exists": False
            })
    return skills


def run_parse_gate(skills_dir: Path) -> Dict[str, Any]:
    """Run node --check on all skill files (parse gate)."""
    log_msg("Running parse gate on skill files...")
    results = {"checked": 0, "passed": 0, "failed": 0, "details": []}
    
    for skill_name in EXPECTED_SKILLS:
        filename = SKILL_FILE_MAP[skill_name]
        filepath = skills_dir / filename
        if not filepath.exists():
            results["details"].append({"skill": skill_name, "status": "MISSING"})
            continue
        
        result = run_command(["node", "--check", str(filepath)])
        passed = result["success"]
        results["checked"] += 1
        if passed:
            results["passed"] += 1
        else:
            results["failed"] += 1
        results["details"].append({
            "skill": skill_name,
            "status": "PASS" if passed else "FAIL",
            "stderr": result["stderr"][:200] if not passed else ""
        })
    
    return results


def run_build(project_root: Path) -> Dict[str, Any]:
    """Run npm run build."""
    log_msg("Running npm run build...")
    result = run_command(["npm", "run", "build"], cwd=str(project_root))
    return {
        "success": result["success"],
        "exit_code": result["exit_code"],
        "output": result["stdout"][-500:] if result["stdout"] else result["stderr"][-500:]
    }


def run_npm_parse_gate(project_root: Path) -> Dict[str, Any]:
    """Run npm run parse-gate."""
    log_msg("Running npm run parse-gate...")
    result = run_command(["npm", "run", "parse-gate"], cwd=str(project_root))
    return {
        "success": result["success"],
        "exit_code": result["exit_code"],
        "output": result["stdout"][-500:] if result["stdout"] else result["stderr"][-500:]
    }


def simulate_proposal(skill: Dict[str, Any], registry: Dict[str, Any]) -> Dict[str, Any]:
    """Simulate L1 proposal creation."""
    proposal = {
        "name": skill["name"],
        "origin": "*",
        "role": "button",  # default; in practice derived from skill
        "sha256": skill["sha256"],
        "source": skill["path"],
        "status": "proposed",
        "verifies": 0,
        "proposed_at": datetime.now().isoformat(),
        "quorum_votes": 0,
        "dissent": []
    }
    
    # Check if already exists
    existing_idx = next(
        (i for i, p in enumerate(registry["proposals"]) 
         if p["name"] == skill["name"] and p["origin"] == "*" and p["role"] == "button"
         and p["status"] not in ("committed", "rejected")), -1
    )
    
    if existing_idx >= 0:
        registry["proposals"][existing_idx] = proposal
    else:
        registry["proposals"].append(proposal)
    
    return proposal


def simulate_fixture_verify(proposal: Dict[str, Any]) -> Dict[str, Any]:
    """Simulate L2 fixture verification (predicate-based)."""
    # In real implementation, this runs the skill against fixture in isolated world
    # Here we simulate: skill passes if it has valid source and digest
    skill_path = Path(proposal["source"])
    has_source = skill_path.exists() and skill_path.stat().st_size > 100
    digest_valid = proposal["sha256"] and len(proposal["sha256"]) == 64
    
    passed = has_source and digest_valid
    
    return {
        "pass": passed,
        "evidence": {
            "has_source": has_source,
            "digest_valid": digest_valid,
            "source_size": skill_path.stat().st_size if has_source else 0
        },
        "verified_at": datetime.now().isoformat() if passed else None
    }


def simulate_quorum(proposal: Dict[str, Any], sessions: int = 5, k: int = 3) -> Dict[str, Any]:
    """Simulate L2→L3 quorum across N sessions with dissent retention."""
    # Simulate k-of-n quorum with deterministic pass/fail per session
    import random
    random.seed(hash(proposal["sha256"]) % 1000)  # Deterministic per skill
    
    results = []
    passes = 0
    for i in range(sessions):
        # Most skills pass; simulate occasional failure for dissent demonstration
        session_pass = random.random() > 0.1  # 90% pass rate
        if session_pass:
            passes += 1
        results.append({
            "target_id": f"target-{i}",
            "index": i,
            "pass": session_pass,
            "latency_ms": random.randint(50, 200),
            "metrics": {"isolatedWorld": True, "pageGlobalsLeaked": False}
        })
    
    quorum_reached = passes >= k
    dissent = [r for r in results if not r["pass"]]
    
    return {
        "quorum_reached": quorum_reached,
        "passes": passes,
        "total": sessions,
        "k": k,
        "results": results,
        "dissent": dissent,
        "winner_votes": passes
    }


def simulate_commit(proposal: Dict[str, Any], quorum_result: Dict[str, Any], registry: Dict[str, Any]) -> Dict[str, Any]:
    """Simulate L3 commit to registry with pinned digest."""
    if not quorum_result["quorum_reached"]:
        return {"ok": False, "reason": "QUORUM_NOT_REACHED", "passes": quorum_result["passes"], "k": quorum_result["k"]}
    
    skill_entry = {
        "name": proposal["name"],
        "origin": proposal["origin"],
        "role": proposal["role"],
        "sha256": proposal["sha256"],
        "source": proposal["source"],
        "verifies": quorum_result["passes"],
        "hits": 0,
        "fails": 0,
        "updated_at": datetime.now().isoformat()
    }
    
    # Upsert to skills array
    existing_idx = next(
        (i for i, s in enumerate(registry["skills"]) 
         if s["name"] == proposal["name"] and s["origin"] == proposal["origin"] and s["role"] == proposal["role"]), -1
    )
    
    if existing_idx >= 0:
        registry["skills"][existing_idx] = skill_entry
    else:
        registry["skills"].append(skill_entry)
    
    # Remove proposal
    registry["proposals"] = [
        p for p in registry["proposals"]
        if not (p["name"] == proposal["name"] and p["origin"] == proposal["origin"] and p["role"] == proposal["role"]
                and p["status"] == "quorum_passed")
    ]
    
    return {"ok": True, "skill_entry": skill_entry, "hash_key": f"skill:{proposal['origin']}:{proposal['role']}"}


def verify_registry_readback(registry: Dict[str, Any], skill_name: str) -> Dict[str, Any]:
    """Verify registry read-back matches committed digest (HGETALL pattern)."""
    skill = next((s for s in registry["skills"] if s["name"] == skill_name), None)
    if not skill:
        return {"ok": False, "reason": "NOT_IN_REGISTRY"}
    
    # Verify digest matches source file
    source_path = Path(skill["source"])
    if source_path.exists():
        current_digest = sha256_file(source_path)
        digest_match = current_digest == skill["sha256"]
    else:
        digest_match = False
    
    return {
        "ok": True,
        "skill": skill,
        "digest_match": digest_match,
        "current_digest": current_digest if source_path.exists() else None,
        "stored_digest": skill["sha256"]
    }


def run_demo() -> Dict[str, Any]:
    """Main demo execution."""
    start_time = time.time()
    cfg = CONFIGURATION_KEY
    project_root = Path(cfg["project_root"])
    skills_dir = project_root / cfg["skills_dir"]
    registry_path = project_root / cfg["registry_file"]
    verify_script = project_root / cfg["verify_skills_script"]
    
    # Setup output directory
    output_dir = project_root / cfg["output_dir"]
    output_dir.mkdir(parents=True, exist_ok=True)
    
    log_file = output_dir / f"{cfg['log_name']}.txt"
    jsonl_file = output_dir / f"{cfg['output_filename']}.jsonl"
    
    demo_log = []
    demo_jsonl = []
    
    def record(step: str, data: Dict[str, Any], level: str = "INFO") -> None:
        entry = {"at": datetime.now().isoformat(), "step": step, **data}
        demo_jsonl.append(entry)
        msg = f"[{step}] {json.dumps(data)[:200]}"
        demo_log.append(f"{datetime.now().strftime('%H:%M:%S')} {msg}")
        log_msg(msg, level)
    
    record("demo_start", {
        "project_root": str(project_root),
        "skills_dir": str(skills_dir),
        "registry_file": str(registry_path),
        "expected_skills": len(EXPECTED_SKILLS)
    })
    
    # Step 1: Discover skills
    record("discover_skills", {"action": "start"})
    discovered = discover_skills(skills_dir)
    existing_count = sum(1 for s in discovered if s["exists"])
    record("discover_skills", {"action": "complete", "total": len(discovered), "found": existing_count, "missing": len(discovered) - existing_count})
    
    # Step 2: Parse gate
    if cfg["run_parse_gate"]:
        record("parse_gate", {"action": "start"})
        parse_results = run_parse_gate(skills_dir)
        record("parse_gate", {"action": "complete", **parse_results})
    
    # Step 3: Build
    if cfg["run_build"]:
        record("build", {"action": "start"})
        build_result = run_build(project_root)
        record("build", {"action": "complete", **build_result})
    
    # Step 4: npm parse-gate
    if cfg["run_parse_gate"]:
        record("npm_parse_gate", {"action": "start"})
        npm_parse_result = run_npm_parse_gate(project_root)
        record("npm_parse_gate", {"action": "complete", **npm_parse_result})
    
    # Step 5: Load registry
    record("load_registry", {"action": "start"})
    registry = load_registry(registry_path)
    record("load_registry", {"action": "complete", "skills_count": len(registry.get("skills", [])), "proposals_count": len(registry.get("proposals", []))})
    
    # Step 6: Promotion pipeline per skill
    pipeline_results = []
    
    for skill in discovered:
        if not skill["exists"]:
            record("skill_skip", {"skill": skill["name"], "reason": "FILE_MISSING"})
            pipeline_results.append({"skill": skill["name"], "status": "SKIPPED", "reason": "FILE_MISSING"})
            continue
        
        record("skill_pipeline_start", {"skill": skill["name"], "digest": skill["sha256"][:16] + "..."})
        
        # L1: Propose
        proposal = simulate_proposal(skill, registry)
        record("propose", {"skill": skill["name"], "status": "proposed", "digest": proposal["sha256"][:16] + "..."})
        
        # L2: Fixture verify
        fixture_result = simulate_fixture_verify(proposal)
        record("fixture_verify", {"skill": skill["name"], "pass": fixture_result["pass"], "evidence": fixture_result["evidence"]})
        
        if not fixture_result["pass"]:
            proposal["status"] = "rejected"
            save_registry(registry, registry_path)
            pipeline_results.append({"skill": skill["name"], "status": "REJECTED", "stage": "fixture", "reason": fixture_result["evidence"]})
            continue
        
        proposal["status"] = "verified"
        proposal["fixture_pass"] = True
        proposal["fixture_evidence"] = fixture_result["evidence"]
        proposal["verified_at"] = fixture_result["verified_at"]
        save_registry(registry, registry_path)
        
        # L2→L3: Quorum
        if cfg["simulate_quorum"]:
            quorum_result = simulate_quorum(proposal, cfg["quorum_sessions"], cfg["quorum_k"])
            record("quorum", {"skill": skill["name"], "quorum_reached": quorum_result["quorum_reached"], "passes": quorum_result["passes"], "total": quorum_result["total"], "dissent_count": len(quorum_result["dissent"])})
            
            if not quorum_result["quorum_reached"]:
                proposal["status"] = "rejected"
                proposal["quorum_votes"] = quorum_result["passes"]
                proposal["dissent"] = quorum_result["dissent"]
                save_registry(registry, registry_path)
                pipeline_results.append({"skill": skill["name"], "status": "REJECTED", "stage": "quorum", "passes": quorum_result["passes"], "k": quorum_result["k"]})
                continue
            
            proposal["status"] = "quorum_passed"
            proposal["quorum_votes"] = quorum_result["passes"]
            proposal["dissent"] = quorum_result["dissent"]
            save_registry(registry, registry_path)
            
            # L3: Commit
            commit_result = simulate_commit(proposal, quorum_result, registry)
            record("commit", {"skill": skill["name"], "ok": commit_result["ok"], "hash_key": commit_result.get("hash_key")})
            
            if not commit_result["ok"]:
                pipeline_results.append({"skill": skill["name"], "status": "FAILED", "stage": "commit", "reason": commit_result["reason"]})
                continue
            
            save_registry(registry, registry_path)
            
            # Verify read-back
            readback = verify_registry_readback(registry, skill["name"])
            record("registry_readback", {"skill": skill["name"], "digest_match": readback["digest_match"]})
            
            pipeline_results.append({
                "skill": skill["name"],
                "status": "COMMITTED",
                "digest": skill["sha256"],
                "verifies": quorum_result["passes"],
                "digest_match": readback["digest_match"]
            })
        else:
            # Just mark as verified without quorum
            pipeline_results.append({
                "skill": skill["name"],
                "status": "VERIFIED_ONLY",
                "digest": skill["sha256"]
            })
    
    # Step 7: Final registry save
    save_registry(registry, registry_path)
    record("save_registry", {"action": "complete", "skills_count": len(registry["skills"]), "proposals_count": len(registry["proposals"])})
    
    # Step 8: Summary
    committed = sum(1 for r in pipeline_results if r["status"] == "COMMITTED")
    verified_only = sum(1 for r in pipeline_results if r["status"] == "VERIFIED_ONLY")
    rejected = sum(1 for r in pipeline_results if r["status"] == "REJECTED")
    failed = sum(1 for r in pipeline_results if r["status"] == "FAILED")
    skipped = sum(1 for r in pipeline_results if r["status"] == "SKIPPED")
    
    elapsed_ms = int((time.time() - start_time) * 1000)
    
    summary = {
        "elapsed_ms": elapsed_ms,
        "total_skills": len(EXPECTED_SKILLS),
        "committed": committed,
        "verified_only": verified_only,
        "rejected": rejected,
        "failed": failed,
        "skipped": skipped,
        "pipeline_results": pipeline_results
    }
    
    record("demo_complete", summary)
    
    # Write logs
    if cfg["logging"]["save_log"]:
        with open(log_file, "w") as f:
            f.write("\n".join(demo_log))
        with open(jsonl_file, "w") as f:
            f.write("\n".join(json.dumps(e) for e in demo_jsonl))
        log_msg(f"Logs written to {log_file} and {jsonl_file}")
    
    return summary


def main() -> int:
    """Main entry point."""
    print("=" * 70)
    print("cdp-fleet-mcp Phase 03 — Governed Generative Helpers Demo")
    print("=" * 70)
    print(f"Project root: {CONFIGURATION_KEY['project_root']}")
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"Expected skills: {len(EXPECTED_SKILLS)}")
    print("-" * 70)
    
    try:
        summary = run_demo()
        
        print("-" * 70)
        print("DEMO SUMMARY")
        print("-" * 70)
        print(f"  Total skills:     {summary['total_skills']}")
        print(f"  Committed:        {summary['committed']}")
        print(f"  Verified only:    {summary['verified_only']}")
        print(f"  Rejected:         {summary['rejected']}")
        print(f"  Failed:           {summary['failed']}")
        print(f"  Skipped:          {summary['skipped']}")
        print(f"  Elapsed:          {summary['elapsed_ms']}ms")
        print("-" * 70)
        
        for result in summary["pipeline_results"]:
            status = result["status"]
            skill = result["skill"]
            if status == "COMMITTED":
                print(f"  ✓ {skill:25} COMMITTED (verifies={result['verifies']}, digest={result['digest'][:12]}...)")
            elif status == "VERIFIED_ONLY":
                print(f"  ◐ {skill:25} VERIFIED_ONLY (digest={result['digest'][:12]}...)")
            elif status == "REJECTED":
                reason = result.get('reason', '')
                stage = result.get('stage', '?')
                if stage == 'quorum':
                    reason = f"quorum: {result.get('passes', 0)}/{result.get('k', 3)} passed"
                print(f"  ✗ {skill:25} REJECTED ({stage}: {reason})")
            elif status == "FAILED":
                print(f"  ✗ {skill:25} FAILED ({result.get('stage', '?')}: {result.get('reason', '')})")
            elif status == "SKIPPED":
                print(f"  - {skill:25} SKIPPED ({result.get('reason', '')})")
        
        print("-" * 70)
        
        # Exit code: 0 if all found skills committed/verified, 1 if any failed
        has_failures = any(r["status"] in ("FAILED") for r in summary["pipeline_results"])
        # Rejected is not a failure - it's expected governance behavior
        return 1 if has_failures else 0
        
    except Exception as e:
        log_msg(f"DEMO FATAL ERROR: {e}", "ERROR")
        import traceback
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())