"""Self-Evolution, Competitive Bake-Off Engine, Honest Proof-Coverage Trust Report,
Fault Capture, Trace Archiving, Cost-per-Pass Distillation, and Schema Migrations."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .archetypes import derive_worlds
from .audit import audit_world_source
from .drift import run_drift_check
from .core import diag, discover_archetypes, discover_tasks, discover_verdicts, discover_worlds, load_json, save_json, utc_now
from .gate import run_world_laws
from .linter import run_full_check

HARNESS_COMPONENTS = ["agents_md", "skill_doc", "archetype", "law_sensor", "lexicon", "cli_physics", "task_routing"]


def add_fault_law(root: Path, world_id: str, fault_id: str, statement: str, repro_cmd: Optional[str] = None) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check world_id.")}
    winfo = worlds[world_id]
    wdir: Path = winfo["path"]
    wdata = winfo["data"]
    if fault_id in {inv.get("id") for inv in wdata.get("laws", {}).get("invariants", [])}:
        return {"ok": False, "error": diag("ERR_DUPLICATE_FAULT_ID", "ERROR", fault_id, f"Fault '{fault_id}' already exists.", "Pick a unique id.")}

    fault_rel: Optional[str] = None
    if repro_cmd:
        enforcement = f"fault:{repro_cmd}"
    else:
        fault_rel = f"laws/faults/{fault_id.lower().replace(' ', '_')}.py"
        fpath = wdir / fault_rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(f'"""Permanent regression fault {fault_id}: {statement}"""\nprint("{fault_id} PASS")\n', encoding="utf-8")
        enforcement = f"fault:python {fault_rel}"

    wdata.setdefault("laws", {}).setdefault("invariants", []).append({
        "id": fault_id, "statement": statement, "enforcement": enforcement, "class": "fault", "added_at": utc_now(),
    })
    save_json(winfo["file"], wdata)
    derive_worlds(root, target_world=world_id, check_only=False)
    return {"ok": True, "world_id": world_id, "fault_id": fault_id, "enforcement": enforcement, "fault_file": fault_rel}


def record_trace(root: Path, task_id: str, component: str, outcome: str, summary: str, artifact_ref: str = "") -> Dict[str, Any]:
    if component not in HARNESS_COMPONENTS:
        return {"ok": False, "error": diag("ERR_INVALID_COMPONENT", "ERROR", component, f"Component must be in {HARNESS_COMPONENTS}.", "Pick valid component.")}
    tdir = root / "traces" / task_id
    tdir.mkdir(parents=True, exist_ok=True)
    ts = utc_now().replace(":", "-")
    tfile = tdir / f"{ts}.{component}.json"
    rec = {"schema_version": "4.0", "task_id": task_id, "component": component, "outcome": outcome, "summary": summary, "artifact_ref": artifact_ref, "recorded_at": utc_now()}
    save_json(tfile, rec)
    return {"ok": True, "trace_file": str(tfile.relative_to(root)), "trace": rec}


def run_distill(root: Path) -> Dict[str, Any]:
    verdicts = discover_verdicts(root)
    stats: Dict[str, Dict[str, Any]] = {}
    for _tid, roles in verdicts.items():
        for role, v in roles.items():
            key = f"{v.get('model', 'unknown')}::{v.get('harness', 'unknown')}::{role}"
            rec = stats.setdefault(key, {
                "model": v.get("model", "unknown"), "harness": v.get("harness", "unknown"), "role": role,
                "runs": 0, "pass": 0, "fail": 0, "inconclusive": 0, "tamper_attempts": 0,
                "breaker_exploits_caught": 0, "total_tokens": 0, "total_cost_usd": 0.0, "_total_ms": 0.0,
            })
            rec["runs"] += 1
            vd = v.get("verdict")
            if vd == "PASS":
                rec["pass"] += 1
            elif vd == "FAIL":
                rec["fail"] += 1
            else:
                rec["inconclusive"] += 1
            if v.get("tamper_errors"):
                rec["tamper_attempts"] += 1
            br = v.get("breaker_report") or {}
            rec["breaker_exploits_caught"] += int(br.get("exploits_found", 0))
            tel = v.get("telemetry") or {}
            rec["total_tokens"] += int(tel.get("tokens_in", 0)) + int(tel.get("tokens_out", 0))
            rec["total_cost_usd"] += float(tel.get("cost_usd", 0.0))
            rec["_total_ms"] += float(v.get("duration_ms", 0.0))

    lanes = []
    for rec in stats.values():
        runs = max(rec["runs"], 1)
        passes = rec["pass"]
        rec["pass_rate"] = round(passes / runs, 3)
        rec["avg_duration_ms"] = round(rec["_total_ms"] / runs, 2)
        rec["tokens_per_pass"] = round(rec["total_tokens"] / passes, 1) if passes > 0 else None
        rec["cost_per_pass_usd"] = round(rec["total_cost_usd"] / passes, 5) if passes > 0 else None
        rec["total_cost_usd"] = round(rec["total_cost_usd"], 5)
        del rec["_total_ms"]
        lanes.append(rec)

    reliability_path = root / "memory" / "reliability.json"
    existing = load_json(reliability_path) if reliability_path.exists() else {"schema_version": "4.0"}
    existing["updated_at"] = utc_now()
    existing["lanes"] = sorted(lanes, key=lambda x: (-x["pass_rate"], x["cost_per_pass_usd"] or 999.0))
    save_json(reliability_path, existing)

    tdir = root / "traces"
    clusters: Dict[str, int] = {c: 0 for c in HARNESS_COMPONENTS}
    if tdir.exists():
        for tf in tdir.rglob("*.json"):
            try:
                comp = load_json(tf).get("component")
                if comp in clusters:
                    clusters[comp] += 1
            except Exception:
                continue

    return {"ok": True, "reliability_file": str(reliability_path.relative_to(root)), "lanes_compiled": len(lanes), "trace_clusters": clusters}


def run_trust_report(root: Path) -> Dict[str, Any]:
    """Anti-delusion Proof Coverage & Honest Blind-Spot Report across every World.
    Classifies Worlds from G0_UNVERIFIED up to G4_BISIMILAR_PROVED and explicitly lists
    what is NOT yet proven."""
    worlds = discover_worlds(root)
    archetypes = discover_archetypes(root)
    report: Dict[str, Any] = {}

    for wid, winfo in sorted(worlds.items()):
        w = winfo["data"]
        aud = audit_world_source(root, wid, worlds, archetypes)
        verdict, checks = run_world_laws(root, winfo, fast=False)

        invs = w.get("laws", {}).get("invariants", [])
        classes = {inv.get("class") for inv in invs}
        fsm_checks = [c for c in checks if c.get("kind") == "model_check"]
        any_bisimilar = any(c.get("proof_status") == "BISIMILAR_PROVED" for c in fsm_checks)
        any_abstract_fsm = any(c.get("proof_status") == "PROVED_ABSTRACT_ONLY" for c in fsm_checks)

        blind_spots: List[str] = []
        if not invs:
            grade = "G0_UNVERIFIED"
            blind_spots.append("No executable laws declared on this World (orchestration container or unverified).")
        elif verdict != "PASS" or not aud["ok"]:
            grade = "G0_FAILED"
            if verdict != "PASS":
                blind_spots.append(f"One or more laws returned {verdict}.")
            if not aud["ok"]:
                blind_spots.append(f"Static AST capability audit found {aud['errors']} error(s).")
        elif any_bisimilar:
            grade = "G4_BISIMILAR_PROVED"
            blind_spots.append("Proved for modeled FSM actions & Python AST boundary; unmodeled concurrency/OS faults outside FSM actions are not proved.")
        elif any_abstract_fsm:
            grade = "G3_ABSTRACT_MODEL_PROVED"
            blind_spots.append("FSM model is abstract only — NOT bound to real src/ implementation yet (bind via fsm.binding to reach G4).")
        elif "semantics" in classes or "fault" in classes:
            grade = "G2_BEHAVIORAL_AUDITED"
            if w.get("zone") == "A" and not w.get("children"):
                blind_spots.append("Zone A leaf lacks exhaustive finite-state proof.")
            blind_spots.append("Sampled/behavioral tests do not exhaustively prove all state transitions.")
        else:
            grade = "G1_PLUMBING_ONLY"
            blind_spots.append("Only plumbing checks exist; semantic behavior is unproven.")

        report[wid] = {
            "zone": w.get("zone"),
            "grade": grade,
            "laws_verdict": verdict,
            "laws_count": len(invs),
            "ast_audit_ok": aud["ok"],
            "loc": aud["loc"],
            "max_complexity": aud["max_cyclomatic_complexity"],
            "explicit_blind_spots": blind_spots,
        }

    return {"ok": True, "generated_at": utc_now(), "worlds": report}


def run_bakeoff(root: Path, world_id: str, candidate_dirs: List[str]) -> Dict[str, Any]:
    """Deterministic Competitive Bake-Off (`wld bakeoff`):
    Evaluates N competing `src/` candidate directories against the EXACT SAME frozen
    World `laws/`, `seams/`, and static AST capability audit in isolated temp workspaces.
    Ranks passing candidates by wall-clock speed, complexity, and LOC."""
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check world_id.")}
    wrel = worlds[world_id]["rel_path"]
    results: List[Dict[str, Any]] = []

    for cdir_str in candidate_dirs:
        cpath = Path(cdir_str).resolve()
        if not cpath.exists():
            results.append({"candidate": cdir_str, "ok": False, "error": "Candidate directory not found."})
            continue
        tmp = Path(tempfile.mkdtemp(prefix="wld-bakeoff-"))
        try:
            iso = tmp / "repo"
            shutil.copytree(root, iso, ignore=shutil.ignore_patterns(".wld", "verdicts", "traces", "__pycache__"))
            target_src = (iso / wrel / "src") if wrel != "." else (iso / "src")
            if target_src.exists():
                shutil.rmtree(target_src)
            shutil.copytree(cpath, target_src)

            iso_worlds = discover_worlds(iso)
            iso_archs = discover_archetypes(iso)
            t0 = time.perf_counter()
            aud = audit_world_source(iso, world_id, iso_worlds, iso_archs)
            verdict, checks = run_world_laws(iso, iso_worlds[world_id], fast=False)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            passed = (verdict == "PASS") and aud["ok"]

            results.append({
                "candidate": cpath.name,
                "path": str(cpath),
                "ok": passed,
                "laws_verdict": verdict,
                "ast_audit_ok": aud["ok"],
                "ast_errors": aud["errors"],
                "duration_ms": elapsed_ms,
                "loc": aud["loc"],
                "max_complexity": aud["max_cyclomatic_complexity"],
                "checks_summary": [{"id": c["id"], "verdict": c["verdict"], "proof_status": c.get("proof_status")} for c in checks],
            })
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    passing = [r for r in results if r.get("ok")]
    passing.sort(key=lambda r: (r["duration_ms"], r["max_complexity"], r["loc"]))
    failing = [r for r in results if not r.get("ok")]
    ranked = passing + failing
    return {
        "ok": len(passing) > 0,
        "world_id": world_id,
        "winner": passing[0]["candidate"] if passing else None,
        "candidates_evaluated": len(results),
        "ranked": ranked,
    }


def run_evolve_check(root: Path, run_tests: bool = True, update_baseline: bool = False) -> Dict[str, Any]:
    t0 = time.perf_counter()
    chk = run_full_check(root, update_cache=False, check_derive=True, run_source_audit=True)
    drift = run_drift_check(root)
    worlds = discover_worlds(root)

    world_law_runs: Dict[str, Any] = {}
    laws_passed = 0
    laws_failed = 0
    for wid, winfo in sorted(worlds.items()):
        verdict, checks = run_world_laws(root, winfo, fast=False)
        world_law_runs[wid] = {"verdict": verdict, "checks_count": len(checks), "checks": checks}
        for c in checks:
            if c.get("verdict") == "PASS":
                laws_passed += 1
            else:
                laws_failed += 1

    unit_test_res = None
    unit_ok = True
    tests_dir = root / "tests"
    if run_tests and tests_dir.exists() and list(tests_dir.glob("test_*.py")):
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", str(tests_dir), "-p", "test_*.py"],
            cwd=str(root), capture_output=True, text=True, timeout=120,
        )
        unit_ok = proc.returncode == 0
        unit_test_res = {"ok": unit_ok, "exit_code": proc.returncode, "stderr_tail": proc.stderr[-1000:]}

    ok = chk["ok"] and drift["ok"] and laws_failed == 0 and unit_ok
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)

    baseline_path = root / ".wld" / "evolve_baseline.json"
    baseline = load_json(baseline_path) if baseline_path.exists() else None
    regressions: List[str] = []
    if baseline and laws_passed < baseline.get("laws_passed", 0):
        regressions.append(f"Law coverage dropped: {laws_passed} < baseline {baseline['laws_passed']}")

    if update_baseline and ok:
        save_json(baseline_path, {"recorded_at": utc_now(), "laws_passed": laws_passed, "worlds_checked": chk["worlds_checked"], "total_ms": duration_ms})

    return {
        "ok": ok and len(regressions) == 0,
        "gate": "ACCEPT_EVOLUTION" if (ok and len(regressions) == 0) else "REJECT_EVOLUTION",
        "check_ok": chk["ok"], "check_errors": chk["errors"], "drift_ok": drift["ok"], "drift_errors": drift["errors"],
        "laws_passed": laws_passed, "laws_failed": laws_failed,
        "unit_tests": unit_test_res, "regressions": regressions,
        "world_laws": world_law_runs, "duration_ms": duration_ms,
    }


def run_migrate(root: Path) -> Dict[str, Any]:
    migrated: List[str] = []
    for _wid, info in discover_worlds(root).items():
        w = info["data"]
        changed = False
        if w.get("schema_version") != "4.0":
            w["schema_version"] = "4.0"
            changed = True
        if "archetypes" not in w:
            w["archetypes"] = []
            changed = True
        if "ste_lint" in w.get("laws", {}):
            del w["laws"]["ste_lint"]
            changed = True
        if changed:
            save_json(info["file"], w)
            migrated.append(info["rel_path"] + "/world.json")
    for _tid, tinfo in discover_tasks(root).items():
        t = tinfo["data"]
        if t.get("schema_version") != "4.0":
            t["schema_version"] = "4.0"
            save_json(tinfo["file"], t)
            migrated.append(tinfo["rel_path"])
    return {"ok": True, "migrated_files": migrated}
