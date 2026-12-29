"""Self-Evolution, Sandboxed Bake-Off Engine, Empirical Trust Report (Mutation Scores),
Failing-Repro Fault Capture, Trace Archiving, Cost-per-Pass Distillation & Schema Migrations."""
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
from .core import diag, discover_archetypes, discover_tasks, discover_verdicts, discover_worlds, load_json, save_json, utc_now
from .drift import run_drift_check
from .judge import run_world_laws
from .linter import run_full_check
from .mutate_laws import run_mutation_test
from .sandbox import detect_sandbox_backend, run_sandboxed_shell

HARNESS_COMPONENTS = ["agents_md", "skill_doc", "archetype", "law_sensor", "lexicon", "cli_physics", "task_routing"]


def add_fault_law(
    root: Path,
    world_id: str,
    fault_id: str,
    statement: str,
    repro_cmd: Optional[str] = None,
    script_file: Optional[str] = None,
    verify_fails_on: Optional[str] = None,
) -> Dict[str, Any]:
    """Capture a discovered bug as a permanent fault law.
    Refuses vacuous stubs: requires either `--cmd` or `--script-file`.
    If `--verify-fails-on <buggy_src_dir>` is provided, mechanically proves the new
    fault law FAILS on the buggy source before accepting it."""
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check `wld map`.")}
    if not repro_cmd and not script_file:
        return {
            "ok": False,
            "error": diag(
                "ERR_VACUOUS_FAULT_REFUSED", "ERROR", fault_id,
                "Refusing to create a vacuous stub fault law without a real reproducer.",
                "Provide `--cmd '<repro command>'` or `--script-file path/to/repro.py` (optionally with `--verify-fails-on <buggy_src_dir>`).",
            ),
        }

    winfo = worlds[world_id]
    wdir: Path = winfo["path"]
    wdata = winfo["data"]
    if fault_id in {inv.get("id") for inv in wdata.get("laws", {}).get("invariants", [])}:
        return {"ok": False, "error": diag("ERR_DUPLICATE_FAULT_ID", "ERROR", fault_id, f"Fault '{fault_id}' already exists.", "Pick a unique id.")}

    fault_rel: Optional[str] = None
    if script_file:
        sp = Path(script_file).resolve()
        if not sp.exists():
            return {"ok": False, "error": diag("ERR_MISSING_REPRO_SCRIPT", "ERROR", script_file, f"Repro script '{script_file}' not found.", "Provide an existing script.")}
        fault_rel = f"laws/faults/{fault_id.lower().replace(' ', '_')}.py"
        fpath = wdir / fault_rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sp, fpath)
        enforcement = f"fault:python {fault_rel}"
        test_cmd = f"python {fault_rel}"
    else:
        enforcement = f"fault:{repro_cmd}"
        test_cmd = str(repro_cmd)

    repro_verified = False
    if verify_fails_on:
        buggy_dir = Path(verify_fails_on).resolve()
        if not buggy_dir.exists():
            return {"ok": False, "error": diag("ERR_MISSING_BUGGY_SRC", "ERROR", verify_fails_on, "Buggy source directory not found.", "Pass valid `--verify-fails-on`.")}
        tmp = Path(tempfile.mkdtemp(prefix="wld-repro-"))
        try:
            iso = tmp / "repo"
            shutil.copytree(root, iso, ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__"))
            iso_wdir = (iso / winfo["rel_path"]) if winfo["rel_path"] != "." else iso
            iso_src = iso_wdir / "src"
            if iso_src.exists():
                shutil.rmtree(iso_src)
            shutil.copytree(buggy_dir, iso_src)
            if fault_rel:
                (iso_wdir / fault_rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(wdir / fault_rel, iso_wdir / fault_rel)
            sres = run_sandboxed_shell(test_cmd, cwd=iso_wdir, needs=wdata.get("needs", []), tainted_input=bool(wdata.get("tainted_input", False)))
            if sres["verdict"] != "FAIL":
                if fault_rel and (wdir / fault_rel).exists():
                    (wdir / fault_rel).unlink()
                return {
                    "ok": False,
                    "error": diag(
                        "ERR_REPRO_DID_NOT_FAIL", "ERROR", fault_id,
                        f"Fault law '{fault_id}' returned {sres['verdict']} on buggy source '{verify_fails_on}' (expected FAIL).",
                        "Tighten the fault test so it actually catches the bug before registering.",
                    ),
                }
            repro_verified = True
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    wdata.setdefault("laws", {}).setdefault("invariants", []).append({
        "id": fault_id, "statement": statement, "enforcement": enforcement, "class": "fault", "repro_verified": repro_verified, "added_at": utc_now(),
    })
    save_json(winfo["file"], wdata)
    derive_worlds(root, target_world=world_id, check_only=False)
    return {"ok": True, "world_id": world_id, "fault_id": fault_id, "enforcement": enforcement, "fault_file": fault_rel, "repro_verified": repro_verified}


def record_trace(root: Path, task_id: str, component: str, outcome: str, summary: str, artifact_ref: str = "") -> Dict[str, Any]:
    if component not in HARNESS_COMPONENTS:
        return {"ok": False, "error": diag("ERR_INVALID_COMPONENT", "ERROR", component, f"Component must be in {HARNESS_COMPONENTS}.", "Pick valid component.")}
    tdir = root / "traces" / task_id
    tdir.mkdir(parents=True, exist_ok=True)
    ts = utc_now().replace(":", "-")
    tfile = tdir / f"{ts}.{component}.json"
    rec = {"schema_version": "5.0", "task_id": task_id, "component": component, "outcome": outcome, "summary": summary, "artifact_ref": artifact_ref, "recorded_at": utc_now()}
    save_json(tfile, rec)
    return {"ok": True, "trace_file": str(tfile.relative_to(root)), "trace": rec}


def run_distill(root: Path) -> Dict[str, Any]:
    verdicts = discover_verdicts(root)
    stats: Dict[str, Dict[str, Any]] = {}
    for _tid, v in verdicts.items():
        key = f"{v.get('model', 'unknown')}::{v.get('harness', 'unknown')}"
        rec = stats.setdefault(key, {
            "model": v.get("model", "unknown"), "harness": v.get("harness", "unknown"),
            "runs": 0, "pass": 0, "fail": 0, "inconclusive": 0,
            "total_tokens": 0, "total_cost_usd": 0.0, "_total_ms": 0.0,
        })
        rec["runs"] += 1
        vd = v.get("verdict")
        if vd == "PASS":
            rec["pass"] += 1
        elif vd == "FAIL":
            rec["fail"] += 1
        else:
            rec["inconclusive"] += 1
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
    existing = load_json(reliability_path) if reliability_path.exists() else {"schema_version": "5.0"}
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


def run_trust_report(root: Path, with_mutation: bool = False, max_mutants: int = 15) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    archetypes = discover_archetypes(root)
    backend = detect_sandbox_backend()
    report: Dict[str, Any] = {}

    for wid, winfo in sorted(worlds.items()):
        w = winfo["data"]
        aud = audit_world_source(root, wid, worlds, archetypes)
        verdict, checks = run_world_laws(root, winfo, worlds=worlds, fast=False, use_cache=True)
        invs = w.get("laws", {}).get("invariants", [])
        fsm_checks = [c for c in checks if c.get("kind") == "model_check"]
        fsm_bound = any(c.get("status") == "MODEL_TESTED_WITH_SRC" for c in fsm_checks)

        mut_score: Optional[float] = None
        mut_killed = 0
        mut_total = 0
        if with_mutation and invs and verdict == "PASS" and aud["loc"] > 0 and wid != "wld-kernel":
            mres = run_mutation_test(root, wid, max_mutants=max_mutants)
            if mres.get("ok"):
                mut_score = mres.get("mutation_score")
                mut_killed = mres.get("mutants_killed", 0)
                mut_total = mres.get("mutants_total", 0)

        blind_spots: List[str] = []
        if not invs:
            blind_spots.append("No executable laws declared (container World or unverified).")
        if backend != "bwrap":
            blind_spots.append("OS kernel sandbox (bubblewrap) inactive in this environment.")
        if mut_score is None and invs and aud["loc"] > 0:
            blind_spots.append("Mutation score not yet measured (run `wld mutate <world>` or `wld trust-report --with-mutation`).")
        elif mut_score is not None and mut_score < 80.0:
            blind_spots.append(f"Low mutation score ({mut_score}%): laws missed surviving mutants.")
        if w.get("zone") == "A" and not w.get("children") and not fsm_bound:
            blind_spots.append("Zone A leaf has no source-bound model-based state test.")

        report[wid] = {
            "zone": w.get("zone"),
            "laws_verdict": verdict,
            "laws_count": len(invs),
            "sandbox_backend": backend,
            "model_tested_with_src": fsm_bound,
            "mutation_score": mut_score,
            "mutants_killed": mut_killed,
            "mutants_total": mut_total,
            "lint_warnings": aud["errors"] + aud["warnings"],
            "loc": aud["loc"],
            "max_complexity": aud["max_cyclomatic_complexity"],
            "explicit_blind_spots": blind_spots,
        }

    return {"ok": True, "generated_at": utc_now(), "sandbox_backend": backend, "worlds": report}


def run_bakeoff(root: Path, world_id: str, candidate_dirs: List[str], require_sandbox: bool = False) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check `wld map`.")}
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
            shutil.copytree(root, iso, ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__"))
            target_src = (iso / wrel / "src") if wrel != "." else (iso / "src")
            if target_src.exists():
                shutil.rmtree(target_src)
            shutil.copytree(cpath, target_src)

            iso_worlds = discover_worlds(iso)
            iso_archs = discover_archetypes(iso)
            t0 = time.perf_counter()
            aud = audit_world_source(iso, world_id, iso_worlds, iso_archs)
            verdict, checks = run_world_laws(iso, iso_worlds[world_id], worlds=iso_worlds, fast=False, use_cache=False, require_sandbox=require_sandbox)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            hard_secret = any(f["code"] == "ERR_HARDCODED_SECRET" for f in aud["findings"])
            passed = (verdict == "PASS") and (not hard_secret)

            results.append({
                "candidate": cpath.name,
                "path": str(cpath),
                "ok": passed,
                "laws_verdict": verdict,
                "lint_warnings": aud["errors"] + aud["warnings"],
                "duration_ms": elapsed_ms,
                "loc": aud["loc"],
                "max_complexity": aud["max_cyclomatic_complexity"],
                "checks_summary": [{"id": c["id"], "verdict": c["verdict"]} for c in checks],
            })
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    passing = [r for r in results if r.get("ok")]
    passing.sort(key=lambda r: (r["duration_ms"], r["lint_warnings"], r["max_complexity"], r["loc"]))
    failing = [r for r in results if not r.get("ok")]
    return {
        "ok": len(passing) > 0,
        "world_id": world_id,
        "winner": passing[0]["candidate"] if passing else None,
        "candidates_evaluated": len(results),
        "ranked": passing + failing,
    }


def run_evolve_check(root: Path, run_tests: bool = True, update_baseline: bool = False) -> Dict[str, Any]:
    t0 = time.perf_counter()
    chk = run_full_check(root, update_cache=False, check_derive=True)
    drift = run_drift_check(root)
    worlds = discover_worlds(root)

    world_law_runs: Dict[str, Any] = {}
    laws_passed = 0
    laws_failed = 0
    for wid, winfo in sorted(worlds.items()):
        verdict, checks = run_world_laws(root, winfo, worlds=worlds, fast=False, use_cache=False)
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
            cwd=str(root), capture_output=True, text=True, timeout=180,
        )
        unit_ok = proc.returncode == 0
        unit_test_res = {"ok": unit_ok, "exit_code": proc.returncode, "stderr_tail": proc.stderr[-1200:]}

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
        "check_ok": chk["ok"], "check_errors": chk["errors"],
        "drift_ok": drift["ok"], "drift_errors": drift["errors"],
        "sandbox_backend": detect_sandbox_backend(),
        "laws_passed": laws_passed, "laws_failed": laws_failed,
        "unit_tests": unit_test_res, "regressions": regressions,
        "world_laws": world_law_runs, "duration_ms": duration_ms,
    }


def run_migrate(root: Path) -> Dict[str, Any]:
    migrated: List[str] = []
    for _wid, info in discover_worlds(root).items():
        w = info["data"]
        changed = False
        if w.get("schema_version") != "5.0":
            w["schema_version"] = "5.0"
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
        if t.get("schema_version") != "5.0":
            t["schema_version"] = "5.0"
            save_json(tinfo["file"], t)
            migrated.append(tinfo["rel_path"])
    return {"ok": True, "migrated_files": migrated}
