"""Monotonic Quality Ratchet (`wld ratchet`).
Blocks PRs that drop law counts, drop mutation scores, increase compiler errors,
or spike cyclomatic complexity compared to a saved baseline or Git base-ref."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import diag, load_json, save_json, utc_now
from .evolve import run_trust_report
from .linter import run_full_check


def compute_snapshot(root: Path, with_mutation: bool = False) -> Dict[str, Any]:
    chk = run_full_check(root, update_cache=False, check_derive=False)
    trust = run_trust_report(root, with_mutation=with_mutation)["worlds"]
    worlds_snap: Dict[str, Any] = {}
    for wid, info in sorted(trust.items()):
        worlds_snap[wid] = {
            "laws_verdict": info["laws_verdict"],
            "laws_count": info["laws_count"],
            "mutation_score": info["mutation_score"],
            "max_complexity": info["max_complexity"],
        }
    return {
        "recorded_at": utc_now(),
        "total_errors": chk["errors"],
        "total_warnings": chk["warnings"],
        "worlds": worlds_snap,
    }


def _snapshot_from_git_ref(root: Path, base_ref: str, with_mutation: bool = False) -> Optional[Dict[str, Any]]:
    tmp = Path(tempfile.mkdtemp(prefix="wld-ratchet-base-"))
    try:
        arc = subprocess.run(["git", "archive", "--format=tar", base_ref], cwd=str(root), capture_output=True)
        if arc.returncode != 0:
            return None
        ext = subprocess.run(["tar", "-xf", "-"], cwd=str(tmp), input=arc.stdout, capture_output=True)
        if ext.returncode != 0:
            return None
        return compute_snapshot(tmp, with_mutation=with_mutation)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_ratchet(root: Path, base_ref: Optional[str] = None, save_baseline: bool = False, with_mutation: bool = False) -> Dict[str, Any]:
    curr = compute_snapshot(root, with_mutation=with_mutation)
    baseline_path = root / ".wld" / "ratchet_baseline.json"

    if save_baseline:
        save_json(baseline_path, curr)
        return {"ok": True, "action": "BASELINE_SAVED", "baseline_file": str(baseline_path.relative_to(root)), "snapshot": curr}

    base: Optional[Dict[str, Any]] = None
    source_label = "none"
    if base_ref:
        base = _snapshot_from_git_ref(root, base_ref, with_mutation=with_mutation)
        source_label = f"git:{base_ref}"
        if base is None:
            return {"ok": False, "errors": [diag("ERR_RATCHET_BASE_UNAVAILABLE", "ERROR", base_ref, f"Could not archive Git base-ref '{base_ref}'.", "Fetch base ref locally.")]}
    elif baseline_path.exists():
        base = load_json(baseline_path)
        source_label = str(baseline_path.relative_to(root))
    else:
        return {"ok": True, "action": "NO_BASELINE_YET", "message": "Run `wld ratchet --save` or pass `--base-ref <ref>`.", "current": curr}

    regressions: List[Dict[str, Any]] = []
    if curr["total_errors"] > base.get("total_errors", 0):
        regressions.append(diag("ERR_RATCHET_REGRESSION", "ERROR", "repo", f"Compiler errors increased: {curr['total_errors']} > base {base['total_errors']}.", "Fix new errors."))

    for wid, b_info in base.get("worlds", {}).items():
        if wid not in curr["worlds"]:
            continue
        c_info = curr["worlds"][wid]
        if c_info["laws_count"] < b_info.get("laws_count", 0):
            regressions.append(diag("ERR_RATCHET_LAW_REMOVED", "ERROR", wid, f"Executable law count dropped on '{wid}': {c_info['laws_count']} < base {b_info['laws_count']}.", "Never delete laws without approval."))
        b_mut = b_info.get("mutation_score")
        c_mut = c_info.get("mutation_score")
        if b_mut is not None and c_mut is not None and c_mut < b_mut:
            regressions.append(diag("ERR_RATCHET_MUTATION_DROP", "ERROR", wid, f"Mutation score dropped on '{wid}': {c_mut}% < base {b_mut}%.", "Strengthen laws to kill surviving mutants."))
        if c_info["max_complexity"] > max(b_info.get("max_complexity", 0) + 5, 25):
            regressions.append(diag("ERR_RATCHET_COMPLEXITY_SPIKE", "ERROR", wid, f"Max cyclomatic complexity spiked on '{wid}': {c_info['max_complexity']} vs base {b_info.get('max_complexity', 0)}.", "Decompose complex functions."))

    return {
        "ok": len(regressions) == 0,
        "ratchet": "PASS" if len(regressions) == 0 else "REGRESSION_BLOCKED",
        "compared_against": source_label,
        "regressions": regressions,
        "current": curr,
    }
