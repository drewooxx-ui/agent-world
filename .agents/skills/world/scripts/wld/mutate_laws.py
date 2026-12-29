"""Empirical AST Mutation Testing (`wld mutate <world>`).
Replaces vanity proof grades with empirical law strength:
plants concrete single-point bugs into `src/` (comparison flips, boolean inversions,
arithmetic swaps, constant perturbations, dropped return guards), runs the World's
laws inside the OS sandbox against every mutant, and reports `% mutants killed`.
A vacuous `print("PASS")` law scores 0.0% automatically."""
from __future__ import annotations

import ast
import copy
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .core import diag, discover_worlds, resolve_src_paths
from .judge import run_world_laws

CMP_SWAPS = {
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

BOOL_SWAPS = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}

ARITH_SWAPS = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
}


def _generate_mutants_for_source(source: str, rel_file: str, max_mutants: int = 30) -> List[Dict[str, Any]]:
    tree = ast.parse(source, filename=rel_file)
    mutants: List[Dict[str, Any]] = []

    # Enumerate mutable AST sites by index
    sites: List[Tuple[int, str, int]] = []  # (node_index, kind, lineno)
    for idx, node in enumerate(ast.walk(tree)):
        lineno = getattr(node, "lineno", 0)
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in CMP_SWAPS:
            sites.append((idx, "cmp_flip", lineno))
        elif isinstance(node, ast.BoolOp) and type(node.op) in BOOL_SWAPS:
            sites.append((idx, "bool_flip", lineno))
        elif isinstance(node, ast.If):
            sites.append((idx, "negate_if", lineno))
        elif isinstance(node, ast.BinOp) and type(node.op) in ARITH_SWAPS:
            sites.append((idx, "arith_flip", lineno))
        elif isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            sites.append((idx, "int_bump", lineno))

    for idx, kind, lineno in sites[:max_mutants]:
        cloned = copy.deepcopy(tree)
        target = list(ast.walk(cloned))[idx]
        desc = ""
        if kind == "cmp_flip" and isinstance(target, ast.Compare):
            old_op = type(target.ops[0])
            new_op = CMP_SWAPS[old_op]
            target.ops[0] = new_op()
            desc = f"{old_op.__name__} -> {new_op.__name__}"
        elif kind == "bool_flip" and isinstance(target, ast.BoolOp):
            old_op = type(target.op)
            new_op = BOOL_SWAPS[old_op]
            target.op = new_op()
            desc = f"{old_op.__name__} -> {new_op.__name__}"
        elif kind == "negate_if" and isinstance(target, ast.If):
            target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
            desc = "negate if guard"
        elif kind == "arith_flip" and isinstance(target, ast.BinOp):
            old_op = type(target.op)
            new_op = ARITH_SWAPS[old_op]
            target.op = new_op()
            desc = f"{old_op.__name__} -> {new_op.__name__}"
        elif kind == "int_bump" and isinstance(target, ast.Constant):
            old_v = target.value
            new_v = 1 if old_v == 0 else old_v + 1
            target.value = new_v
            desc = f"const {old_v} -> {new_v}"
        else:
            continue

        ast.fix_missing_locations(cloned)
        try:
            mutated_src = ast.unparse(cloned)
        except Exception:
            continue
        if mutated_src != source:
            mutants.append({
                "file": rel_file,
                "line": lineno,
                "kind": kind,
                "description": desc,
                "mutated_source": mutated_src,
            })

    return mutants


def run_mutation_test(
    root: Path,
    world_id: str,
    max_mutants: int = 25,
    require_sandbox: bool = False,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check `wld map`.")}

    winfo = worlds[world_id]
    if not winfo["data"].get("laws", {}).get("invariants"):
        return {
            "ok": False,
            "world_id": world_id,
            "mutants_total": 0,
            "mutants_killed": 0,
            "mutants_survived": 0,
            "mutation_score": 0.0,
            "error": diag("ERR_NO_LAWS", "ERROR", world_id, f"World '{world_id}' has zero executable laws.", "Add semantic/property/FSM laws first."),
        }

    # Baseline check: original code MUST pass laws before mutating
    base_v, _ = run_world_laws(root, winfo, worlds=worlds, fast=False, use_cache=False, require_sandbox=require_sandbox)
    if base_v != "PASS":
        return {
            "ok": False,
            "world_id": world_id,
            "baseline_verdict": base_v,
            "mutation_score": 0.0,
            "error": diag("ERR_BASELINE_NOT_PASS", "ERROR", world_id, f"Baseline laws returned {base_v}; cannot compute mutation score.", "Fix failing laws first."),
        }

    # Collect Python source files
    py_files: List[Path] = []
    for sp in resolve_src_paths(root, winfo):
        if sp.is_file() and sp.suffix == ".py":
            py_files.append(sp)
        elif sp.is_dir():
            for f in sorted(sp.rglob("*.py")):
                if "__pycache__" not in f.parts:
                    py_files.append(f)

    all_mutants: List[Dict[str, Any]] = []
    for pf in py_files:
        rel = str(pf.relative_to(root)).replace("\\", "/")
        raw = pf.read_text(encoding="utf-8")
        rem = max_mutants - len(all_mutants)
        if rem <= 0:
            break
        all_mutants.extend(_generate_mutants_for_source(raw, rel, max_mutants=rem))

    if not all_mutants:
        return {
            "ok": True,
            "world_id": world_id,
            "mutants_total": 0,
            "mutants_killed": 0,
            "mutants_survived": 0,
            "mutation_score": None,
            "note": "No mutable Python AST sites found in src/.",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    tmp = Path(tempfile.mkdtemp(prefix="wld-mut-"))
    try:
        iso = tmp / "repo"
        shutil.copytree(root, iso, ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__"))
        iso_worlds = discover_worlds(iso)
        iso_winfo = iso_worlds[world_id]

        killed = 0
        survived: List[Dict[str, Any]] = []
        inconclusive = 0

        for idx, m in enumerate(all_mutants, start=1):
            target = iso / m["file"]
            orig_text = target.read_text(encoding="utf-8")
            try:
                target.write_text(m["mutated_source"], encoding="utf-8")
                v, _ = run_world_laws(iso, iso_winfo, worlds=iso_worlds, fast=False, use_cache=False, require_sandbox=require_sandbox)
                if v == "FAIL":
                    killed += 1
                elif v == "PASS":
                    survived.append({
                        "mutant_id": f"M-{idx:03d}",
                        "file": m["file"],
                        "line": m["line"],
                        "kind": m["kind"],
                        "description": m["description"],
                    })
                else:
                    inconclusive += 1
            finally:
                target.write_text(orig_text, encoding="utf-8")

        evaluated = killed + len(survived)
        score = round((killed / evaluated) * 100.0, 1) if evaluated > 0 else 0.0
        return {
            "ok": True,
            "world_id": world_id,
            "mutants_total": len(all_mutants),
            "mutants_killed": killed,
            "mutants_survived": len(survived),
            "mutants_inconclusive": inconclusive,
            "mutation_score": score,
            "surviving_mutants": survived,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
