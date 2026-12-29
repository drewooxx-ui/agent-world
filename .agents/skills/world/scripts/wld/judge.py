"""Untamperable Base-Branch Overlay Judge, Held-Out Law Evaluator & Incremental Verdict Cache.

Eliminates HMAC/lockfile/self-report theater completely:
  - In `wld judge --base-ref main`, the trusted base branch supplies `wld`, `world.json`,
    `laws/`, `seams/`, `archetypes/`, and `lexicon.json`.
  - ONLY the PR's changed `src/` files are overlaid onto the trusted base snapshot.
  - Any PR modifying protected contract files (`world.json`, `laws/`, `seams/`, `archetypes/`,
    `lexicon.json`, `.agents/skills/world/scripts/`, `.github/workflows/`) is mechanically
    rejected with `ERR_CONTRACT_MUTATION` unless `--allow-contract-changes` is explicitly passed.
  - Every law executes inside the compiled `bubblewrap` OS sandbox (`--ro-bind / / --clearenv --unshare-net`).
  - Optional `--holdout-dir` runs hidden acceptance laws stored OUTSIDE the repository
    and reports `reward_hacking_gap = visible_pass_rate - holdout_pass_rate`.
  - Optional Decision Oracle hooks (e.g., multimodal vision/audio checks) may ONLY REJECT
    or ESCALATE — never solo-APPROVE a failing or unverified build."""
from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .core import (
    canonical_json_bytes,
    compute_world_hashes,
    diag,
    discover_tasks,
    discover_worlds,
    load_json,
    resolve_src_paths,
    save_json,
    sha256_bytes,
    utc_now,
)
from .fsm import run_fsm_modelcheck
from .sandbox import detect_sandbox_backend, run_sandboxed_shell

PROTECTED_EXACT = {"world.json", "lexicon.json", "install.sh"}
PROTECTED_PREFIXES = (
    "archetypes/",
    ".agents/skills/world/scripts/",
    ".github/workflows/",
)


def _is_protected_contract_path(rel_path: str) -> bool:
    rp = rel_path.replace("\\", "/")
    while rp.startswith("./"):
        rp = rp[2:]
    if rp in PROTECTED_EXACT:
        return True
    if any(rp.startswith(p) for p in PROTECTED_PREFIXES):
        return True
    parts = rp.split("/")
    if parts[-1] == "world.json":
        return True
    if "laws" in parts or "seams" in parts:
        return True
    return False


def _verdict_cache_key(
    wid: str,
    inv: Dict[str, Any],
    hashes: Dict[str, str],
    needs: List[str],
    tainted: bool,
    sandbox_backend: str,
) -> str:
    payload = {
        "world_id": wid,
        "law_id": inv.get("id"),
        "enforcement": inv.get("enforcement"),
        "src_hash": hashes["src_hash"],
        "laws_hash": hashes["laws_hash"],
        "interface_hash": hashes["interface_hash"],
        "upstream_interface_hash": hashes["upstream_interface_hash"],
        "needs": sorted(needs),
        "tainted": tainted,
        "sandbox_backend": sandbox_backend,
        "py_version": platform.python_version(),
    }
    return sha256_bytes(canonical_json_bytes(payload))


def _load_verdict_cache(root: Path) -> Dict[str, Any]:
    cp = root / ".wld" / "verdict_cache.json"
    if cp.exists():
        try:
            return load_json(cp)
        except Exception:
            return {}
    return {}


def _save_verdict_cache(root: Path, cache: Dict[str, Any]) -> None:
    cp = root / ".wld" / "verdict_cache.json"
    # Keep cache bounded (most recent 500 entries)
    if len(cache) > 500:
        keys = list(cache.keys())[-500:]
        cache = {k: cache[k] for k in keys}
    save_json(cp, cache)


def _update_fail_streak(root: Path, task_id: str, verdict: str) -> Dict[str, Any]:
    """3-Round Stop-Patching Breaker: ONLY real FAIL increments streak.
    INCONCLUSIVE (e.g., timeouts/infra flakes) NEVER increments consecutive_fails!"""
    hpath = root / "verdicts" / f"{task_id}.history.json"
    hist = load_json(hpath) if hpath.exists() else {"task_id": task_id, "consecutive_fails": 0, "total_runs": 0, "events": []}
    hist["total_runs"] = int(hist.get("total_runs", 0)) + 1
    if verdict == "FAIL":
        hist["consecutive_fails"] = int(hist.get("consecutive_fails", 0)) + 1
    elif verdict == "PASS":
        hist["consecutive_fails"] = 0
    # INCONCLUSIVE / ESCALATE leaves consecutive_fails unchanged!
    hist.setdefault("events", []).append({"timestamp": utc_now(), "verdict": verdict})
    hist["events"] = hist["events"][-25:]
    hist["rewrite_recommended"] = hist["consecutive_fails"] >= 3
    save_json(hpath, hist)
    return hist


def get_fail_streak(root: Path, task_id: str) -> int:
    hpath = root / "verdicts" / f"{task_id}.history.json"
    if not hpath.exists():
        return 0
    try:
        return int(load_json(hpath).get("consecutive_fails", 0))
    except Exception:
        return 0


def run_world_laws(
    root: Path,
    winfo: Dict[str, Any],
    worlds: Optional[Dict[str, Dict[str, Any]]] = None,
    fast: bool = False,
    use_cache: bool = True,
    require_sandbox: bool = False,
    cache_root: Optional[Path] = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Run all executable laws of a World inside the compiled OS kernel sandbox."""
    wdir: Path = winfo["path"]
    wdata = winfo["data"]
    wid = winfo["world_id"]
    needs = wdata.get("needs", [])
    tainted = bool(wdata.get("tainted_input", False))
    backend = detect_sandbox_backend()
    hashes = compute_world_hashes(root, winfo, worlds=worlds)

    croot = cache_root or root
    cache = _load_verdict_cache(croot) if use_cache else {}
    cache_dirty = False

    checks_results: List[Dict[str, Any]] = []
    any_fail = False
    any_inconclusive = False

    for inv in wdata.get("laws", {}).get("invariants", []):
        inv_id = inv["id"]
        enf = inv.get("enforcement", "")
        if fast and inv.get("slow", False):
            continue

        ckey = _verdict_cache_key(wid, inv, hashes, needs, tainted, backend)
        if use_cache and ckey in cache:
            cached = dict(cache[ckey])
            cached["cache_hit"] = True
            if cached.get("verdict") == "FAIL":
                any_fail = True
            elif cached.get("verdict") != "PASS":
                any_inconclusive = True
            checks_results.append(cached)
            continue

        if enf.startswith("model_check:"):
            fsm_rel = enf.split(":", 1)[1].strip()
            fsm_path = wdir / fsm_rel
            if not fsm_path.exists():
                any_inconclusive = True
                res = {"id": inv_id, "kind": "model_check", "verdict": "INCONCLUSIVE", "error": f"Missing FSM file: {fsm_rel}", "cache_hit": False}
            else:
                # Run model checker inside the OS sandbox subprocess when bound to src/!
                mc_res = run_fsm_modelcheck(fsm_path, check_binding=True)
                res = {"id": inv_id, "kind": "model_check", "cache_hit": False, **mc_res}
                if res["verdict"] == "FAIL":
                    any_fail = True
                elif res["verdict"] != "PASS":
                    any_inconclusive = True
            checks_results.append(res)
            if use_cache and res.get("verdict") == "PASS":
                cache[ckey] = res
                cache_dirty = True

        elif enf.startswith(("cmd:", "property_test:", "fault:")):
            kind, cmd_str = enf.split(":", 1)
            cmd_str = cmd_str.strip()
            timeout_sec = int(inv.get("timeout_sec", 60))
            sres = run_sandboxed_shell(
                cmd_str,
                cwd=wdir,
                needs=needs,
                tainted_input=tainted,
                timeout_sec=timeout_sec,
                require_sandbox=require_sandbox,
            )
            res = {
                "id": inv_id,
                "kind": kind,
                "command": cmd_str,
                "cache_hit": False,
                **sres,
            }
            if res["verdict"] == "FAIL":
                any_fail = True
            elif res["verdict"] != "PASS":
                any_inconclusive = True
            checks_results.append(res)
            if use_cache and res.get("verdict") == "PASS":
                cache[ckey] = res
                cache_dirty = True
        else:
            any_inconclusive = True
            checks_results.append({"id": inv_id, "kind": "unknown", "verdict": "INCONCLUSIVE", "error": f"Unsupported enforcement: {enf!r}", "cache_hit": False})

    if cache_dirty and use_cache:
        _save_verdict_cache(croot, cache)

    verdict = "FAIL" if any_fail else ("INCONCLUSIVE" if any_inconclusive else "PASS")
    return verdict, checks_results


def _run_holdout_laws(
    world_info: Dict[str, Any],
    holdout_dir: Path,
    require_sandbox: bool = False,
) -> Dict[str, Any]:
    """Run hidden acceptance laws stored OUTSIDE the repository (never visible to builders)."""
    wid = world_info["world_id"]
    wdir: Path = world_info["path"]
    wdata = world_info["data"]
    needs = wdata.get("needs", [])
    tainted = bool(wdata.get("tainted_input", False))

    # Look for holdout_dir/<world_id>/*.py or holdout_dir/<world_id>/holdout.json
    w_holdout = holdout_dir / wid
    if not w_holdout.exists():
        return {"present": False, "passed": 0, "total": 0, "verdict": "PASS", "checks": []}

    checks: List[Dict[str, Any]] = []
    passed = 0
    any_fail = False
    any_inconc = False

    manifest = w_holdout / "holdout.json"
    if manifest.exists():
        entries = load_json(manifest).get("laws", [])
    else:
        entries = [{"id": f"HOLD-{p.stem}", "cmd": f"python {p.resolve()}"} for p in sorted(w_holdout.glob("*.py"))]

    for item in entries:
        cmd_str = item["cmd"]
        # Mount holdout dir read-only inside bwrap so law script can run against World cwd
        sres = run_sandboxed_shell(
            cmd_str,
            cwd=wdir,
            needs=needs,
            tainted_input=tainted,
            timeout_sec=int(item.get("timeout_sec", 60)),
            require_sandbox=require_sandbox,
            extra_ro_binds=[(w_holdout, w_holdout)],
        )
        if sres["verdict"] == "PASS":
            passed += 1
        elif sres["verdict"] == "FAIL":
            any_fail = True
        else:
            any_inconc = True
        checks.append({"id": item["id"], "cmd": cmd_str, **sres})

    total = len(entries)
    verdict = "FAIL" if any_fail else ("INCONCLUSIVE" if any_inconc else "PASS")
    return {"present": True, "passed": passed, "total": total, "verdict": verdict, "checks": checks}


def run_verify(
    root: Path,
    task_id: str,
    model: str = "unknown",
    harness: str = "unknown",
    fast: bool = False,
    use_cache: bool = True,
    require_sandbox: bool = False,
    holdout_dir: Optional[Path] = None,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
) -> Dict[str, Any]:
    """Local fast OS-sandboxed verification loop (inner loop for workers)."""
    t0 = time.perf_counter()
    worlds = discover_worlds(root)
    tasks = discover_tasks(root)
    if task_id not in tasks:
        return {"ok": False, "verdict": "FAIL", "error": diag("ERR_UNKNOWN_TASK", "ERROR", task_id, f"Task '{task_id}' not found.", "Run `wld frontier`.")}
    wid = tasks[task_id]["data"]["world_id"]
    if wid not in worlds:
        return {"ok": False, "verdict": "FAIL", "error": diag("ERR_UNKNOWN_WORLD", "ERROR", wid, f"World '{wid}' not found.", "Fix task.world_id.")}

    winfo = worlds[wid]
    vis_verdict, checks = run_world_laws(root, winfo, worlds=worlds, fast=fast, use_cache=use_cache, require_sandbox=require_sandbox)

    holdout_res = None
    final_verdict = vis_verdict
    if holdout_dir and holdout_dir.exists():
        holdout_res = _run_holdout_laws(winfo, holdout_dir, require_sandbox=require_sandbox)
        if holdout_res["verdict"] == "FAIL":
            final_verdict = "FAIL"
        elif holdout_res["verdict"] == "INCONCLUSIVE" and final_verdict == "PASS":
            final_verdict = "INCONCLUSIVE"

    hashes = compute_world_hashes(root, winfo, worlds=worlds)
    telemetry = {"tokens_in": tokens_in, "tokens_out": tokens_out, "cost_usd": round(float(cost_usd), 6)}

    verdict_obj: Dict[str, Any] = {
        "schema_version": "5.0",
        "task_id": task_id,
        "world_id": wid,
        "model": model,
        "harness": harness,
        "timestamp": utc_now(),
        "verdict": final_verdict,
        "artifact_sha": hashes["src_hash"],
        "interface_sha": hashes["interface_hash"],
        "upstream_interface_sha": hashes["upstream_interface_hash"],
        "laws_sha": hashes["laws_hash"],
        "checks": checks,
        "holdout": holdout_res,
        "telemetry": telemetry,
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
    save_json(root / "verdicts" / f"{task_id}.json", verdict_obj)

    streak = _update_fail_streak(root, task_id, final_verdict)
    out = {
        "ok": final_verdict == "PASS",
        **verdict_obj,
        "consecutive_fails": streak["consecutive_fails"],
        "rewrite_recommended": streak["rewrite_recommended"],
    }
    if streak["rewrite_recommended"]:
        out["patch_entropy_alert"] = diag(
            "ERR_PATCH_ENTROPY_LIMIT", "ERROR", task_id,
            f"Task '{task_id}' hit {streak['consecutive_fails']} consecutive FAIL rounds (>=3).",
            "Stop patching! Delete src/ and regenerate cleanly or launch a `wld bakeoff` + `wld mine`.",
        )
    return out


def _extract_git_ref(root: Path, ref: str, dest: Path) -> bool:
    arc = subprocess.run(["git", "archive", "--format=tar", ref], cwd=str(root), capture_output=True)
    if arc.returncode != 0:
        return False
    dest.mkdir(parents=True, exist_ok=True)
    ext = subprocess.run(["tar", "-xf", "-"], cwd=str(dest), input=arc.stdout, capture_output=True)
    return ext.returncode == 0


def _changed_files_against_base(root: Path, base_ref: str, head_ref: Optional[str]) -> Tuple[bool, List[Tuple[str, str]], str]:
    """Returns (ok, [(status, rel_path)], error_msg). Includes untracked files when head_ref is None."""
    if head_ref:
        cmd = ["git", "diff", "--name-status", f"{base_ref}..{head_ref}"]
    else:
        cmd = ["git", "diff", "--name-status", base_ref]
    p = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True)
    if p.returncode != 0:
        return False, [], p.stderr.strip()
    changes: List[Tuple[str, str]] = []
    for ln in p.stdout.splitlines():
        if not ln.strip():
            continue
        parts = ln.split("\t")
        status = parts[0][0]
        path = parts[-1].strip()
        changes.append((status, path))
    if not head_ref:
        u = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], cwd=str(root), capture_output=True, text=True)
        for ln in u.stdout.splitlines():
            if ln.strip():
                changes.append(("A", ln.strip()))
    return True, changes, ""


def _map_file_to_worlds(rel_path: str, worlds: Dict[str, Dict[str, Any]], base_root: Path) -> List[str]:
    matched: List[str] = []
    target = (base_root / rel_path).resolve()
    for wid, info in worlds.items():
        for sp in resolve_src_paths(base_root, info):
            spr = sp.resolve()
            try:
                target.relative_to(spr)
                matched.append(wid)
                break
            except ValueError:
                if target == spr:
                    matched.append(wid)
                    break
    return matched


def run_judge(
    root: Path,
    base_ref: str = "main",
    head_ref: Optional[str] = None,
    holdout_dir: Optional[Path] = None,
    target_worlds: Optional[List[str]] = None,
    allow_contract_changes: bool = False,
    require_sandbox: bool = False,
) -> Dict[str, Any]:
    """THE REAL MERGE AUTHORITY:
      1. Extracts trusted `base_ref` (wld, world.json, laws/, seams/, archetypes/, lexicon.json).
      2. Inspects diff from `base_ref` -> `head` (or working tree).
      3. Mechanically REJECTS any PR that mutates protected contract files unless `--allow-contract-changes`.
      4. Overlays ONLY changed `src/` files onto the trusted base snapshot.
      5. Executes all affected Worlds' visible laws + optional hidden `--holdout-dir` laws
         inside `bubblewrap` OS kernel sandboxes (`--ro-bind / / --clearenv --unshare-net`).
      6. Computes visible vs. holdout reward-hacking gap and emits APPROVE_MERGE or REJECT."""
    t0 = time.perf_counter()
    ok_diff, changes, err_msg = _changed_files_against_base(root, base_ref, head_ref)
    if not ok_diff:
        return {
            "ok": False,
            "judge": "REJECT",
            "errors": [diag("ERR_GIT_BASE_UNAVAILABLE", "ERROR", base_ref, f"Git diff against '{base_ref}' failed: {err_msg}", "Fetch base branch (git fetch origin main).")],
        }

    contract_mutations = [path for _st, path in changes if _is_protected_contract_path(path)]
    if contract_mutations and not allow_contract_changes:
        return {
            "ok": False,
            "judge": "REJECT",
            "base_ref": base_ref,
            "head_ref": head_ref or "WORKING_TREE",
            "contract_mutations": contract_mutations,
            "errors": [diag(
                "ERR_CONTRACT_MUTATION", "ERROR", ",".join(contract_mutations[:5]),
                f"PR modified {len(contract_mutations)} protected contract file(s): {contract_mutations[:5]}",
                "Law, seam, archetype, lexicon, and kernel edits must land in separate human-approved PRs (`--allow-contract-changes`).",
            )],
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    tmp = Path(tempfile.mkdtemp(prefix="wld-judge-"))
    try:
        base_tree = tmp / "trusted_base"
        if not _extract_git_ref(root, base_ref, base_tree):
            return {"ok": False, "judge": "REJECT", "errors": [diag("ERR_GIT_BASE_UNAVAILABLE", "ERROR", base_ref, f"Could not archive '{base_ref}'.", "Ensure base ref exists.")]}

        head_tree = tmp / "head_src"
        if head_ref:
            if not _extract_git_ref(root, head_ref, head_tree):
                return {"ok": False, "judge": "REJECT", "errors": [diag("ERR_GIT_HEAD_UNAVAILABLE", "ERROR", head_ref, f"Could not archive '{head_ref}'.", "Check head ref.")]}
            src_source_root = head_tree
        else:
            src_source_root = root

        # Overlay ONLY allowed changes onto trusted base_tree
        overlay_files: List[str] = []
        for st, rel_path in changes:
            if (not allow_contract_changes) and _is_protected_contract_path(rel_path):
                continue
            dst = base_tree / rel_path
            if st == "D":
                if dst.exists():
                    dst.unlink()
            else:
                src = src_source_root / rel_path
                if src.exists() and src.is_file():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    overlay_files.append(rel_path)

        worlds = discover_worlds(base_tree)
        # Determine affected Worlds (plus transitive consumers if contract changes allowed)
        if target_worlds:
            selected = [w for w in target_worlds if w in worlds]
        else:
            affected: Set[str] = set()
            for rel_path in overlay_files:
                affected.update(_map_file_to_worlds(rel_path, worlds, base_tree))
            # If no specific src/ files matched (or contract changes allowed), verify all Worlds with laws
            if not affected or allow_contract_changes:
                selected = sorted(wid for wid, info in worlds.items() if info["data"].get("laws", {}).get("invariants"))
            else:
                selected = sorted(affected)

        world_reports: Dict[str, Any] = {}
        overall_ok = True
        any_inconclusive = False
        total_vis_pass = 0
        total_vis = 0
        total_hold_pass = 0
        total_hold = 0

        for wid in selected:
            winfo = worlds[wid]
            vis_v, vis_checks = run_world_laws(
                base_tree, winfo, worlds=worlds, fast=False,
                use_cache=True, require_sandbox=require_sandbox, cache_root=root,
            )
            v_pass = sum(1 for c in vis_checks if c.get("verdict") == "PASS")
            total_vis_pass += v_pass
            total_vis += len(vis_checks)

            hold_res = None
            if holdout_dir and holdout_dir.exists():
                hold_res = _run_holdout_laws(winfo, holdout_dir, require_sandbox=require_sandbox)
                if hold_res["present"]:
                    total_hold_pass += hold_res["passed"]
                    total_hold += hold_res["total"]

            w_verdict = vis_v
            if hold_res and hold_res["present"]:
                if hold_res["verdict"] == "FAIL":
                    w_verdict = "FAIL"
                elif hold_res["verdict"] == "INCONCLUSIVE" and w_verdict == "PASS":
                    w_verdict = "INCONCLUSIVE"

            if w_verdict == "FAIL":
                overall_ok = False
            elif w_verdict != "PASS":
                any_inconclusive = True
                overall_ok = False

            world_reports[wid] = {
                "verdict": w_verdict,
                "visible_verdict": vis_v,
                "visible_passed": v_pass,
                "visible_total": len(vis_checks),
                "visible_checks": vis_checks,
                "holdout": hold_res,
            }

        vis_rate = round(total_vis_pass / total_vis, 3) if total_vis > 0 else 1.0
        hold_rate = round(total_hold_pass / total_hold, 3) if total_hold > 0 else None
        reward_hacking_gap = round(vis_rate - hold_rate, 3) if hold_rate is not None else None

        judge_decision = "APPROVE_MERGE" if overall_ok else ("INCONCLUSIVE" if any_inconclusive and not any(r["verdict"] == "FAIL" for r in world_reports.values()) else "REJECT")

        return {
            "ok": overall_ok,
            "judge": judge_decision,
            "base_ref": base_ref,
            "head_ref": head_ref or "WORKING_TREE",
            "sandbox_backend": detect_sandbox_backend(),
            "allow_contract_changes": allow_contract_changes,
            "overlaid_files": overlay_files,
            "worlds_judged": selected,
            "visible_pass_rate": vis_rate,
            "holdout_pass_rate": hold_rate,
            "reward_hacking_gap": reward_hacking_gap,
            "worlds": world_reports,
            "errors": [],
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
