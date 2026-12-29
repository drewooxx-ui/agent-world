"""Hardened Cryptographic Locks, Git-Ref Verification, Upstream Seam Drift Detection,
AST Capability Audit Enforcement, and Separation-of-Powers Merge Gatekeeper."""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .core import (
    compute_world_hashes,
    diag,
    discover_tasks,
    discover_verdicts,
    discover_worlds,
    hmac_sign,
    hmac_verify,
    load_json,
    resolve_gate_key,
    save_json,
    sha256_bytes,
    utc_now,
)
from .fsm import run_fsm_modelcheck
from .linter import run_full_check



def _update_fail_streak(root: Path, task_id: str, verdict: str, role: str) -> Dict[str, Any]:
    """Three-Round Stop-Patching Breaker: tracks consecutive FAIL rounds per task."""
    hpath = root / "verdicts" / f"{task_id}.history.json"
    hist = load_json(hpath) if hpath.exists() else {"task_id": task_id, "consecutive_fails": 0, "total_runs": 0, "events": []}
    hist["total_runs"] = int(hist.get("total_runs", 0)) + 1
    if verdict == "FAIL":
        hist["consecutive_fails"] = int(hist.get("consecutive_fails", 0)) + 1
    elif verdict == "PASS":
        hist["consecutive_fails"] = 0
    hist.setdefault("events", []).append({"timestamp": utc_now(), "role": role, "verdict": verdict})
    hist["events"] = hist["events"][-20:]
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


def _git_head_sha(root: Path) -> Optional[str]:
    try:
        p = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root), capture_output=True, text=True, timeout=5)
        if p.returncode == 0:
            return p.stdout.strip()
    except Exception:
        pass
    return None


def _git_check_immutable_paths(root: Path, base_ref: str, rel_paths: List[str]) -> List[Dict[str, Any]]:
    """Compare locked immutable paths directly against a trusted Git ref (e.g., main) so
    a builder inside a feature worktree cannot forge or weaken laws/seams/lexicon."""
    errs: List[Dict[str, Any]] = []
    for rp in rel_paths:
        p = subprocess.run(["git", "diff", "--name-only", base_ref, "--", rp], cwd=str(root), capture_output=True, text=True, timeout=10)
        if p.returncode != 0:
            errs.append(diag("ERR_GIT_REF_UNAVAILABLE", "ERROR", base_ref, f"Git base-ref check failed: {p.stderr.strip()}", "Verify git ref exists."))
            break
        changed = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
        if changed:
            errs.append(diag(
                "ERR_GIT_BASE_TAMPERED", "ERROR", rp,
                f"Immutable path '{rp}' differs from trusted Git base-ref '{base_ref}': {changed}",
                "Builders cannot modify laws/, seams/, lexicon.json, or archetypes/ relative to base branch.",
            ))
    return errs


def lock_world(root: Path, world_id: str, gate_key: Optional[str] = None) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Run `wld frontier`.")}
    hashes = compute_world_hashes(root, worlds[world_id], worlds=worlds)
    secret = resolve_gate_key(gate_key)
    lock_data: Dict[str, Any] = {
        "schema_version": "4.0",
        "world_id": world_id,
        "locked_at": utc_now(),
        "git_head": _git_head_sha(root),
        "seams_hash": hashes["seams_hash"],
        "upstream_seams_hash": hashes["upstream_seams_hash"],
        "laws_hash": hashes["laws_hash"],
        "lexicon_hash": hashes["lexicon_hash"],
        "archetypes_hash": hashes["archetypes_hash"],
        "signed": bool(secret),
    }
    if secret:
        lock_data["hmac_sha256"] = hmac_sign(lock_data, secret)
    lock_file = root / ".wld" / "locks" / f"{world_id}.lock.json"
    save_json(lock_file, lock_data)
    return {"ok": True, "lock_file": str(lock_file.relative_to(root)), "lock": lock_data}


def check_tamper(
    root: Path,
    world_id: str,
    worlds: Dict[str, Dict[str, Any]],
    require_lock: bool = True,
    gate_key: Optional[str] = None,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Verify lockfile presence, HMAC authenticity (if key configured), and all immutable hashes."""
    lock_file = root / ".wld" / "locks" / f"{world_id}.lock.json"
    if not lock_file.exists():
        if require_lock:
            return False, [diag(
                "ERR_UNLOCKED_WORLD", "ERROR", world_id,
                f"World '{world_id}' has no lockfile (.wld/locks/{world_id}.lock.json). Deleting a lockfile never bypasses tamper checks.",
                f"Parent/orchestrator must run `wld lock {world_id}` before dispatching or gating.",
            )]
        return True, []

    lock_data = load_json(lock_file)
    errs: List[Dict[str, Any]] = []
    secret = resolve_gate_key(gate_key)
    if secret:
        if not hmac_verify(lock_data, secret):
            errs.append(diag(
                "ERR_INVALID_LOCK_SIGNATURE", "ERROR", world_id,
                f"Lockfile HMAC signature for '{world_id}' failed verification (forged or tampered lockfile).",
                "Re-lock from trusted parent/orchestrator holding WLD_GATE_KEY.",
            ))
    elif lock_data.get("signed"):
        errs.append(diag(
            "ERR_MISSING_GATE_KEY", "ERROR", world_id,
            f"Lockfile for '{world_id}' was HMAC-signed, but WLD_GATE_KEY is not present to verify it.",
            "Supply WLD_GATE_KEY / --key-file in the trusted gatekeeper environment.",
        ))

    curr = compute_world_hashes(root, worlds[world_id], worlds=worlds)
    if curr["laws_hash"] != lock_data.get("laws_hash"):
        errs.append(diag("ERR_LAW_TAMPERED", "ERROR", world_id, f"Laws/oracle for '{world_id}' mutated after lock.", "Revert laws/ edits or re-lock with approval."))
    if curr["seams_hash"] != lock_data.get("seams_hash"):
        errs.append(diag("ERR_SEAM_TAMPERED", "ERROR", world_id, f"Frozen seams for '{world_id}' mutated after lock.", "Escalate seam edits vertically to parent."))
    if curr["lexicon_hash"] != lock_data.get("lexicon_hash"):
        errs.append(diag("ERR_LEXICON_TAMPERED", "ERROR", world_id, "Root lexicon.json mutated after lock.", "Revert lexicon.json edits."))
    if lock_data.get("archetypes_hash") and curr["archetypes_hash"] != lock_data.get("archetypes_hash"):
        errs.append(diag("ERR_ARCHETYPE_TAMPERED", "ERROR", world_id, f"Archetype governing '{world_id}' mutated after lock.", "Revert archetype edits."))
    if lock_data.get("upstream_seams_hash") and curr["upstream_seams_hash"] != lock_data.get("upstream_seams_hash"):
        errs.append(diag("ERR_UPSTREAM_SEAM_DRIFT", "ERROR", world_id, f"An upstream World consumed by '{world_id}' changed its Seam after lock.", "Re-lock and re-verify against the updated upstream Seam."))

    return len(errs) == 0, errs


def run_world_laws(root: Path, winfo: Dict[str, Any], fast: bool = False) -> Tuple[str, List[Dict[str, Any]]]:
    wdir: Path = winfo["path"]
    wdata = winfo["data"]
    checks_results: List[Dict[str, Any]] = []
    any_fail = False
    any_inconclusive = False

    for inv in wdata.get("laws", {}).get("invariants", []):
        inv_id = inv["id"]
        enf = inv.get("enforcement", "")
        if fast and inv.get("slow", False):
            continue

        if enf.startswith("model_check:"):
            fsm_rel = enf.split(":", 1)[1].strip()
            fsm_path = wdir / fsm_rel
            if not fsm_path.exists():
                any_inconclusive = True
                checks_results.append({"id": inv_id, "kind": "model_check", "verdict": "INCONCLUSIVE", "error": f"Missing FSM file: {fsm_rel}"})
            else:
                res = run_fsm_modelcheck(fsm_path, check_binding=True)
                if res["verdict"] == "FAIL":
                    any_fail = True
                elif res["verdict"] != "PASS":
                    any_inconclusive = True
                checks_results.append({"id": inv_id, "kind": "model_check", **res})
        elif enf.startswith("cmd:") or enf.startswith("property_test:") or enf.startswith("fault:"):
            cmd_str = enf.split(":", 1)[1].strip()
            if cmd_str.startswith("python "):
                cmd_str = f'"{sys.executable}" ' + cmd_str[len("python "):]
            ct0 = time.perf_counter()
            try:
                proc = subprocess.run(cmd_str, shell=True, cwd=str(wdir), capture_output=True, text=True, timeout=int(inv.get("timeout_sec", 60)))
                passed = proc.returncode == 0
                if not passed:
                    any_fail = True
                checks_results.append({
                    "id": inv_id, "kind": enf.split(":", 1)[0], "command": cmd_str,
                    "exit_code": proc.returncode, "verdict": "PASS" if passed else "FAIL",
                    "stdout_tail": proc.stdout[-1200:], "stderr_tail": proc.stderr[-1200:],
                    "stdout_sha256": sha256_bytes(proc.stdout.encode("utf-8")),
                    "duration_ms": round((time.perf_counter() - ct0) * 1000, 2),
                })
            except subprocess.TimeoutExpired:
                any_fail = True
                checks_results.append({"id": inv_id, "kind": "command", "command": cmd_str, "verdict": "FAIL", "error": "TIMEOUT_EXPIRED"})
        else:
            any_inconclusive = True
            checks_results.append({"id": inv_id, "kind": "unknown", "verdict": "INCONCLUSIVE", "error": f"Unsupported enforcement: {enf!r}"})

    verdict = "FAIL" if any_fail else ("INCONCLUSIVE" if any_inconclusive else "PASS")
    return verdict, checks_results


def run_verify(
    root: Path,
    task_id: str,
    role: str,
    agent_id: str,
    session_id: str,
    model: str,
    harness: str,
    fast: bool = False,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
    breaker_attacks: Optional[int] = None,
    breaker_exploits: Optional[int] = None,
    breaker_notes: str = "",
    gate_key: Optional[str] = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    worlds = discover_worlds(root)
    tasks = discover_tasks(root)
    if task_id not in tasks:
        return {"ok": False, "verdict": "FAIL", "error": diag("ERR_UNKNOWN_TASK", "ERROR", task_id, f"Task '{task_id}' not found.", "Run `wld frontier`.")}

    wid = tasks[task_id]["data"]["world_id"]
    if wid not in worlds:
        return {"ok": False, "verdict": "FAIL", "error": diag("ERR_UNKNOWN_WORLD", "ERROR", wid, f"World '{wid}' not found.", "Fix task.world_id.")}

    winfo = worlds[wid]
    secret = resolve_gate_key(gate_key)
    # Require lock for verifier; builder --fast warns/fails if locked & tampered
    clean_lock, tamper_errs = check_tamper(root, wid, worlds, require_lock=(role == "verifier"), gate_key=secret)
    hashes = compute_world_hashes(root, winfo, worlds=worlds)

    telemetry = {"tokens_in": tokens_in, "tokens_out": tokens_out, "cost_usd": round(float(cost_usd), 6)}

    if not clean_lock:
        verdict_obj: Dict[str, Any] = {
            "schema_version": "4.0",
            "task_id": task_id, "world_id": wid, "role": role,
            "agent_id": agent_id, "session_id": session_id, "model": model, "harness": harness,
            "timestamp": utc_now(), "verdict": "FAIL", "tamper_errors": tamper_errs, "checks": [],
            "telemetry": telemetry, "artifact_sha": hashes["src_hash"], "laws_sha": hashes["laws_hash"],
            "seams_sha": hashes["seams_hash"], "upstream_seams_sha": hashes["upstream_seams_hash"],
            "signed": bool(secret), "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
        if secret:
            verdict_obj["hmac_sha256"] = hmac_sign(verdict_obj, secret)
        save_json(root / "verdicts" / f"{task_id}.{role}.json", verdict_obj)
        streak = _update_fail_streak(root, task_id, "FAIL", role)
        out = {"ok": False, **verdict_obj, "consecutive_fails": streak["consecutive_fails"], "rewrite_recommended": streak["rewrite_recommended"]}
        if streak["rewrite_recommended"]:
            out["patch_entropy_alert"] = diag("ERR_PATCH_ENTROPY_LIMIT", "ERROR", task_id, f"Task '{task_id}' hit {streak['consecutive_fails']} consecutive FAIL rounds (>=3).", "Stop patching! Delete src/ and regenerate cleanly or launch a `wld bakeoff`.")
        return out

    final_verdict, checks_results = run_world_laws(root, winfo, fast=fast)

    breaker_report = None
    if role == "verifier" and breaker_attacks is not None:
        exploits = breaker_exploits or 0
        if exploits > 0:
            final_verdict = "FAIL"
        breaker_report = {
            "attacks_attempted": breaker_attacks,
            "exploits_found": exploits,
            "notes": breaker_notes,
            "verdict": "PASS" if (breaker_attacks >= 1 and exploits == 0) else "FAIL",
        }

    verdict_obj = {
        "schema_version": "4.0",
        "task_id": task_id, "world_id": wid, "role": role,
        "agent_id": agent_id, "session_id": session_id, "model": model, "harness": harness,
        "timestamp": utc_now(), "verdict": final_verdict,
        "artifact_sha": hashes["src_hash"], "laws_sha": hashes["laws_hash"],
        "seams_sha": hashes["seams_hash"], "upstream_seams_sha": hashes["upstream_seams_hash"],
        "checks": checks_results, "breaker_report": breaker_report, "telemetry": telemetry,
        "signed": bool(secret), "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
    if secret:
        verdict_obj["hmac_sha256"] = hmac_sign(verdict_obj, secret)
    save_json(root / "verdicts" / f"{task_id}.{role}.json", verdict_obj)
    streak = _update_fail_streak(root, task_id, final_verdict, role)
    out = {"ok": final_verdict == "PASS", **verdict_obj, "consecutive_fails": streak["consecutive_fails"], "rewrite_recommended": streak["rewrite_recommended"]}
    if streak["rewrite_recommended"]:
        out["patch_entropy_alert"] = diag("ERR_PATCH_ENTROPY_LIMIT", "ERROR", task_id, f"Task '{task_id}' hit {streak['consecutive_fails']} consecutive FAIL rounds (>=3).", "Stop patching! Delete src/ and regenerate cleanly or launch a `wld bakeoff`.")
    return out


def run_gate(
    root: Path,
    task_id: str,
    gate_key: Optional[str] = None,
    base_ref: Optional[str] = None,
) -> Dict[str, Any]:
    errors: List[Dict[str, Any]] = []
    worlds = discover_worlds(root)
    tasks = discover_tasks(root)
    verdicts = discover_verdicts(root)

    if task_id not in tasks:
        return {"ok": False, "gate": "REJECT", "errors": [diag("ERR_UNKNOWN_TASK", "ERROR", task_id, f"Task '{task_id}' not found.", "Check task id.")]}

    task = tasks[task_id]["data"]
    wid = task["world_id"]
    if wid not in worlds:
        return {"ok": False, "gate": "REJECT", "errors": [diag("ERR_UNKNOWN_WORLD", "ERROR", wid, f"World '{wid}' not found.", "Check world_id.")]}

    winfo = worlds[wid]
    wdata = winfo["data"]
    secret = resolve_gate_key(gate_key)

    # 1. Full compiler check (includes semantic precision, seam compatibility, AND static AST capability audit!)
    chk = run_full_check(root, target_world=wid, update_cache=False, check_derive=True, run_source_audit=True)
    if not chk["ok"]:
        errors.extend([d for d in chk["diagnostics"] if d["severity"] == "ERROR"])

    # 2. Mandatory cryptographic lockfile + tamper check (NO silent bypass if deleted!)
    clean_lock, tamper_errs = check_tamper(root, wid, worlds, require_lock=True, gate_key=secret)
    if not clean_lock:
        errors.extend(tamper_errs)

    # 3. Optional Git base-ref immutable path verification (for worktree isolation)
    if base_ref:
        wrel = winfo["rel_path"]
        immut_paths = ["lexicon.json", "archetypes"]
        if wrel != ".":
            immut_paths.extend([f"{wrel}/laws", f"{wrel}/seams"])
        errors.extend(_git_check_immutable_paths(root, base_ref, immut_paths))

    # 4. Independent Verifier verdict + HMAC signature + live artifact & upstream seam freshness
    b_verdict = verdicts.get(task_id, {}).get("builder")
    v_verdict = verdicts.get(task_id, {}).get("verifier")

    if not v_verdict:
        errors.append(diag("ERR_NO_VERIFIER_VERDICT", "ERROR", task_id, "No independent verifier verdict found.", f"Run clean verifier: `wld verify {task_id} --role verifier ...`."))
    else:
        if secret and not hmac_verify(v_verdict, secret):
            errors.append(diag(
                "ERR_INVALID_VERDICT_SIGNATURE", "ERROR", task_id,
                "Verifier verdict HMAC signature is missing or invalid (possible forged verdict JSON).",
                "Run `wld verify --role verifier` from a trusted verifier process holding WLD_GATE_KEY.",
            ))
        elif (not secret) and v_verdict.get("signed"):
            errors.append(diag("ERR_MISSING_GATE_KEY", "ERROR", task_id, "Verdict is HMAC-signed, but WLD_GATE_KEY is missing.", "Provide WLD_GATE_KEY to verify signature."))

        if v_verdict.get("verdict") != "PASS":
            errors.append(diag("ERR_VERIFIER_NOT_PASS", "ERROR", task_id, f"Verifier verdict is '{v_verdict.get('verdict')}', not PASS.", "Fix failures and re-verify."))

        live_hashes = compute_world_hashes(root, winfo, worlds=worlds)
        if v_verdict.get("artifact_sha") != live_hashes["src_hash"]:
            errors.append(diag(
                "ERR_STALE_VERIFICATION", "ERROR", task_id,
                f"Live source hash ({live_hashes['src_hash'][:12]}) differs from verified artifact_sha ({str(v_verdict.get('artifact_sha'))[:12]}).",
                "Source changed after verification. Re-run independent verifier.",
            ))

        if v_verdict.get("upstream_seams_sha") != live_hashes["upstream_seams_hash"]:
            errors.append(diag(
                "ERR_UPSTREAM_SEAM_DRIFT", "ERROR", task_id,
                "An upstream World consumed by this World mutated its Seam AFTER verification.",
                "Re-verify this World against the updated upstream Seam before merging.",
            ))

        builder_agent = (b_verdict or {}).get("agent_id") or (task.get("lease") or {}).get("agent_id")
        builder_session = (b_verdict or {}).get("session_id")
        if builder_agent and v_verdict.get("agent_id") == builder_agent:
            errors.append(diag("ERR_SELF_VERIFICATION", "ERROR", task_id, f"Verifier agent_id '{v_verdict.get('agent_id')}' matches builder.", "Use a separate verifier agent."))
        if builder_session and v_verdict.get("session_id") == builder_session:
            errors.append(diag("ERR_SHARED_SESSION_VERIFY", "ERROR", task_id, "Verifier ran in same session_id as builder.", "Use a clean verifier session."))

        if wdata.get("oracle", {}).get("adversarial_breaker", {}).get("enabled", False):
            br = v_verdict.get("breaker_report")
            if not br or br.get("attacks_attempted", 0) < 1 or br.get("exploits_found", 1) > 0:
                errors.append(diag("ERR_BREAKER_REQUIRED", "ERROR", task_id, "Adversarial Breaker pass (>=1 attack, 0 exploits) required.", "Run world-breaker skill."))

    taste_gate = wdata.get("oracle", {}).get("human_taste_gate")
    if taste_gate and task.get("mode") in ("BUILD", "HILL_CLIMB"):
        taste_file = root / "memory" / "taste-decisions.json"
        decisions = load_json(taste_file).get("decisions", []) if taste_file.exists() else []
        if not any(d.get("task_id") == task_id and d.get("status") == "APPROVED" for d in decisions):
            errors.append(diag("ERR_HUMAN_TASTE_REQUIRED", "ERROR", task_id, f"World '{wid}' requires human_taste_gate approval.", "Record choice in memory/taste-decisions.json."))

    ok = len(errors) == 0
    return {
        "ok": ok,
        "gate": "APPROVE_MERGE" if ok else "REJECT",
        "task_id": task_id,
        "world_id": wid,
        "hmac_authenticated": bool(secret),
        "verified_artifact_sha": (v_verdict or {}).get("artifact_sha"),
        "errors": errors,
    }
