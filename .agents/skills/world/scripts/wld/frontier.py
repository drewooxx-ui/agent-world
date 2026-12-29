"""Deterministic DAG Frontier Sweep (with Stale-DONE Invalidation) & Linear Task Obligation Leases."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import compute_world_hashes, diag, discover_tasks, discover_verdicts, discover_worlds, save_json, utc_now
from .gate import get_fail_streak, run_gate


def _detect_done_drift(root: Path, tid: str, wid: str, worlds: Dict[str, Dict[str, Any]], verdicts: Dict[str, Dict[str, Dict[str, Any]]]) -> List[str]:
    """Check whether a DONE task's verified hashes have drifted due to mid-project iteration."""
    if wid not in worlds:
        return ["WORLD_MISSING"]
    vv = verdicts.get(tid, {}).get("verifier")
    if not vv:
        return ["MISSING_VERIFIER_VERDICT"]
    live = compute_world_hashes(root, worlds[wid], worlds=worlds)
    reasons: List[str] = []
    if vv.get("upstream_seams_sha") and vv.get("upstream_seams_sha") != live["upstream_seams_hash"]:
        reasons.append("UPSTREAM_SEAM_DRIFT")
    if vv.get("seams_sha") and vv.get("seams_sha") != live["seams_hash"]:
        reasons.append("SEAM_CHANGED")
    if vv.get("laws_sha") and vv.get("laws_sha") != live["laws_hash"]:
        reasons.append("LAW_CHANGED")
    if vv.get("artifact_sha") and vv.get("artifact_sha") != live["src_hash"]:
        reasons.append("SRC_CHANGED")
    return reasons


def compute_frontier(root: Path, gate_key: Optional[str] = None) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    tasks = discover_tasks(root)
    verdicts = discover_verdicts(root)
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "READY": [], "ACTIVE": [], "AWAITING_VERIFY": [], "READY_TO_MERGE": [],
        "REWRITE_RECOMMENDED": [], "STALE_NEEDS_REVERIFY": [],
        "ESCALATED": [], "BLOCKED": [], "DONE": [], "CANCELLED": [],
    }
    for tid, tinfo in tasks.items():
        t = tinfo["data"]
        status = t.get("status", "OPEN")
        wid = t.get("world_id", "")
        wrel = worlds[wid]["rel_path"] if wid in worlds else "."
        zone = worlds[wid]["data"].get("zone", "?") if wid in worlds else "?"
        summary: Dict[str, Any] = {
            "task_id": tid, "world_id": wid, "world_cwd": wrel, "zone": zone,
            "mode": t.get("mode", "BUILD"), "concurrency": t.get("concurrency", "mut"),
            "objective": t.get("objective", ""), "depends_on": t.get("depends_on", []), "lease": t.get("lease"),
        }
        if status == "DONE":
            drift_reasons = _detect_done_drift(root, tid, wid, worlds, verdicts)
            if drift_reasons:
                summary["drift_reasons"] = drift_reasons
                summary["reopen_cmd"] = f"wld task reopen {tid} --reason '{','.join(drift_reasons)}'"
                buckets["STALE_NEEDS_REVERIFY"].append(summary)
            else:
                buckets["DONE"].append(summary)
        elif status == "CANCELLED":
            buckets["CANCELLED"].append(summary)
        elif status == "ESCALATED":
            buckets["ESCALATED"].append(summary)
        elif status == "AWAITING_VERIFY":
            gate_res = run_gate(root, tid, gate_key=gate_key)
            if gate_res["ok"]:
                buckets["READY_TO_MERGE"].append(summary)
            else:
                summary["missing_for_merge"] = [e["code"] for e in gate_res["errors"]]
                buckets["AWAITING_VERIFY"].append(summary)
        elif status == "ACTIVE":
            streak = get_fail_streak(root, tid)
            if streak >= 3:
                summary["consecutive_fails"] = streak
                summary["alert"] = "ERR_PATCH_ENTROPY_LIMIT"
                buckets["REWRITE_RECOMMENDED"].append(summary)
            else:
                buckets["ACTIVE"].append(summary)
        else:
            unmet = [d for d in t.get("depends_on", []) if tasks.get(d, {}).get("data", {}).get("status") != "DONE"]
            if unmet:
                summary["blocked_by"] = unmet
                buckets["BLOCKED"].append(summary)
            else:
                summary["dispatch"] = {"cwd": wrel, "lock_cmd": f"wld lock {wid}", "lease_cmd": f"wld lease {tid} --agent <worker> --mode {summary['concurrency']}"}
                buckets["READY"].append(summary)

    return {"timestamp": utc_now(), "counts": {k: len(v) for k, v in buckets.items()}, "frontier": buckets}


def manage_lease(root: Path, task_id: str, agent_id: Optional[str], mode: str, release: bool, consume_status: Optional[str], gate_key: Optional[str] = None) -> Dict[str, Any]:
    tasks = discover_tasks(root)
    if task_id not in tasks:
        return {"ok": False, "error": diag("ERR_UNKNOWN_TASK", "ERROR", task_id, f"Task '{task_id}' not found.", "Check task id.")}
    tfile = tasks[task_id]["file"]
    t = tasks[task_id]["data"]

    if release:
        t["lease"] = None
        if t.get("status") == "ACTIVE":
            t["status"] = "OPEN"
        save_json(tfile, t)
        return {"ok": True, "action": "RELEASED", "task_id": task_id, "status": t["status"]}

    if consume_status:
        allowed = ("AWAITING_VERIFY", "DONE", "CANCELLED", "ESCALATED")
        if consume_status not in allowed:
            return {"ok": False, "error": diag("ERR_INVALID_STATUS", "ERROR", task_id, f"Invalid status '{consume_status}'.", f"Use {allowed}.")}
        if consume_status == "DONE":
            for child_tid in t.get("child_tasks", []):
                ct = tasks.get(child_tid, {}).get("data", {})
                if ct.get("status") not in ("DONE", "CANCELLED"):
                    return {"ok": False, "action": "BLOCKED_BY_OBLIGATION_LEAK", "task_id": task_id, "open_child": child_tid}
            gate = run_gate(root, task_id, gate_key=gate_key)
            if not gate["ok"]:
                return {"ok": False, "action": "BLOCKED_BY_GATE", "task_id": task_id, "gate": gate}
        t["status"] = consume_status
        t["lease"] = None
        t["updated_at"] = utc_now()
        save_json(tfile, t)
        return {"ok": True, "action": "CONSUMED", "task_id": task_id, "status": consume_status}

    if not agent_id:
        return {"ok": False, "error": diag("ERR_MISSING_AGENT_ID", "ERROR", task_id, "--agent required.", "Pass --agent <id>.")}
    unmet = [d for d in t.get("depends_on", []) if tasks.get(d, {}).get("data", {}).get("status") != "DONE"]
    if unmet:
        return {"ok": False, "error": diag("ERR_BLOCKED_TASK", "ERROR", task_id, f"Blocked by {unmet}.", "Complete upstream tasks first.")}
    if mode == "mut":
        wid = t["world_id"]
        for other_id, other in tasks.items():
            od = other["data"]
            if other_id != task_id and od.get("world_id") == wid and od.get("status") == "ACTIVE" and od.get("concurrency", "mut") == "mut":
                return {"ok": False, "error": diag("ERR_MUT_LEASE_COLLISION", "ERROR", wid, f"World '{wid}' already leased mut by '{other_id}'.", "Wait or use race_ok.")}

    t["status"] = "ACTIVE"
    t["concurrency"] = mode
    t["lease"] = {"agent_id": agent_id, "mode": mode, "acquired_at": utc_now()}
    t["updated_at"] = utc_now()
    save_json(tfile, t)
    return {"ok": True, "action": "ACQUIRED", "task_id": task_id, "lease": t["lease"]}
