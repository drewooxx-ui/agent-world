"""Deterministic DAG Frontier Sweep (early-cutoff Stale-DONE detection) + Atomic Git-Ref Leases."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import compute_world_hashes, diag, discover_tasks, discover_verdicts, discover_worlds, save_json, utc_now
from .judge import get_fail_streak
from .leases import acquire_world_lease, inspect_world_lease, release_world_lease


def _detect_done_drift(root: Path, tid: str, wid: str, worlds: Dict[str, Dict[str, Any]], verdicts: Dict[str, Dict[str, Any]]) -> List[str]:
    if wid not in worlds:
        return ["WORLD_MISSING"]
    vv = verdicts.get(tid)
    if not vv:
        return ["NO_RECORDED_VERDICT"]
    live = compute_world_hashes(root, worlds[wid], worlds=worlds)
    reasons: List[str] = []
    if vv.get("upstream_interface_sha") and vv.get("upstream_interface_sha") != live["upstream_interface_hash"]:
        reasons.append("UPSTREAM_INTERFACE_CHANGED")
    if vv.get("interface_sha") and vv.get("interface_sha") != live["interface_hash"]:
        reasons.append("INTERFACE_CHANGED")
    if vv.get("laws_sha") and vv.get("laws_sha") != live["laws_hash"]:
        reasons.append("LAW_CHANGED")
    if vv.get("artifact_sha") and vv.get("artifact_sha") != live["src_hash"]:
        reasons.append("SRC_CHANGED")
    return reasons


def compute_frontier(root: Path) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    tasks = discover_tasks(root)
    verdicts = discover_verdicts(root)
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "READY": [], "ACTIVE": [], "AWAITING_JUDGE": [],
        "REWRITE_RECOMMENDED": [], "STALE_NEEDS_REVERIFY": [],
        "ESCALATED": [], "BLOCKED": [], "DONE": [], "CANCELLED": [],
    }
    for tid, tinfo in tasks.items():
        t = tinfo["data"]
        status = t.get("status", "OPEN")
        wid = t.get("world_id", "")
        wrel = worlds[wid]["rel_path"] if wid in worlds else "."
        zone = worlds[wid]["data"].get("zone", "?") if wid in worlds else "?"
        live_lease = inspect_world_lease(root, wid) if wid else None
        summary: Dict[str, Any] = {
            "task_id": tid, "world_id": wid, "world_cwd": wrel, "zone": zone,
            "mode": t.get("mode", "BUILD"), "concurrency": t.get("concurrency", "mut"),
            "objective": t.get("objective", ""), "depends_on": t.get("depends_on", []),
            "active_world_lease": live_lease,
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
        elif status == "AWAITING_JUDGE":
            summary["judge_cmd"] = f"wld judge --base-ref main --world {wid}"
            buckets["AWAITING_JUDGE"].append(summary)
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
                summary["dispatch"] = {"cwd": wrel, "lease_cmd": f"wld lease {tid} --agent <worker> --mode {summary['concurrency']}"}
                buckets["READY"].append(summary)

    return {"timestamp": utc_now(), "counts": {k: len(v) for k, v in buckets.items()}, "frontier": buckets}


def manage_lease(root: Path, task_id: str, agent_id: Optional[str], mode: str, release: bool, consume_status: Optional[str]) -> Dict[str, Any]:
    tasks = discover_tasks(root)
    if task_id not in tasks:
        return {"ok": False, "error": diag("ERR_UNKNOWN_TASK", "ERROR", task_id, f"Task '{task_id}' not found.", "Check task id.")}
    tfile = tasks[task_id]["file"]
    t = tasks[task_id]["data"]
    wid = t["world_id"]

    if release:
        rel = release_world_lease(root, wid, expected_task_id=task_id)
        t["lease"] = None
        if t.get("status") == "ACTIVE":
            t["status"] = "OPEN"
        save_json(tfile, t)
        return {"ok": True, "action": "RELEASED", "task_id": task_id, "status": t["status"], "backend": rel.get("backend")}

    if consume_status:
        allowed = ("AWAITING_JUDGE", "DONE", "CANCELLED", "ESCALATED")
        if consume_status not in allowed:
            return {"ok": False, "error": diag("ERR_INVALID_STATUS", "ERROR", task_id, f"Invalid status '{consume_status}'.", f"Use {allowed}.")}
        if consume_status == "DONE":
            for child_tid in t.get("child_tasks", []):
                ct = tasks.get(child_tid, {}).get("data", {})
                if ct.get("status") not in ("DONE", "CANCELLED"):
                    return {"ok": False, "action": "BLOCKED_BY_OBLIGATION_LEAK", "task_id": task_id, "open_child": child_tid}
        release_world_lease(root, wid, expected_task_id=task_id)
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

    # Atomic Compare-and-Swap lease acquisition (git update-ref / flock) BEFORE touching task JSON!
    acq = acquire_world_lease(root, wid, task_id, agent_id, mode=mode)
    if not acq["ok"]:
        return acq

    t["status"] = "ACTIVE"
    t["concurrency"] = mode
    t["lease"] = acq["lease"]
    t["updated_at"] = utc_now()
    save_json(tfile, t)
    return {"ok": True, "action": "ACQUIRED", "task_id": task_id, "backend": acq["backend"], "lease": acq["lease"]}
