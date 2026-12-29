"""Atomic Multi-Agent Lease Manager (`wld/leases.py`).
Uses Git ref Compare-and-Swap (`git update-ref <ref> <new_blob_oid> <old_oid>`)
so 20–500 parallel agents across separate Git worktrees get EXACTLY 1 exclusive
`mut` lease winner with zero torn JSON writes and zero race conditions.
Falls back to OS `fcntl.flock` lockfile only when the directory is not a Git repo."""
from __future__ import annotations

import fcntl
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .core import diag, utc_now

ZERO_OID = "0" * 40


def _is_git_repo(root: Path) -> bool:
    p = subprocess.run(["git", "rev-parse", "--git-dir"], cwd=str(root), capture_output=True, text=True)
    return p.returncode == 0


def _lease_ref(world_id: str) -> str:
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in world_id)
    return f"refs/wld/leases/{safe}"


def _read_git_lease(root: Path, world_id: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    ref = _lease_ref(world_id)
    p = subprocess.run(["git", "rev-parse", "--verify", ref], cwd=str(root), capture_output=True, text=True)
    if p.returncode != 0:
        return None, None
    oid = p.stdout.strip()
    c = subprocess.run(["git", "cat-file", "-p", oid], cwd=str(root), capture_output=True, text=True)
    if c.returncode != 0:
        return oid, None
    try:
        return oid, json.loads(c.stdout)
    except Exception:
        return oid, None


def acquire_world_lease(root: Path, world_id: str, task_id: str, agent_id: str, mode: str = "mut") -> Dict[str, Any]:
    """Atomically acquire an exclusive `mut` lease on `world_id` (or non-exclusive `race_ok`)."""
    payload = {
        "world_id": world_id,
        "task_id": task_id,
        "agent_id": agent_id,
        "mode": mode,
        "acquired_at": utc_now(),
    }
    if mode != "mut":
        return {"ok": True, "backend": "non_exclusive", "lease": payload}

    if _is_git_repo(root):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        ho = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=str(root), input=raw, capture_output=True)
        if ho.returncode != 0:
            return {"ok": False, "error": diag("ERR_LEASE_BACKEND", "ERROR", world_id, ho.stderr.decode("utf-8", "replace"), "Verify Git repo health.")}
        new_oid = ho.stdout.decode("utf-8").strip()
        ref = _lease_ref(world_id)
        # Atomic Compare-and-Swap: succeeds ONLY if ref does NOT exist (old_oid == ZERO_OID)!
        up = subprocess.run(["git", "update-ref", ref, new_oid, ZERO_OID], cwd=str(root), capture_output=True, text=True)
        if up.returncode == 0:
            return {"ok": True, "backend": "git_update_ref", "ref": ref, "oid": new_oid, "lease": payload}
        _, holder = _read_git_lease(root, world_id)
        return {
            "ok": False,
            "backend": "git_update_ref",
            "error": diag(
                "ERR_MUT_LEASE_COLLISION", "ERROR", world_id,
                f"World '{world_id}' exclusive mut lease is already held by {holder}.",
                "Wait for release, or use `--mode race_ok` in an isolated worktree.",
            ),
            "holder": holder,
        }

    # Non-git fallback: OS kernel flock() atomic exclusive lockfile
    lock_dir = root / ".wld" / "flock"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lfile = lock_dir / f"{world_id}.lease"
    with open(lfile, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            content = fh.read().strip()
            if content:
                holder = json.loads(content)
                return {
                    "ok": False,
                    "backend": "fcntl_flock",
                    "error": diag("ERR_MUT_LEASE_COLLISION", "ERROR", world_id, f"World '{world_id}' already leased mut by {holder}.", "Wait or use race_ok."),
                    "holder": holder,
                }
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps(payload, sort_keys=True))
            fh.flush()
            return {"ok": True, "backend": "fcntl_flock", "lease": payload}
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def release_world_lease(root: Path, world_id: str, expected_task_id: Optional[str] = None) -> Dict[str, Any]:
    if _is_git_repo(root):
        ref = _lease_ref(world_id)
        old_oid, holder = _read_git_lease(root, world_id)
        if not old_oid:
            return {"ok": True, "backend": "git_update_ref", "released": False}
        if expected_task_id and holder and holder.get("task_id") != expected_task_id:
            return {"ok": False, "error": diag("ERR_LEASE_OWNER_MISMATCH", "ERROR", world_id, f"Lease held by '{holder.get('task_id')}', not '{expected_task_id}'.", "Only the lease holder can release it.")}
        dl = subprocess.run(["git", "update-ref", "-d", ref, old_oid], cwd=str(root), capture_output=True, text=True)
        return {"ok": dl.returncode == 0, "backend": "git_update_ref", "released": dl.returncode == 0}

    lfile = root / ".wld" / "flock" / f"{world_id}.lease"
    if not lfile.exists():
        return {"ok": True, "backend": "fcntl_flock", "released": False}
    with open(lfile, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            fh.truncate()
            fh.flush()
            return {"ok": True, "backend": "fcntl_flock", "released": True}
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def inspect_world_lease(root: Path, world_id: str) -> Optional[Dict[str, Any]]:
    if _is_git_repo(root):
        _, holder = _read_git_lease(root, world_id)
        return holder
    lfile = root / ".wld" / "flock" / f"{world_id}.lease"
    if not lfile.exists():
        return None
    txt = lfile.read_text(encoding="utf-8").strip()
    return json.loads(txt) if txt else None
