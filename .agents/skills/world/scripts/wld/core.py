"""Core IO, deterministic hashing (with scoped lexicon & early-cutoff seam hashes),
structured diagnostics, and fractal World/Task discovery."""
from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

IGNORE_DIRS = {".wld", ".git", "__pycache__", "schemas", "archetypes", "traces", "node_modules"}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def find_repo_root(start: Optional[Path] = None) -> Path:
    cur = (start or Path.cwd()).resolve()
    for cand in [cur, *cur.parents]:
        if (cand / "world.json").exists() and (cand / "lexicon.json").exists():
            return cand
    for cand in [cur, *cur.parents]:
        if (cand / "world.json").exists():
            return cand
    return cur


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_path_tree(paths: List[Path], root: Path) -> str:
    h = hashlib.sha256()
    collected: List[Path] = []
    for p in paths:
        if not p.exists():
            continue
        if p.is_file():
            collected.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts and not child.name.endswith(".pyc"):
                    collected.append(child)
    for f in sorted(set(collected), key=lambda x: str(x.relative_to(root)).replace("\\", "/")):
        rel = str(f.relative_to(root)).replace("\\", "/")
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(f.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def diag(code: str, severity: str, subject: str, message: str, remedy: str, next_action: str = "") -> Dict[str, Any]:
    return {
        "code": code,
        "severity": severity,  # ERROR | WARN | INFO
        "subject": subject,
        "message": message,
        "remedy": remedy,
        "next_action": next_action,
    }


def emit(payload: Any, as_json: bool, human_fn=None, exit_code: int = 0) -> int:
    if as_json:
        print(json.dumps(payload, indent=2))
    elif human_fn is not None:
        human_fn(payload)
    else:
        print(json.dumps(payload, indent=2))
    return exit_code


def discover_worlds(root: Path) -> Dict[str, Dict[str, Any]]:
    worlds: Dict[str, Dict[str, Any]] = {}
    for wf in sorted(root.rglob("world.json")):
        if any(part in IGNORE_DIRS for part in wf.relative_to(root).parts):
            continue
        try:
            data = load_json(wf)
        except Exception:
            continue
        wid = data.get("world_id")
        if not wid:
            continue
        worlds[wid] = {
            "world_id": wid,
            "path": wf.parent,
            "rel_path": str(wf.parent.relative_to(root)).replace("\\", "/") if wf.parent != root else ".",
            "file": wf,
            "data": data,
        }
    return worlds


def detect_world_from_cwd(root: Path, worlds: Dict[str, Dict[str, Any]], cwd: Optional[Path] = None) -> Optional[str]:
    cur = (cwd or Path.cwd()).resolve()
    best_wid = None
    best_depth = -1
    for wid, info in worlds.items():
        wpath = info["path"].resolve()
        try:
            cur.relative_to(wpath)
            depth = len(wpath.parts)
            if depth > best_depth:
                best_depth = depth
                best_wid = wid
        except ValueError:
            continue
    return best_wid


def resolve_inheritance_chain(world_id: str, worlds: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    chain: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    cur_id: Optional[str] = world_id
    while cur_id and cur_id in worlds and cur_id not in seen:
        seen.add(cur_id)
        entry = worlds[cur_id]
        chain.append(entry)
        cur_id = entry["data"].get("parent_id")
    chain.reverse()
    return chain


def discover_tasks(root: Path) -> Dict[str, Dict[str, Any]]:
    tasks_dir = root / "tasks"
    tasks: Dict[str, Dict[str, Any]] = {}
    if not tasks_dir.exists():
        return tasks
    for tf in sorted(tasks_dir.glob("*.json")):
        data = load_json(tf)
        tid = data.get("task_id") or tf.stem
        tasks[tid] = {
            "task_id": tid,
            "file": tf,
            "rel_path": str(tf.relative_to(root)).replace("\\", "/"),
            "data": data,
        }
    return tasks


def discover_verdicts(root: Path) -> Dict[str, Dict[str, Any]]:
    """Returns latest recorded verdict per task_id (from verdicts/<task_id>.json)."""
    vdir = root / "verdicts"
    out: Dict[str, Dict[str, Any]] = {}
    if not vdir.exists():
        return out
    for vf in sorted(vdir.glob("*.json")):
        if vf.name.endswith(".history.json"):
            continue
        try:
            data = load_json(vf)
        except Exception:
            continue
        tid = data.get("task_id")
        if tid:
            out[tid] = data
    return out


def discover_archetypes(root: Path) -> Dict[str, Dict[str, Any]]:
    adir = root / "archetypes"
    out: Dict[str, Dict[str, Any]] = {}
    if not adir.exists():
        return out
    for af in sorted(adir.glob("*.json")):
        data = load_json(af)
        aid = data.get("archetype_id") or af.stem
        out[aid] = {"archetype_id": aid, "file": af, "data": data}
    return out


def resolve_src_paths(root: Path, info: Dict[str, Any]) -> List[Path]:
    wdata = info["data"]
    wdir: Path = info["path"]
    custom = wdata.get("src_paths")
    if custom:
        paths = []
        for rel in custom:
            p = Path(rel)
            paths.append(p if p.is_absolute() else (root / rel if rel.startswith(".") or (root / rel).exists() else wdir / rel))
        return paths
    return [wdir / "src"]


def _canonical_seam_interface(wdir: Path, seams: Dict[str, Any]) -> Dict[str, Any]:
    """Early-cutoff interface projection: strips doc-only fields (description/title)
    from JSON Schemas so adding comments/docs never triggers downstream invalidation storms."""
    def strip_docs(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: strip_docs(v) for k, v in obj.items() if k not in ("description", "title", "$comment")}
        if isinstance(obj, list):
            return [strip_docs(x) for x in obj]
        return obj

    schemas: Dict[str, Any] = {}
    for direction in ("inputs", "outputs"):
        for rel in sorted(seams.get(direction, [])):
            sp = wdir / rel
            if sp.exists() and sp.suffix == ".json":
                try:
                    schemas[f"{direction}:{rel}"] = strip_docs(load_json(sp))
                except Exception:
                    schemas[f"{direction}:{rel}"] = sp.read_text(encoding="utf-8", errors="replace")
    return {
        "schemas": schemas,
        "bindings": seams.get("bindings", []),
        "consumes_worlds": sorted(seams.get("consumes_worlds", [])),
    }


def _scoped_lexicon_hash(root: Path, lex_refs: List[str]) -> str:
    """Hash ONLY the canonical terms this World actually references — adding a new
    unrelated term to root lexicon.json NEVER invalidates other Worlds."""
    lpath = root / "lexicon.json"
    if not lpath.exists() or not lex_refs:
        return sha256_bytes(b"")
    lex = load_json(lpath)
    terms = lex.get("canonical_terms", {})
    subset = {t: terms.get(t) for t in sorted(set(lex_refs))}
    return sha256_bytes(canonical_json_bytes(subset))


def compute_interface_hash(root: Path, info: Dict[str, Any]) -> str:
    """Early-cutoff interface hash (excludes children[] and doc-only schema comments!)."""
    wdir: Path = info["path"]
    wdata = info["data"]
    return sha256_bytes(canonical_json_bytes(_canonical_seam_interface(wdir, wdata.get("seams", {}))))


def compute_upstream_interface_hash(root: Path, world_id: str, worlds: Dict[str, Dict[str, Any]]) -> str:
    seen: Set[str] = set()
    stack = list(worlds[world_id]["data"].get("seams", {}).get("consumes_worlds", []))
    entries: List[str] = []
    while stack:
        dep = stack.pop()
        if dep in seen or dep not in worlds or dep == world_id:
            continue
        seen.add(dep)
        entries.append(f"{dep}:{compute_interface_hash(root, worlds[dep])}")
        stack.extend(worlds[dep]["data"].get("seams", {}).get("consumes_worlds", []))
    entries.sort()
    return sha256_bytes("\n".join(entries).encode("utf-8"))


def compute_world_hashes(root: Path, info: Dict[str, Any], worlds: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, str]:
    wdir: Path = info["path"]
    wdata = info["data"]

    interface_hash = compute_interface_hash(root, info)

    # Full contract signature includes src_paths, needs, zone, tainted_input, archetypes
    contract_payload = canonical_json_bytes({
        "world_id": wdata.get("world_id"),
        "parent_id": wdata.get("parent_id"),
        "zone": wdata.get("zone"),
        "tainted_input": bool(wdata.get("tainted_input", False)),
        "archetypes": sorted(wdata.get("archetypes", [])),
        "src_paths": wdata.get("src_paths", ["src"]),
        "needs": sorted(wdata.get("needs", [])),
        "fails": sorted(wdata.get("fails", [])),
    })
    seams_tree_hash = hash_path_tree([wdir / "seams"], root)
    contract_hash = sha256_bytes(contract_payload + seams_tree_hash.encode("utf-8"))

    laws_payload = canonical_json_bytes({
        "laws": wdata.get("laws", {}),
        "oracle": wdata.get("oracle", {}),
    })
    laws_tree_hash = hash_path_tree([wdir / "laws"], root)
    scoped_lex = _scoped_lexicon_hash(root, wdata.get("lexicon_refs", []))
    laws_hash = sha256_bytes(laws_payload + laws_tree_hash.encode("utf-8") + scoped_lex.encode("utf-8"))

    src_hash = hash_path_tree(resolve_src_paths(root, info), root)

    arch_paths = [root / "archetypes" / f"{aid}.json" for aid in sorted(wdata.get("archetypes", []))]
    arch_hash = hash_path_tree(arch_paths, root)

    all_worlds = worlds if worlds is not None else discover_worlds(root)
    upstream_interface_hash = compute_upstream_interface_hash(root, info["world_id"], all_worlds) if info["world_id"] in all_worlds else sha256_bytes(b"")

    return {
        "interface_hash": interface_hash,
        "upstream_interface_hash": upstream_interface_hash,
        "contract_hash": contract_hash,
        "laws_hash": laws_hash,
        "src_hash": src_hash,
        "scoped_lexicon_hash": scoped_lex,
        "archetypes_hash": arch_hash,
    }
