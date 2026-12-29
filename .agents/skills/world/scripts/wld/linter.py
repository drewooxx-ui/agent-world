"""High-ROI Compiler Wall: semantic precision, structural seam compatibility, static capability audit,
archetype conformance, linear obligations, and incremental dependency impact analysis."""
from __future__ import annotations

import collections
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .archetypes import derive_worlds, resolve_effective_world
from .audit import audit_world_source
from .core import (
    compute_world_hashes,
    diag,
    discover_archetypes,
    discover_tasks,
    discover_verdicts,
    discover_worlds,
    load_json,
    resolve_inheritance_chain,
    save_json,
)
from .seams import check_seam_compatibility

QUANTIFIER_RE = re.compile(
    r"(\b\d+(?:\.\d+)?\s*(?:ms|s|sec|us|ns|%|x|kb|mb|gb|bytes|rows|cases|states|fps|hz)\b|[<>]=?\s*\d+)",
    re.IGNORECASE,
)
QUANTIFIABLE_WEASELS = {"fast", "quick", "quickly", "low-latency", "lightweight", "small", "minimal", "high-throughput"}


def lint_semantic_precision(text: str, subject: str, lexicon: Dict[str, Any]) -> List[Dict[str, Any]]:
    issues: List[Dict[str, Any]] = []
    if not text or not text.strip():
        issues.append(diag("ERR_EMPTY_LAW", "ERROR", subject, "Register 1 statement is empty.", "Write a concrete, falsifiable condition."))
        return issues

    lower_text = text.lower()
    has_quantifier = bool(QUANTIFIER_RE.search(text))

    for canon, meta in lexicon.get("canonical_terms", {}).items():
        for syn in meta.get("forbidden_synonyms", []):
            if re.search(rf"\b{re.escape(syn.lower())}\b", lower_text):
                issues.append(diag(
                    "ERR_LEXICON_SYNONYM", "ERROR", subject,
                    f"Forbidden synonym '{syn}' used instead of canonical term '{canon}'.",
                    f"Replace '{syn}' with '{canon}' ({meta.get('definition', '')}).",
                    "wld guide lexicon",
                ))

    for word in lexicon.get("banned_vague_tokens", []):
        wl = word.lower()
        if re.search(rf"\b{re.escape(wl)}\b", lower_text):
            if wl in QUANTIFIABLE_WEASELS and has_quantifier:
                continue
            issues.append(diag(
                "ERR_UNFALSIFIABLE_WEASEL", "ERROR", subject,
                f"Unfalsifiable modifier '{word}' in Register 1 statement: {text!r}",
                f"Replace '{word}' with a measurable threshold/property OR bind oracle.human_taste_gate.",
                "wld guide lexicon",
            ))

    return issues


def analyze_incremental_impact(root: Path, worlds: Dict[str, Dict[str, Any]], update_cache: bool = True) -> Dict[str, Any]:
    cache_path = root / ".wld" / "graph_cache.json"
    prev = load_json(cache_path) if cache_path.exists() else {}
    curr: Dict[str, Dict[str, str]] = {}
    impact: Dict[str, Dict[str, Any]] = {}

    consumers_of: Dict[str, List[str]] = collections.defaultdict(list)
    for wid, info in worlds.items():
        for dep in info["data"].get("seams", {}).get("consumes_worlds", []):
            consumers_of[dep].append(wid)

    def transitive_consumers(start_wid: str) -> List[str]:
        seen: Set[str] = set()
        stack = list(consumers_of.get(start_wid, []))
        while stack:
            n = stack.pop()
            if n not in seen:
                seen.add(n)
                stack.extend(consumers_of.get(n, []))
        return sorted(seen)

    for wid, info in worlds.items():
        hashes = compute_world_hashes(root, info, worlds=worlds)
        curr[wid] = hashes
        old = prev.get(wid)
        if not old:
            status = "NEW"
            invalidated = sorted(set([wid] + transitive_consumers(wid)))
        elif old.get("seams_hash") != hashes["seams_hash"]:
            status = "SEAM_CHANGED"
            invalidated = sorted(set([wid] + transitive_consumers(wid)))
        elif old.get("upstream_seams_hash") != hashes["upstream_seams_hash"]:
            status = "UPSTREAM_SEAM_CHANGED"
            invalidated = [wid]
        elif old.get("archetypes_hash") != hashes["archetypes_hash"]:
            status = "ARCHETYPE_CHANGED"
            invalidated = [wid]
        elif old.get("laws_hash") != hashes["laws_hash"]:
            status = "LAW_CHANGED"
            invalidated = [wid]
        elif old.get("src_hash") != hashes["src_hash"]:
            status = "BODY_CHANGED"
            invalidated = [wid]
        else:
            status = "UNCHANGED"
            invalidated = []

        impact[wid] = {"status": status, "invalidated_worlds": invalidated, "hashes": hashes}

    if update_cache:
        save_json(cache_path, curr)

    return impact


def run_full_check(
    root: Path,
    target_world: Optional[str] = None,
    update_cache: bool = True,
    check_derive: bool = True,
    run_source_audit: bool = True,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    diagnostics: List[Dict[str, Any]] = []

    lexicon_path = root / "lexicon.json"
    if not lexicon_path.exists():
        diagnostics.append(diag("ERR_MISSING_LEXICON", "ERROR", "lexicon.json", "Missing root lexicon.json.", "Run `wld init`."))
        lexicon: Dict[str, Any] = {}
    else:
        lexicon = load_json(lexicon_path)

    worlds = discover_worlds(root)
    if not worlds:
        diagnostics.append(diag("ERR_NO_WORLDS", "ERROR", ".", "No world.json manifests found.", "Run `wld init`."))

    archetypes = discover_archetypes(root)
    tasks = discover_tasks(root)
    verdicts = discover_verdicts(root)

    if check_derive and worlds:
        drv = derive_worlds(root, target_world=target_world, check_only=True)
        for wid in drv["drifted"]:
            diagnostics.append(diag(
                "ERR_DERIVED_DRIFT", "ERROR", wid,
                f"AGENTS.md for World '{wid}' drifted from world.json / archetypes.",
                f"Run `wld derive {wid}`.",
                "wld derive",
            ))

    for wid, info in worlds.items():
        if target_world and wid != target_world:
            continue
        w = info["data"]

        chain = resolve_inheritance_chain(wid, worlds)
        total_bytes = sum((c["path"] / "AGENTS.md").stat().st_size for c in chain if (c["path"] / "AGENTS.md").exists())
        if total_bytes > 28000:
            diagnostics.append(diag("ERR_AGENTS_MD_BUDGET", "ERROR", wid, f"Stacked AGENTS.md chain is {total_bytes} bytes (>28 KiB).", "Trim custom notes or archetype rules."))

        zone = w.get("zone")
        if zone not in ("A", "B"):
            diagnostics.append(diag("ERR_INVALID_ZONE", "ERROR", wid, f"Invalid zone '{zone}'.", "Use 'A' or 'B'."))

        for aid in w.get("archetypes", []):
            if aid not in archetypes:
                diagnostics.append(diag("ERR_UNKNOWN_ARCHETYPE", "ERROR", wid, f"Unknown archetype '{aid}'.", f"Create archetypes/{aid}.json."))
        eff = resolve_effective_world(wid, worlds, archetypes)
        if eff["expected_zone"] and zone != eff["expected_zone"]:
            diagnostics.append(diag("ERR_ARCHETYPE_ZONE_MISMATCH", "ERROR", wid, f"World zone='{zone}' mismatches archetype zone='{eff['expected_zone']}'.", "Align zone or archetype."))

        pid = w.get("parent_id")
        if pid is not None:
            if pid not in worlds:
                diagnostics.append(diag("ERR_BROKEN_PARENT", "ERROR", wid, f"Missing parent_id '{pid}'.", "Fix parent_id."))
            elif wid not in worlds[pid]["data"].get("children", []):
                diagnostics.append(diag("ERR_UNDECLARED_CHILD", "ERROR", wid, f"Parent '{pid}' does not list '{wid}' in children[].", f"Add '{wid}' to {pid}/world.json."))
        for cid in w.get("children", []):
            if cid not in worlds:
                diagnostics.append(diag("ERR_MISSING_CHILD", "ERROR", wid, f"Child '{cid}' not found.", "Scaffold child or remove."))

        # Structural seam schemas, provider->consumer bindings, and fixture validation
        diagnostics.extend(check_seam_compatibility(wid, worlds))
        for dep in w.get("seams", {}).get("consumes_worlds", []):
            if dep not in worlds:
                diagnostics.append(diag("ERR_MISSING_CONSUMED_WORLD", "ERROR", wid, f"Consumes unknown World '{dep}'.", "Fix seams.consumes_worlds."))

        # Capability isolation & Zero-Trust taint wall
        test_providers = w.get("provide", {}).get("test", {})
        for cap in w.get("needs", []):
            if cap not in test_providers:
                diagnostics.append(diag("ERR_UNMOCKED_CAPABILITY", "ERROR", wid, f"Capability '{cap}' lacks provide.test fake.", "Add in-memory/loopback fake under provide.test."))

        has_write_or_secret = any(any(tok in c for tok in (":write", "prod:", "secret:", "exec:")) for c in w.get("needs", []))
        if eff["tainted_input"] and has_write_or_secret:
            diagnostics.append(diag("ERR_TAINT_VIOLATION", "ERROR", wid, f"Zero-Trust violation: tainted World '{wid}' requests write/secret/exec capability.", "Split into read-only TAINTED parser and clean writer World."))

        # Static AST capability containment & security audit on real src/
        if run_source_audit:
            aud = audit_world_source(root, wid, worlds, archetypes)
            diagnostics.extend(aud["findings"])

        canon_terms = lexicon.get("canonical_terms", {})
        for term in w.get("lexicon_refs", []):
            if term not in canon_terms:
                diagnostics.append(diag("ERR_UNKNOWN_LEXICON_TERM", "ERROR", wid, f"Undefined lexicon_ref '{term}'.", f"Add '{term}' to lexicon.json."))

        invariants = w.get("laws", {}).get("invariants", [])
        present_classes: Set[str] = set()
        for inv in invariants:
            inv_id = inv.get("id", "UNNAMED")
            present_classes.add(inv.get("class", "unknown"))
            diagnostics.extend(lint_semantic_precision(inv.get("statement", ""), f"{wid}:laws.{inv_id}", lexicon))
            if not inv.get("enforcement"):
                diagnostics.append(diag("ERR_UNENFORCED_LAW", "ERROR", f"{wid}:laws.{inv_id}", f"Law '{inv_id}' has no enforcement command/FSM.", "Attach cmd:, property_test:, model_check:, or fault:."))

        for req_cls in eff["required_law_classes"]:
            if req_cls not in present_classes:
                diagnostics.append(diag("ERR_MISSING_ARCHETYPE_LAW", "ERROR", wid, f"Archetype requires law class '{req_cls}'.", f"Add a '{req_cls}' law."))

        if not w.get("children") and invariants and present_classes == {"plumbing"}:
            diagnostics.append(diag("WARN_PLUMBING_ONLY_LAWS", "WARN", wid, f"Leaf World '{wid}' has only plumbing laws.", "Add semantic property test or bound FSM proof."))

        if not w.get("gravity", {}).get("anti_vision"):
            diagnostics.append(diag("ERR_MISSING_ANTI_VISION", "ERROR", wid, f"World '{wid}' lacks gravity.anti_vision.", "Add refused failure modes."))

    # Cycle detection
    visiting: Set[str] = set()
    visited_cyc: Set[str] = set()
    def dfs_cycle(node: str, stack: List[str]):
        visiting.add(node)
        for dep in worlds[node]["data"].get("seams", {}).get("consumes_worlds", []):
            if dep not in worlds:
                continue
            if dep in visiting:
                diagnostics.append(diag("ERR_SEAM_CYCLE", "ERROR", node, f"Circular dependency: {' -> '.join(stack + [dep])}", "Extract shared seam World."))
            elif dep not in visited_cyc:
                dfs_cycle(dep, stack + [dep])
        visiting.remove(node)
        visited_cyc.add(node)

    for wid in worlds:
        if wid not in visited_cyc:
            dfs_cycle(wid, [wid])

    # Task graph validation
    active_mut: Dict[str, List[str]] = collections.defaultdict(list)
    for tid, tinfo in tasks.items():
        t = tinfo["data"]
        wid = t.get("world_id")
        if wid not in worlds:
            diagnostics.append(diag("ERR_TASK_UNKNOWN_WORLD", "ERROR", tid, f"Unknown world_id '{wid}'.", "Fix world_id."))
        if t.get("objective"):
            diagnostics.extend(lint_semantic_precision(t["objective"], f"task:{tid}.objective", lexicon))
        for dep in t.get("depends_on", []):
            if dep not in tasks:
                diagnostics.append(diag("ERR_TASK_UNKNOWN_DEP", "ERROR", tid, f"Unknown depends_on '{dep}'.", "Fix depends_on."))
        status = t.get("status", "OPEN")
        if status == "ACTIVE" and t.get("lease") and t.get("concurrency", "mut") == "mut":
            active_mut[wid].append(tid)
        if status == "DONE":
            for child_tid in t.get("child_tasks", []):
                ct = tasks.get(child_tid, {}).get("data", {})
                if ct.get("status") not in ("DONE", "CANCELLED"):
                    diagnostics.append(diag("ERR_OBLIGATION_LEAK", "ERROR", tid, f"DONE while child '{child_tid}' is '{ct.get('status', 'MISSING')}'.", "Consume child obligations first."))
            vv = verdicts.get(tid, {}).get("verifier")
            if not vv or vv.get("verdict") != "PASS":
                diagnostics.append(diag("ERR_UNVERIFIED_DONE", "ERROR", tid, "Task DONE without signed verifier PASS.", f"Run `wld gate {tid}`."))

    for wid, tids in active_mut.items():
        if len(tids) > 1:
            diagnostics.append(diag("ERR_MUT_LEASE_COLLISION", "ERROR", wid, f"Concurrent mut leases on '{wid}': {tids}.", "Use race_ok or serialize."))

    impact = analyze_incremental_impact(root, worlds, update_cache=update_cache)
    err_count = sum(1 for d in diagnostics if d["severity"] == "ERROR")
    warn_count = sum(1 for d in diagnostics if d["severity"] == "WARN")
    return {
        "ok": err_count == 0,
        "errors": err_count,
        "warnings": warn_count,
        "worlds_checked": len(worlds) if not target_world else 1,
        "tasks_checked": len(tasks),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "impact": impact,
        "diagnostics": diagnostics,
    }
