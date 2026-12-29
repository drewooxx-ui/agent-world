"""CLI command router for WORLD Engine v3.0 (`wld`)."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from . import SCHEMA_VERSION, VERSION
from .archetypes import derive_worlds, resolve_effective_world
from .audit import run_audit
from .drift import run_drift_check
from .ratchet import run_ratchet
from .core import (
    detect_world_from_cwd,
    diag,
    discover_archetypes,
    discover_tasks,
    discover_worlds,
    emit,
    find_repo_root,
    load_json,
    resolve_gate_key,
    resolve_inheritance_chain,
    save_json,
)
from .evolve import add_fault_law, record_trace, run_bakeoff, run_distill, run_evolve_check, run_migrate, run_trust_report
from .frontier import compute_frontier, manage_lease
from .fsm import run_fsm_modelcheck
from .gate import lock_world, run_gate, run_verify
from .linter import run_full_check
from .surface import generate_surface


def read_guide(topic: Optional[str]) -> Dict[str, Any]:
    guides_dir = Path(__file__).resolve().parent.parent.parent / "guides"
    if not guides_dir.exists():
        return {"ok": False, "error": "Guides directory not found."}
    available = sorted(p.stem for p in guides_dir.glob("*.md"))
    if not topic:
        return {"ok": True, "available_topics": available, "usage": "wld guide <topic>"}
    target = guides_dir / f"{topic}.md"
    if not target.exists():
        return {"ok": False, "error": f"Unknown guide topic '{topic}'.", "available_topics": available}
    return {"ok": True, "topic": topic, "content": target.read_text(encoding="utf-8")}


def get_context(root: Path, world_id: Optional[str]) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    wid = world_id or detect_world_from_cwd(root, worlds)
    if not wid or wid not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", str(world_id or "."), "Could not resolve World from argument or cwd.", "Pass world_id or run inside a World folder.")}
    archetypes = discover_archetypes(root)
    chain = resolve_inheritance_chain(wid, worlds)
    lexicon = load_json(root / "lexicon.json") if (root / "lexicon.json").exists() else {}
    tasks = discover_tasks(root)
    inherited_anti: List[Dict[str, str]] = []
    lex_refs: Set[str] = set()
    for node in chain:
        nw = node["data"]
        for av in nw.get("gravity", {}).get("anti_vision", []):
            inherited_anti.append({"from": node["world_id"], "rule": av})
        lex_refs.update(nw.get("lexicon_refs", []))
    resolved_lexicon = {k: lexicon.get("canonical_terms", {}).get(k) for k in sorted(lex_refs) if k in lexicon.get("canonical_terms", {})}
    return {
        "ok": True, "world_id": wid, "rel_path": worlds[wid]["rel_path"],
        "inheritance_chain": [c["world_id"] for c in chain],
        "effective_archetype_physics": resolve_effective_world(wid, worlds, archetypes),
        "world": worlds[wid]["data"], "inherited_anti_vision": inherited_anti,
        "resolved_lexicon": resolved_lexicon, "banned_vague_tokens": lexicon.get("banned_vague_tokens", []),
        "tasks": [t["data"] for t in tasks.values() if t["data"].get("world_id") == wid],
    }


def scaffold_repo(target_dir: Path, name: str) -> Dict[str, Any]:
    target_dir.mkdir(parents=True, exist_ok=True)
    save_json(target_dir / "lexicon.json", {
        "schema_version": SCHEMA_VERSION,
        "canonical_terms": {"World": {"definition": "Bounded autonomous subsystem with frozen seams and executable laws.", "forbidden_synonyms": ["misc_folder", "code_blob"]}},
        "banned_vague_tokens": ["gracefully", "properly", "cleanly", "smoothly", "naturally", "smart", "seamlessly", "robust", "fast", "intuitive", "appropriate", "easily"],
    })
    save_json(target_dir / "world.json", {
        "schema_version": SCHEMA_VERSION, "world_id": name, "parent_id": None, "zone": "A", "tainted_input": False, "archetypes": [],
        "gravity": {"outcome": f"Root World for {name}.", "anti_vision": ["Merging self-graded code without independent verification."], "references": [], "ambition_axes": ["altitude", "depth", "speed"]},
        "lexicon_refs": ["World"], "needs": [], "provide": {"prod": {}, "test": {}}, "fails": ["ERR_LAW_TAMPERED", "ERR_SEAM_MISMATCH"],
        "seams": {"inputs": [], "outputs": [], "consumes_worlds": []}, "laws": {"invariants": []},
        "oracle": {"verdict_type": "four_valued", "adversarial_breaker": {"enabled": True, "mandate": "Break anti_vision while passing tests."}, "human_taste_gate": None},
        "children": [],
    })
    for d in ["tasks", "worlds", "verdicts", "memory", "archetypes", "traces"]:
        (target_dir / d).mkdir(exist_ok=True)
    derive_worlds(target_dir)
    return {"ok": True, "initialized": str(target_dir.resolve()), "version": VERSION}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="wld", description=f"WORLD Engine Physics CLI v{VERSION}")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--root", type=str, default=None)
    parser.add_argument("--key-file", type=str, default=None, help="Path to external HMAC gate key file")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--dir", default=".")
    p_init.add_argument("--name", default="root")

    p_guide = sub.add_parser("guide")
    p_guide.add_argument("topic", nargs="?", default=None)

    p_ctx = sub.add_parser("context")
    p_ctx.add_argument("world_id", nargs="?", default=None)

    p_drv = sub.add_parser("derive")
    p_drv.add_argument("world_id", nargs="?", default=None)
    p_drv.add_argument("--check", action="store_true")

    p_chk = sub.add_parser("check")
    p_chk.add_argument("world_id", nargs="?", default=None)
    p_chk.add_argument("--no-cache", action="store_true")
    p_chk.add_argument("--skip-derive-check", action="store_true")

    p_aud = sub.add_parser("audit", help="Static AST capability containment & security audit")
    p_aud.add_argument("world_id", nargs="?", default=None)

    p_mc = sub.add_parser("modelcheck", help="Exhaustive BFS finite-state model checker + live src bisimulation")
    p_mc.add_argument("target")
    p_mc.add_argument("--abstract-only", action="store_true")

    p_lock = sub.add_parser("lock")
    p_lock.add_argument("world_id")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("task_id")
    p_ver.add_argument("--role", choices=["builder", "verifier"], default="builder")
    p_ver.add_argument("--agent-id", required=True)
    p_ver.add_argument("--session-id", default="sess-default")
    p_ver.add_argument("--model", default="unknown")
    p_ver.add_argument("--harness", default="unknown")
    p_ver.add_argument("--fast", action="store_true")
    p_ver.add_argument("--tokens-in", type=int, default=0)
    p_ver.add_argument("--tokens-out", type=int, default=0)
    p_ver.add_argument("--cost-usd", type=float, default=0.0)
    p_ver.add_argument("--breaker-attacks", type=int, default=None)
    p_ver.add_argument("--breaker-exploits", type=int, default=None)
    p_ver.add_argument("--breaker-notes", default="")

    p_gate = sub.add_parser("gate")
    p_gate.add_argument("task_id")
    p_gate.add_argument("--base-ref", default=None, help="Trusted Git ref (e.g. main) for immutable path verification")

    sub.add_parser("frontier")

    p_lease = sub.add_parser("lease")
    p_lease.add_argument("task_id")
    p_lease.add_argument("--agent", dest="agent_id", default=None)
    p_lease.add_argument("--mode", choices=["mut", "race_ok", "scope", "all"], default="mut")
    p_lease.add_argument("--release", action="store_true")
    p_lease.add_argument("--consume", default=None)

    p_bake = sub.add_parser("bakeoff", help="Competitive multi-candidate evaluation against identical frozen laws & audit")
    p_bake.add_argument("world_id")
    p_bake.add_argument("--candidates", nargs="+", required=True)

    sub.add_parser("trust-report", help="Honest G0-G4 proof-coverage grade & explicit blind-spot report")

    sub.add_parser("drift", help="Verify SKILL.md, offline guides, and CLI/diagnostic registry have zero drift")

    p_rat = sub.add_parser("ratchet", help="Monotonic quality ratchet (never regress proof grade, laws, warnings, or complexity)")
    p_rat.add_argument("--base-ref", default=None, help="Git ref (e.g. main) to ratchet against")
    p_rat.add_argument("--save", action="store_true", help="Save current metrics as local ratchet baseline")

    p_fault = sub.add_parser("fault")
    fsub = p_fault.add_subparsers(dest="fault_cmd", required=True)
    p_fadd = fsub.add_parser("add")
    p_fadd.add_argument("world_id")
    p_fadd.add_argument("--id", dest="fault_id", required=True)
    p_fadd.add_argument("--statement", required=True)
    p_fadd.add_argument("--cmd", dest="repro_cmd", default=None)

    p_trace = sub.add_parser("trace")
    tsub = p_trace.add_subparsers(dest="trace_cmd", required=True)
    p_trec = tsub.add_parser("record")
    p_trec.add_argument("task_id")
    p_trec.add_argument("--component", required=True)
    p_trec.add_argument("--outcome", required=True)
    p_trec.add_argument("--summary", required=True)
    p_trec.add_argument("--artifact", default="")

    sub.add_parser("distill")

    p_evo = sub.add_parser("evolve")
    esub = p_evo.add_subparsers(dest="evolve_cmd", required=True)
    p_echk = esub.add_parser("check")
    p_echk.add_argument("--no-unit-tests", action="store_true")
    p_echk.add_argument("--update-baseline", action="store_true")

    sub.add_parser("migrate")

    p_surf = sub.add_parser("surface")
    p_surf.add_argument("--out", default=".wld/surface.html")

    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else find_repo_root()
    gate_key = resolve_gate_key(key_file=args.key_file)

    if args.cmd == "init":
        return emit(scaffold_repo(Path(args.dir), args.name), args.as_json)
    if args.cmd == "guide":
        res = read_guide(args.topic)
        if not args.as_json and res.get("ok") and "content" in res:
            print(res["content"])
            return 0
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "context":
        res = get_context(root, args.world_id)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "derive":
        res = derive_worlds(root, target_world=args.world_id, check_only=args.check)
        return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)
    if args.cmd == "check":
        res = run_full_check(root, target_world=args.world_id, update_cache=not args.no_cache, check_derive=not args.skip_derive_check)
        def _human(r):
            print(f"wld check: {'OK' if r['ok'] else 'FAILED'} ({r['worlds_checked']} worlds, {r['tasks_checked']} tasks, {r['errors']} errors, {r['warnings']} warnings, {r['duration_ms']}ms)")
            for d in r["diagnostics"]:
                print(f"  [{d['severity']}] {d['code']} @ {d['subject']}: {d['message']}")
        return emit(res, args.as_json, _human, exit_code=0 if res["ok"] else 1)
    if args.cmd == "audit":
        res = run_audit(root, target_world=args.world_id)
        return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)
    if args.cmd == "modelcheck":
        target = Path(args.target)
        if not target.is_absolute():
            target = (Path.cwd() / target).resolve()
        res = run_fsm_modelcheck(target, check_binding=not args.abstract_only)
        def _human(r):
            print(f"modelcheck [{r['name']}]: {r['proof_status']} (bound={r['bound_to_src']}, {r['states_explored']} states, {r['transitions_checked']} transitions, {r['sut_replays']} live replays, {r['duration_ms']}ms)")
            if r["verdict"] != "PASS":
                print(f"  violation: {r.get('violation') or r.get('error')}")
        return emit(res, args.as_json, _human, exit_code=0 if res["verdict"] == "PASS" else 1)
    if args.cmd == "lock":
        res = lock_world(root, args.world_id, gate_key=gate_key)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "verify":
        res = run_verify(
            root, args.task_id, args.role, args.agent_id, args.session_id, args.model, args.harness,
            fast=args.fast, tokens_in=args.tokens_in, tokens_out=args.tokens_out, cost_usd=args.cost_usd,
            breaker_attacks=args.breaker_attacks, breaker_exploits=args.breaker_exploits, breaker_notes=args.breaker_notes,
            gate_key=gate_key,
        )
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "gate":
        res = run_gate(root, args.task_id, gate_key=gate_key, base_ref=args.base_ref)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "frontier":
        res = compute_frontier(root, gate_key=gate_key)
        def _human(r):
            print("wld frontier:", r["counts"])
            for k in ["READY", "ACTIVE", "REWRITE_RECOMMENDED", "AWAITING_VERIFY", "READY_TO_MERGE", "ESCALATED", "BLOCKED"]:
                if r["frontier"][k]:
                    print(f"\n  {k}:")
                    for item in r["frontier"][k]:
                        print(f"    - {item['task_id']} ({item['world_id']} | Zone {item['zone']} | {item['mode']}): {item['objective']}")
        return emit(res, args.as_json, _human, exit_code=0)
    if args.cmd == "lease":
        res = manage_lease(root, args.task_id, args.agent_id, args.mode, args.release, args.consume, gate_key=gate_key)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "bakeoff":
        res = run_bakeoff(root, args.world_id, args.candidates)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "drift":
        res = run_drift_check(root)
        def _hd(r):
            print(f"wld drift: {'OK' if r['ok'] else 'DRIFT_DETECTED'} ({r['live_verbs_count']} verbs, {r['live_error_codes_count']} codes, {r['errors']} errors)")
            for i in r["issues"]:
                print(f"  [{i['code']}] {i['subject']}: {i['message']}")
        return emit(res, args.as_json, _hd, exit_code=0 if res["ok"] else 1)
    if args.cmd == "ratchet":
        res = run_ratchet(root, base_ref=args.base_ref, save_baseline=args.save)
        def _hr(r):
            print(f"wld ratchet: {r.get('ratchet') or r.get('action')} (vs {r.get('compared_against', 'local')})")
            for reg in r.get("regressions", []):
                print(f"  [{reg['code']}] {reg['subject']}: {reg['message']}")
        return emit(res, args.as_json, _hr, exit_code=0 if res["ok"] else 1)
    if args.cmd == "trust-report":
        res = run_trust_report(root)
        def _human(r):
            print("WORLD Trust Report (Honest Proof Coverage G0–G4):")
            for wid, info in r["worlds"].items():
                print(f"  - {wid} [Zone {info['zone']}] -> {info['grade']} (laws={info['laws_count']}, ast_ok={info['ast_audit_ok']}, loc={info['loc']})")
                for b in info["explicit_blind_spots"]:
                    print(f"      not proven: {b}")
        return emit(res, args.as_json, _human, exit_code=0)
    if args.cmd == "fault" and args.fault_cmd == "add":
        res = add_fault_law(root, args.world_id, args.fault_id, args.statement, repro_cmd=args.repro_cmd)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "trace" and args.trace_cmd == "record":
        res = record_trace(root, args.task_id, args.component, args.outcome, args.summary, artifact_ref=args.artifact)
        return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)
    if args.cmd == "distill":
        return emit(run_distill(root), args.as_json, exit_code=0)
    if args.cmd == "evolve" and args.evolve_cmd == "check":
        res = run_evolve_check(root, run_tests=not args.no_unit_tests, update_baseline=args.update_baseline)
        def _human(r):
            print(f"wld evolve check: {r['gate']} (check_ok={r['check_ok']}, drift_ok={r['drift_ok']}, laws={r['laws_passed']} passed / {r['laws_failed']} failed, {r['duration_ms']}ms)")
        return emit(res, args.as_json, _human, exit_code=0 if res["ok"] else 1)
    if args.cmd == "migrate":
        return emit(run_migrate(root), args.as_json, exit_code=0)
    if args.cmd == "surface":
        return emit(generate_surface(root, root / args.out), args.as_json, exit_code=0)
    return 1
