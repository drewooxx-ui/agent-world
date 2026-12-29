"""CLI command router for WORLD Engine v4.0 (`wld`)."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from . import VERSION
from .archetypes import derive_worlds, resolve_effective_world
from .audit import run_audit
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
)
from .drift import run_drift_check
from .evolve import add_fault_law, record_trace, run_bakeoff, run_distill, run_evolve_check, run_migrate, run_trust_report
from .frontier import compute_frontier, manage_lease
from .fsm import run_fsm_modelcheck
from .gate import lock_world, run_gate, run_verify
from .linter import run_full_check
from .mutate import add_lexicon_term, add_task, add_world, compute_blast_radius, remove_world, render_world_map, reopen_task, scaffold_repo
from .ratchet import run_ratchet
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


def _csv_list(val: Optional[str]) -> List[str]:
    if not val:
        return []
    return [x.strip() for x in val.split(",") if x.strip()]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wld", description=f"WORLD Engine Physics CLI v{VERSION}")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--root", type=str, default=None)
    parser.add_argument("--key-file", type=str, default=None, help="External HMAC gate key file")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Batteries-included Day-0 WORLD repo bootstrap")
    p_init.add_argument("--dir", default=".")
    p_init.add_argument("--name", default="root")
    p_init.add_argument("--outcome", default=None)

    p_guide = sub.add_parser("guide", help="Read offline version-locked micro-guides")
    p_guide.add_argument("topic", nargs="?", default=None)

    p_ctx = sub.add_parser("context", help="Resolve inherited orientation & archetype physics")
    p_ctx.add_argument("world_id", nargs="?", default=None)

    sub.add_parser("map", help="Display compact fractal World topology tree")

    p_imp = sub.add_parser("impact", help="Compute blast radius before changing or removing a World/Seam")
    p_imp.add_argument("world_id")

    p_world = sub.add_parser("world", help="Live World graph mutations (add / remove)")
    wsub = p_world.add_subparsers(dest="world_cmd", required=True)
    p_wadd = wsub.add_parser("add")
    p_wadd.add_argument("world_id")
    p_wadd.add_argument("--parent", default=None)
    p_wadd.add_argument("--zone", choices=["A", "B"], default="B")
    p_wadd.add_argument("--outcome", required=True)
    p_wadd.add_argument("--anti-vision", default="")
    p_wadd.add_argument("--archetypes", default="")
    p_wadd.add_argument("--consumes", default="")
    p_wadd.add_argument("--needs", default="")
    p_wadd.add_argument("--tainted", action="store_true")
    p_wrm = wsub.add_parser("remove")
    p_wrm.add_argument("world_id")
    p_wrm.add_argument("--force", action="store_true")

    p_task = sub.add_parser("task", help="Live Task graph mutations (add / reopen)")
    tsub_t = p_task.add_subparsers(dest="task_cmd", required=True)
    p_tadd = tsub_t.add_parser("add")
    p_tadd.add_argument("task_id")
    p_tadd.add_argument("--world", required=True)
    p_tadd.add_argument("--mode", choices=["SPIKE", "BUILD", "HILL_CLIMB"], default="BUILD")
    p_tadd.add_argument("--concurrency", choices=["mut", "race_ok", "scope", "all"], default="mut")
    p_tadd.add_argument("--objective", required=True)
    p_tadd.add_argument("--depends-on", default="")
    p_tadd.add_argument("--parent-task", default=None)
    p_treo = tsub_t.add_parser("reopen")
    p_treo.add_argument("task_id")
    p_treo.add_argument("--reason", default="upstream_iteration")

    p_lex = sub.add_parser("lexicon", help="Evolve canonical domain vocabulary (add)")
    lsub = p_lex.add_subparsers(dest="lex_cmd", required=True)
    p_ladd = lsub.add_parser("add")
    p_ladd.add_argument("term")
    p_ladd.add_argument("--definition", required=True)
    p_ladd.add_argument("--forbid", default="")

    p_drv = sub.add_parser("derive")
    p_drv.add_argument("world_id", nargs="?", default=None)
    p_drv.add_argument("--check", action="store_true")

    p_chk = sub.add_parser("check")
    p_chk.add_argument("world_id", nargs="?", default=None)
    p_chk.add_argument("--no-cache", action="store_true")
    p_chk.add_argument("--skip-derive-check", action="store_true")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("world_id", nargs="?", default=None)

    p_mc = sub.add_parser("modelcheck")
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
    p_gate.add_argument("--base-ref", default=None)

    sub.add_parser("frontier")

    p_lease = sub.add_parser("lease")
    p_lease.add_argument("task_id")
    p_lease.add_argument("--agent", dest="agent_id", default=None)
    p_lease.add_argument("--mode", choices=["mut", "race_ok", "scope", "all"], default="mut")
    p_lease.add_argument("--release", action="store_true")
    p_lease.add_argument("--consume", default=None)

    p_bake = sub.add_parser("bakeoff")
    p_bake.add_argument("world_id")
    p_bake.add_argument("--candidates", nargs="+", required=True)

    sub.add_parser("trust-report")
    sub.add_parser("drift")

    p_rat = sub.add_parser("ratchet")
    p_rat.add_argument("--base-ref", default=None)
    p_rat.add_argument("--save", action="store_true")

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
    return parser


def _cmd_init(args, _root, _key):
    return emit(scaffold_repo(Path(args.dir), args.name, outcome=args.outcome), args.as_json)

def _cmd_guide(args, _root, _key):
    res = read_guide(args.topic)
    if not args.as_json and res.get("ok") and "content" in res:
        print(res["content"])
        return 0
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_context(args, root, _key):
    res = get_context(root, args.world_id)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_map(args, root, _key):
    res = render_world_map(root)
    return emit(res, args.as_json, lambda r: print(r["tree"]), exit_code=0)

def _cmd_impact(args, root, _key):
    res = compute_blast_radius(root, args.world_id)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_world(args, root, _key):
    if args.world_cmd == "add":
        res = add_world(
            root, args.world_id, args.parent, args.zone, args.outcome,
            _csv_list(args.anti_vision), _csv_list(args.archetypes),
            _csv_list(args.consumes), _csv_list(args.needs), tainted=args.tainted,
        )
    else:
        res = remove_world(root, args.world_id, force=args.force)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_task(args, root, _key):
    if args.task_cmd == "add":
        res = add_task(root, args.task_id, args.world, args.mode, args.concurrency, args.objective, _csv_list(args.depends_on), parent_task=args.parent_task)
    else:
        res = reopen_task(root, args.task_id, args.reason)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_lexicon(args, root, _key):
    res = add_lexicon_term(root, args.term, args.definition, _csv_list(args.forbid))
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_derive(args, root, _key):
    res = derive_worlds(root, target_world=args.world_id, check_only=args.check)
    return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)

def _cmd_check(args, root, _key):
    res = run_full_check(root, target_world=args.world_id, update_cache=not args.no_cache, check_derive=not args.skip_derive_check)
    def _h(r):
        print(f"wld check: {'OK' if r['ok'] else 'FAILED'} ({r['worlds_checked']} worlds, {r['tasks_checked']} tasks, {r['errors']} errors, {r['warnings']} warnings, {r['duration_ms']}ms)")
        for d in r["diagnostics"]:
            print(f"  [{d['severity']}] {d['code']} @ {d['subject']}: {d['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_audit(args, root, _key):
    res = run_audit(root, target_world=args.world_id)
    return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)

def _cmd_modelcheck(args, _root, _key):
    target = Path(args.target)
    if not target.is_absolute():
        target = (Path.cwd() / target).resolve()
    res = run_fsm_modelcheck(target, check_binding=not args.abstract_only)
    def _h(r):
        print(f"modelcheck [{r['name']}]: {r['proof_status']} (bound={r['bound_to_src']}, {r['states_explored']} states, {r['transitions_checked']} transitions, {r['sut_replays']} live replays, {r['duration_ms']}ms)")
        if r["verdict"] != "PASS":
            print(f"  violation: {r.get('violation') or r.get('error')}")
    return emit(res, args.as_json, _h, exit_code=0 if res["verdict"] == "PASS" else 1)

def _cmd_lock(args, root, key):
    res = lock_world(root, args.world_id, gate_key=key)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_verify(args, root, key):
    res = run_verify(
        root, args.task_id, args.role, args.agent_id, args.session_id, args.model, args.harness,
        fast=args.fast, tokens_in=args.tokens_in, tokens_out=args.tokens_out, cost_usd=args.cost_usd,
        breaker_attacks=args.breaker_attacks, breaker_exploits=args.breaker_exploits, breaker_notes=args.breaker_notes,
        gate_key=key,
    )
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_gate(args, root, key):
    res = run_gate(root, args.task_id, gate_key=key, base_ref=args.base_ref)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_frontier(args, root, key):
    res = compute_frontier(root, gate_key=key)
    def _h(r):
        print("wld frontier:", r["counts"])
        for k in ["READY", "ACTIVE", "REWRITE_RECOMMENDED", "STALE_NEEDS_REVERIFY", "AWAITING_VERIFY", "READY_TO_MERGE", "ESCALATED", "BLOCKED"]:
            if r["frontier"][k]:
                print(f"\n  {k}:")
                for item in r["frontier"][k]:
                    print(f"    - {item['task_id']} ({item['world_id']} | Zone {item['zone']} | {item['mode']}): {item['objective']}")
    return emit(res, args.as_json, _h, exit_code=0)

def _cmd_lease(args, root, key):
    res = manage_lease(root, args.task_id, args.agent_id, args.mode, args.release, args.consume, gate_key=key)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_bakeoff(args, root, _key):
    res = run_bakeoff(root, args.world_id, args.candidates)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_trust_report(args, root, _key):
    res = run_trust_report(root)
    def _h(r):
        print("WORLD Trust Report (Honest Proof Coverage G0–G4):")
        for wid, info in r["worlds"].items():
            print(f"  - {wid} [Zone {info['zone']}] -> {info['grade']} (laws={info['laws_count']}, ast_ok={info['ast_audit_ok']}, loc={info['loc']})")
            for b in info["explicit_blind_spots"]:
                print(f"      not proven: {b}")
    return emit(res, args.as_json, _h, exit_code=0)

def _cmd_drift(args, root, _key):
    res = run_drift_check(root)
    def _h(r):
        print(f"wld drift: {'OK' if r['ok'] else 'DRIFT_DETECTED'} ({r['live_verbs_count']} verbs, {r['live_error_codes_count']} codes, {r['errors']} errors)")
        for i in r["issues"]:
            print(f"  [{i['code']}] {i['subject']}: {i['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_ratchet(args, root, _key):
    res = run_ratchet(root, base_ref=args.base_ref, save_baseline=args.save)
    def _h(r):
        print(f"wld ratchet: {r.get('ratchet') or r.get('action')} (vs {r.get('compared_against', 'local')})")
        for reg in r.get("regressions", []):
            print(f"  [{reg['code']}] {reg['subject']}: {reg['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_fault(args, root, _key):
    res = add_fault_law(root, args.world_id, args.fault_id, args.statement, repro_cmd=args.repro_cmd)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_trace(args, root, _key):
    res = record_trace(root, args.task_id, args.component, args.outcome, args.summary, artifact_ref=args.artifact)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_distill(args, root, _key):
    return emit(run_distill(root), args.as_json, exit_code=0)

def _cmd_evolve(args, root, _key):
    res = run_evolve_check(root, run_tests=not args.no_unit_tests, update_baseline=args.update_baseline)
    def _h(r):
        print(f"wld evolve check: {r['gate']} (check_ok={r['check_ok']}, drift_ok={r['drift_ok']}, laws={r['laws_passed']} passed / {r['laws_failed']} failed, {r['duration_ms']}ms)")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_migrate(args, root, _key):
    return emit(run_migrate(root), args.as_json, exit_code=0)

def _cmd_surface(args, root, _key):
    return emit(generate_surface(root, root / args.out), args.as_json, exit_code=0)


DISPATCH = {
    "init": _cmd_init,
    "guide": _cmd_guide,
    "context": _cmd_context,
    "map": _cmd_map,
    "impact": _cmd_impact,
    "world": _cmd_world,
    "task": _cmd_task,
    "lexicon": _cmd_lexicon,
    "derive": _cmd_derive,
    "check": _cmd_check,
    "audit": _cmd_audit,
    "modelcheck": _cmd_modelcheck,
    "lock": _cmd_lock,
    "verify": _cmd_verify,
    "gate": _cmd_gate,
    "frontier": _cmd_frontier,
    "lease": _cmd_lease,
    "bakeoff": _cmd_bakeoff,
    "trust-report": _cmd_trust_report,
    "drift": _cmd_drift,
    "ratchet": _cmd_ratchet,
    "fault": _cmd_fault,
    "trace": _cmd_trace,
    "distill": _cmd_distill,
    "evolve": _cmd_evolve,
    "migrate": _cmd_migrate,
    "surface": _cmd_surface,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else find_repo_root()
    gate_key = resolve_gate_key(key_file=args.key_file)
    handler = DISPATCH.get(args.cmd)
    if handler is None:
        return 1
    return handler(args, root, gate_key)
