"""CLI command router for WORLD Engine v5.0 (`wld`)."""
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
    resolve_inheritance_chain,
)
from .drift import run_drift_check
from .evolve import add_fault_law, record_trace, run_bakeoff, run_distill, run_evolve_check, run_migrate, run_trust_report
from .frontier import compute_frontier, manage_lease
from .fsm import run_fsm_modelcheck
from .judge import run_judge, run_verify
from .linter import run_full_check
from .mine import resolve_disagreement, run_disagreement_mining
from .mutate import add_lexicon_term, add_task, add_world, compute_blast_radius, remove_world, render_world_map, reopen_task, scaffold_repo
from .mutate_laws import run_mutation_test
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
    return [x.strip() for x in val.split(",") if x.strip()] if val else []


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wld", description=f"WORLD Engine Physics CLI v{VERSION}")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--root", type=str, default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--dir", default=".")
    p_init.add_argument("--name", default="root")
    p_init.add_argument("--outcome", default=None)

    p_guide = sub.add_parser("guide")
    p_guide.add_argument("topic", nargs="?", default=None)

    p_ctx = sub.add_parser("context")
    p_ctx.add_argument("world_id", nargs="?", default=None)

    sub.add_parser("map")

    p_imp = sub.add_parser("impact")
    p_imp.add_argument("world_id")

    p_world = sub.add_parser("world")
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

    p_task = sub.add_parser("task")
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

    p_lex = sub.add_parser("lexicon")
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
    p_chk.add_argument("--strict-lexicon", action="store_true")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("world_id", nargs="?", default=None)

    p_mc = sub.add_parser("modelcheck")
    p_mc.add_argument("target")
    p_mc.add_argument("--abstract-only", action="store_true")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("task_id")
    p_ver.add_argument("--model", default="unknown")
    p_ver.add_argument("--harness", default="unknown")
    p_ver.add_argument("--fast", action="store_true")
    p_ver.add_argument("--no-cache", action="store_true")
    p_ver.add_argument("--require-sandbox", action="store_true")
    p_ver.add_argument("--holdout-dir", default=None)
    p_ver.add_argument("--tokens-in", type=int, default=0)
    p_ver.add_argument("--tokens-out", type=int, default=0)
    p_ver.add_argument("--cost-usd", type=float, default=0.0)

    p_jdg = sub.add_parser("judge")
    p_jdg.add_argument("--base-ref", default="main")
    p_jdg.add_argument("--head-ref", default=None)
    p_jdg.add_argument("--holdout-dir", default=None)
    p_jdg.add_argument("--world", action="append", dest="worlds", default=None)
    p_jdg.add_argument("--allow-contract-changes", action="store_true")
    p_jdg.add_argument("--require-sandbox", action="store_true")

    p_mut = sub.add_parser("mutate")
    p_mut.add_argument("world_id")
    p_mut.add_argument("--max-mutants", type=int, default=25)
    p_mut.add_argument("--require-sandbox", action="store_true")

    p_mine = sub.add_parser("mine")
    msub = p_mine.add_subparsers(dest="mine_cmd", required=True)
    p_mrun = msub.add_parser("run")
    p_mrun.add_argument("world_id")
    p_mrun.add_argument("--candidates", nargs="+", required=True)
    p_mrun.add_argument("--probe", default="seams/mine_probe.py")
    p_mrun.add_argument("--cases", type=int, default=200)
    p_mrun.add_argument("--seed", type=int, default=42)
    p_mrun.add_argument("--require-sandbox", action="store_true")
    p_mres = msub.add_parser("resolve")
    p_mres.add_argument("world_id")
    p_mres.add_argument("--id", dest="law_id", required=True)
    p_mres.add_argument("--input-json", required=True)
    p_mres.add_argument("--expected-json", required=True)
    p_mres.add_argument("--statement", default=None)
    p_mres.add_argument("--probe", default="seams/mine_probe.py")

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
    p_bake.add_argument("--require-sandbox", action="store_true")

    p_tr = sub.add_parser("trust-report")
    p_tr.add_argument("--with-mutation", action="store_true")
    p_tr.add_argument("--max-mutants", type=int, default=15)

    sub.add_parser("drift")

    p_rat = sub.add_parser("ratchet")
    p_rat.add_argument("--base-ref", default=None)
    p_rat.add_argument("--save", action="store_true")
    p_rat.add_argument("--with-mutation", action="store_true")

    p_fault = sub.add_parser("fault")
    fsub = p_fault.add_subparsers(dest="fault_cmd", required=True)
    p_fadd = fsub.add_parser("add")
    p_fadd.add_argument("world_id")
    p_fadd.add_argument("--id", dest="fault_id", required=True)
    p_fadd.add_argument("--statement", required=True)
    p_fadd.add_argument("--cmd", dest="repro_cmd", default=None)
    p_fadd.add_argument("--script-file", default=None)
    p_fadd.add_argument("--verify-fails-on", default=None)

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


def _cmd_init(args, _root):
    return emit(scaffold_repo(Path(args.dir), args.name, outcome=args.outcome), args.as_json)

def _cmd_guide(args, _root):
    res = read_guide(args.topic)
    if not args.as_json and res.get("ok") and "content" in res:
        print(res["content"])
        return 0
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_context(args, root):
    res = get_context(root, args.world_id)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_map(args, root):
    res = render_world_map(root)
    return emit(res, args.as_json, lambda r: print(r["tree"]), exit_code=0)

def _cmd_impact(args, root):
    res = compute_blast_radius(root, args.world_id)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_world(args, root):
    if args.world_cmd == "add":
        res = add_world(root, args.world_id, args.parent, args.zone, args.outcome, _csv_list(args.anti_vision), _csv_list(args.archetypes), _csv_list(args.consumes), _csv_list(args.needs), tainted=args.tainted)
    else:
        res = remove_world(root, args.world_id, force=args.force)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_task(args, root):
    if args.task_cmd == "add":
        res = add_task(root, args.task_id, args.world, args.mode, args.concurrency, args.objective, _csv_list(args.depends_on), parent_task=args.parent_task)
    else:
        res = reopen_task(root, args.task_id, args.reason)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_lexicon(args, root):
    res = add_lexicon_term(root, args.term, args.definition, _csv_list(args.forbid))
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_derive(args, root):
    res = derive_worlds(root, target_world=args.world_id, check_only=args.check)
    return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)

def _cmd_check(args, root):
    res = run_full_check(root, target_world=args.world_id, update_cache=not args.no_cache, check_derive=not args.skip_derive_check, strict_lexicon=args.strict_lexicon)
    def _h(r):
        print(f"wld check: {'OK' if r['ok'] else 'FAILED'} ({r['worlds_checked']} worlds, {r['tasks_checked']} tasks, {r['errors']} errors, {r['warnings']} warnings, {r['duration_ms']}ms)")
        for d in r["diagnostics"]:
            print(f"  [{d['severity']}] {d['code']} @ {d['subject']}: {d['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_audit(args, root):
    res = run_audit(root, target_world=args.world_id)
    return emit(res, args.as_json, exit_code=0 if res["ok"] else 1)

def _cmd_modelcheck(args, _root):
    target = Path(args.target)
    if not target.is_absolute():
        target = (Path.cwd() / target).resolve()
    res = run_fsm_modelcheck(target, check_binding=not args.abstract_only)
    def _h(r):
        print(f"modelcheck [{r['name']}]: {r['status']} (bound={r['bound_to_src']}, {r['states_explored']} states, {r['transitions_checked']} transitions, {r.get('sut_replays',0)} replays, {r.get('forbidden_probes',0)} forbidden probes, {r['duration_ms']}ms)")
    return emit(res, args.as_json, _h, exit_code=0 if res["verdict"] == "PASS" else 1)

def _cmd_verify(args, root):
    hdir = Path(args.holdout_dir).resolve() if args.holdout_dir else None
    res = run_verify(
        root, args.task_id, model=args.model, harness=args.harness, fast=args.fast,
        use_cache=not args.no_cache, require_sandbox=args.require_sandbox, holdout_dir=hdir,
        tokens_in=args.tokens_in, tokens_out=args.tokens_out, cost_usd=args.cost_usd,
    )
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_judge(args, root):
    hdir = Path(args.holdout_dir).resolve() if args.holdout_dir else None
    res = run_judge(
        root, base_ref=args.base_ref, head_ref=args.head_ref, holdout_dir=hdir,
        target_worlds=args.worlds, allow_contract_changes=args.allow_contract_changes,
        require_sandbox=args.require_sandbox,
    )
    def _h(r):
        print(f"wld judge: {r['judge']} (base={r.get('base_ref')}, sandbox={r.get('sandbox_backend')}, visible={r.get('visible_pass_rate')}, holdout={r.get('holdout_pass_rate')}, gap={r.get('reward_hacking_gap')}, {r.get('duration_ms')}ms)")
        for e in r.get("errors", []):
            print(f"  [{e['code']}] {e['subject']}: {e['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res.get("ok") else 1)

def _cmd_mutate(args, root):
    res = run_mutation_test(root, args.world_id, max_mutants=args.max_mutants, require_sandbox=args.require_sandbox)
    def _h(r):
        print(f"wld mutate [{args.world_id}]: score={r.get('mutation_score')}% ({r.get('mutants_killed',0)}/{r.get('mutants_total',0)} killed, {r.get('mutants_survived',0)} survived, {r.get('duration_ms',0)}ms)")
        for s in r.get("surviving_mutants", []):
            print(f"  [SURVIVED] {s['mutant_id']} @ {s['file']}:{s['line']} ({s['description']})")
    return emit(res, args.as_json, _h, exit_code=0 if res.get("ok") else 1)

def _cmd_mine(args, root):
    if args.mine_cmd == "run":
        res = run_disagreement_mining(root, args.world_id, args.candidates, probe_rel=args.probe, cases=args.cases, seed=args.seed, require_sandbox=args.require_sandbox)
    else:
        res = resolve_disagreement(root, args.world_id, args.law_id, args.input_json, args.expected_json, statement=args.statement, probe_rel=args.probe)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_frontier(args, root):
    res = compute_frontier(root)
    def _h(r):
        print("wld frontier:", r["counts"])
        for k in ["READY", "ACTIVE", "REWRITE_RECOMMENDED", "STALE_NEEDS_REVERIFY", "AWAITING_JUDGE", "ESCALATED", "BLOCKED"]:
            if r["frontier"][k]:
                print(f"\n  {k}:")
                for item in r["frontier"][k]:
                    print(f"    - {item['task_id']} ({item['world_id']} | Zone {item['zone']} | {item['mode']}): {item['objective']}")
    return emit(res, args.as_json, _h, exit_code=0)

def _cmd_lease(args, root):
    res = manage_lease(root, args.task_id, args.agent_id, args.mode, args.release, args.consume)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_bakeoff(args, root):
    res = run_bakeoff(root, args.world_id, args.candidates, require_sandbox=args.require_sandbox)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_trust_report(args, root):
    res = run_trust_report(root, with_mutation=args.with_mutation, max_mutants=args.max_mutants)
    def _h(r):
        print(f"WORLD Empirical Evidence Report (sandbox={r['sandbox_backend']}):")
        for wid, info in r["worlds"].items():
            ms = f"{info['mutation_score']}% ({info['mutants_killed']}/{info['mutants_total']})" if info["mutation_score"] is not None else "unmeasured"
            print(f"  - {wid} [Zone {info['zone']}] laws={info['laws_verdict']} ({info['laws_count']}) | mutation={ms} | model_bound={info['model_tested_with_src']} | loc={info['loc']}")
            for b in info["explicit_blind_spots"]:
                print(f"      blind spot: {b}")
    return emit(res, args.as_json, _h, exit_code=0)

def _cmd_drift(args, root):
    res = run_drift_check(root)
    def _h(r):
        print(f"wld drift: {'OK' if r['ok'] else 'DRIFT_DETECTED'} ({r['live_verbs_count']} verbs, {r['live_error_codes_count']} codes, {r['errors']} errors)")
        for i in r["issues"]:
            print(f"  [{i['code']}] {i['subject']}: {i['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_ratchet(args, root):
    res = run_ratchet(root, base_ref=args.base_ref, save_baseline=args.save, with_mutation=args.with_mutation)
    def _h(r):
        print(f"wld ratchet: {r.get('ratchet') or r.get('action')} (vs {r.get('compared_against', 'local')})")
        for reg in r.get("regressions", []):
            print(f"  [{reg['code']}] {reg['subject']}: {reg['message']}")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_fault(args, root):
    res = add_fault_law(root, args.world_id, args.fault_id, args.statement, repro_cmd=args.repro_cmd, script_file=args.script_file, verify_fails_on=args.verify_fails_on)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_trace(args, root):
    res = record_trace(root, args.task_id, args.component, args.outcome, args.summary, artifact_ref=args.artifact)
    return emit(res, args.as_json, exit_code=0 if res.get("ok") else 1)

def _cmd_distill(args, root):
    return emit(run_distill(root), args.as_json, exit_code=0)

def _cmd_evolve(args, root):
    res = run_evolve_check(root, run_tests=not args.no_unit_tests, update_baseline=args.update_baseline)
    def _h(r):
        print(f"wld evolve check: {r['gate']} (check_ok={r['check_ok']}, drift_ok={r['drift_ok']}, sandbox={r['sandbox_backend']}, laws={r['laws_passed']} passed / {r['laws_failed']} failed, {r['duration_ms']}ms)")
    return emit(res, args.as_json, _h, exit_code=0 if res["ok"] else 1)

def _cmd_migrate(args, root):
    return emit(run_migrate(root), args.as_json, exit_code=0)

def _cmd_surface(args, root):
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
    "verify": _cmd_verify,
    "judge": _cmd_judge,
    "mutate": _cmd_mutate,
    "mine": _cmd_mine,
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
    handler = DISPATCH.get(args.cmd)
    return handler(args, root) if handler else 1
