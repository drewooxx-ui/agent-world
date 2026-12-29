"""Disagreement Mining (`wld mine`):
Runs 2+ passing candidate implementations on the exact same randomized/deterministic
input corpus inside the OS sandbox. Wherever two passing candidates produce DIFFERENT
outputs on the same input, the specification is SILENT — surfaces that exact concrete
case to the human ("A returns X, B returns Y: which is right?") and `wld mine resolve`
compiles the human's answer directly into a permanent executable law."""
from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .archetypes import derive_worlds
from .core import diag, discover_worlds, save_json, utc_now
from .judge import run_world_laws
from .sandbox import run_sandboxed_shell


def run_disagreement_mining(
    root: Path,
    world_id: str,
    candidate_dirs: List[str],
    probe_rel: str = "seams/mine_probe.py",
    cases: int = 200,
    seed: int = 42,
    require_sandbox: bool = False,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check `wld map`.")}
    if len(candidate_dirs) < 2:
        return {"ok": False, "error": diag("ERR_MINE_NEED_TWO", "ERROR", world_id, "Disagreement mining requires >= 2 candidate directories.", "Pass `--candidates dirA dirB`.")}

    winfo = worlds[world_id]
    wrel = winfo["rel_path"]
    probe_path = winfo["path"] / probe_rel
    if not probe_path.exists():
        return {"ok": False, "error": diag("ERR_MINE_MISSING_PROBE", "ERROR", probe_rel, f"Probe script '{probe_rel}' not found in '{world_id}'.", "Create seams/mine_probe.py emitting JSON list of {input, output} records.")}

    passing_outputs: Dict[str, List[Dict[str, Any]]] = {}
    disqualified: List[Dict[str, Any]] = []

    for cdir_str in candidate_dirs:
        cpath = Path(cdir_str).resolve()
        if not cpath.exists():
            disqualified.append({"candidate": cdir_str, "reason": "directory_not_found"})
            continue
        tmp = Path(tempfile.mkdtemp(prefix="wld-mine-"))
        try:
            iso = tmp / "repo"
            shutil.copytree(root, iso, ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__"))
            target_src = (iso / wrel / "src") if wrel != "." else (iso / "src")
            if target_src.exists():
                shutil.rmtree(target_src)
            shutil.copytree(cpath, target_src)

            iso_worlds = discover_worlds(iso)
            iso_winfo = iso_worlds[world_id]
            verdict, _ = run_world_laws(iso, iso_winfo, worlds=iso_worlds, fast=False, use_cache=False, require_sandbox=require_sandbox)
            if verdict != "PASS":
                disqualified.append({"candidate": cpath.name, "reason": f"failed_existing_laws ({verdict})"})
                continue

            # Run shared deterministic probe inside OS sandbox
            cmd = f"python {probe_rel} --cases {cases} --seed {seed}"
            sres = run_sandboxed_shell(
                cmd,
                cwd=iso_winfo["path"],
                needs=iso_winfo["data"].get("needs", []),
                tainted_input=bool(iso_winfo["data"].get("tainted_input", False)),
                timeout_sec=60,
                require_sandbox=require_sandbox,
                stdout_limit=0,
            )
            if sres["verdict"] != "PASS":
                disqualified.append({"candidate": cpath.name, "reason": f"probe_failed: {sres.get('stderr_tail', '')[:200]}"})
                continue
            try:
                records = json.loads(sres["stdout_tail"])
            except Exception as exc:
                disqualified.append({"candidate": cpath.name, "reason": f"probe_invalid_json: {exc}"})
                continue
            passing_outputs[cpath.name] = records
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    if len(passing_outputs) < 2:
        return {
            "ok": False,
            "world_id": world_id,
            "passing_candidates": sorted(passing_outputs.keys()),
            "disqualified": disqualified,
            "disagreements": [],
            "message": "Need at least 2 passing candidates to mine disagreements.",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    cand_names = sorted(passing_outputs.keys())
    n_cases = min(len(passing_outputs[c]) for c in cand_names)
    disagreements: List[Dict[str, Any]] = []

    for i in range(n_cases):
        inp = passing_outputs[cand_names[0]][i]["input"]
        outs = {c: passing_outputs[c][i]["output"] for c in cand_names}
        unique_outs = {json.dumps(v, sort_keys=True) for v in outs.values()}
        if len(unique_outs) > 1:
            disagreements.append({
                "case_index": i,
                "input": inp,
                "outputs": outs,
                "human_question": f"All {len(cand_names)} candidates pass current laws yet disagree on input {json.dumps(inp, sort_keys=True)}. Which output is right?",
                "resolve_hint": f"wld mine resolve {world_id} --id SPEC-XXX --input-json '{json.dumps(inp)}' --expected-json '<chosen_output_json>'",
            })

    return {
        "ok": True,
        "world_id": world_id,
        "passing_candidates": cand_names,
        "disqualified": disqualified,
        "cases_compared": n_cases,
        "disagreements_found": len(disagreements),
        "disagreements": disagreements[:20],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def resolve_disagreement(
    root: Path,
    world_id: str,
    law_id: str,
    input_json: str,
    expected_json: str,
    statement: Optional[str] = None,
    probe_rel: str = "seams/mine_probe.py",
) -> Dict[str, Any]:
    """Compile a human's resolution of a mined disagreement directly into a permanent executable law."""
    worlds = discover_worlds(root)
    if world_id not in worlds:
        return {"ok": False, "error": diag("ERR_UNKNOWN_WORLD", "ERROR", world_id, f"World '{world_id}' not found.", "Check `wld map`.")}
    winfo = worlds[world_id]
    wdir: Path = winfo["path"]
    wdata = winfo["data"]

    if law_id in {inv.get("id") for inv in wdata.get("laws", {}).get("invariants", [])}:
        return {"ok": False, "error": diag("ERR_DUPLICATE_FAULT_ID", "ERROR", law_id, f"Law '{law_id}' already exists.", "Pick unique id.")}

    inp_obj = json.loads(input_json)
    exp_obj = json.loads(expected_json)

    law_rel = f"laws/mined/{law_id.lower().replace(' ', '_')}.py"
    law_file = wdir / law_rel
    law_file.parent.mkdir(parents=True, exist_ok=True)
    law_code = (
        f'"""Mined specification law {law_id}: compiled from human disagreement resolution."""\n'
        f"import json, subprocess, sys\n"
        f"from pathlib import Path\n\n"
        f"INP = {inp_obj!r}\n"
        f"EXPECTED = {exp_obj!r}\n"
        f"p = subprocess.run([sys.executable, {probe_rel!r}, '--single-input', json.dumps(INP)], capture_output=True, text=True)\n"
        f"assert p.returncode == 0, f'Probe failed: {{p.stderr}}'\n"
        f"actual = json.loads(p.stdout)\n"
        f"assert actual == EXPECTED, f'{law_id} VIOLATION: input={{INP}} expected={{EXPECTED}} actual={{actual}}'\n"
        f'print("{law_id} PASS")\n'
    )
    law_file.write_text(law_code, encoding="utf-8")

    stmt = statement or f"Disagreement case {law_id} matches locked expected output on canonical input."
    wdata.setdefault("laws", {}).setdefault("invariants", []).append({
        "id": law_id,
        "statement": stmt,
        "enforcement": f"cmd:python {law_rel}",
        "class": "semantics",
        "mined_at": utc_now(),
    })
    save_json(winfo["file"], wdata)
    derive_worlds(root, target_world=world_id, check_only=False)
    return {"ok": True, "world_id": world_id, "law_id": law_id, "law_file": law_rel}
