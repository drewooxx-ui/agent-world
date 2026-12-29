"""Exhaustive BFS Model-Based Tester (zero `eval()` calls).
Explores every reachable finite state, replays enabled transitions against real `src/`
when a `binding` is configured, AND probes disabled/forbidden actions when the SUT
implements `rejects_forbidden(action_name)` so code cannot silently permit what the model forbids."""
from __future__ import annotations

import ast
import collections
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .core import load_json


def _eval_node(node: ast.AST, env: Dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise ValueError(f"Unknown FSM state variable: {node.id!r}")
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(e, env) for e in node.elts)
    if isinstance(node, ast.List):
        return [_eval_node(e, env) for e in node.elts]
    if isinstance(node, ast.Set):
        return {_eval_node(e, env) for e in node.elts}
    if isinstance(node, ast.Dict):
        return {_eval_node(k, env): _eval_node(v, env) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.Subscript):
        return _eval_node(node.value, env)[_eval_node(node.slice, env)]
    if isinstance(node, ast.UnaryOp):
        val = _eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not val
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.UAdd):
            return +val
        raise ValueError(f"Unsupported unary op: {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            res = True
            for v in node.values:
                res = _eval_node(v, env)
                if not res:
                    return res
            return res
        if isinstance(node.op, ast.Or):
            res = False
            for v in node.values:
                res = _eval_node(v, env)
                if res:
                    return res
            return res
    if isinstance(node, ast.BinOp):
        l = _eval_node(node.left, env)
        r = _eval_node(node.right, env)
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        if isinstance(node.op, ast.Mult):
            return l * r
        if isinstance(node.op, ast.Div):
            return l / r
        if isinstance(node.op, ast.FloorDiv):
            return l // r
        if isinstance(node.op, ast.Mod):
            return l % r
        raise ValueError(f"Unsupported binary op: {type(node.op).__name__}")
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval_node(comp, env)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.In):
                ok = left in right
            elif isinstance(op, ast.NotIn):
                ok = left not in right
            else:
                raise ValueError(f"Unsupported compare op: {type(op).__name__}")
            if not ok:
                return False
            left = right
        return True
    raise ValueError(f"Disallowed AST node '{type(node).__name__}' in FSM expression")


def safe_eval_state_expr(expr: str, state: Dict[str, Any]) -> Any:
    return _eval_node(ast.parse(expr, mode="eval"), state)


def _load_binding_factory(fsm_path: Path, binding: Dict[str, Any]):
    mod_rel = binding["module"]
    factory_name = binding.get("factory", "create_sut")
    world_dir = fsm_path.parent.parent if fsm_path.parent.name == "laws" else fsm_path.parent
    mod_path = (world_dir / mod_rel).resolve()
    if not mod_path.exists():
        mod_path = (fsm_path.parent / mod_rel).resolve()
    if not mod_path.exists():
        raise FileNotFoundError(f"FSM binding module not found: {mod_rel}")
    if str(world_dir) not in sys.path:
        sys.path.insert(0, str(world_dir))
    spec = importlib.util.spec_from_file_location(f"wld_fsm_bind_{mod_path.stem}_{abs(hash(str(mod_path)))}", str(mod_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load binding module: {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, factory_name)


def run_fsm_modelcheck(fsm_path: Path, check_binding: bool = True) -> Dict[str, Any]:
    spec = load_json(fsm_path)
    name = spec.get("name", fsm_path.stem)
    initial = spec["initial_state"]
    actions = spec["actions"]
    invariants = spec.get("invariants", [])
    forbidden = spec.get("forbidden_states", [])
    max_states = int(spec.get("max_states", 50000))
    binding = spec.get("binding") if check_binding else None

    factory = None
    bound_mode = False
    if binding:
        try:
            factory = _load_binding_factory(fsm_path, binding)
            bound_mode = True
        except Exception as exc:
            return {"name": name, "file": str(fsm_path), "bound_to_src": False, "verdict": "FAIL", "status": "BINDING_LOAD_ERROR", "error": str(exc)}

    def freeze(st: Dict[str, Any]) -> str:
        return json.dumps(st, sort_keys=True)

    def check_state(st: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        for inv in invariants:
            if not bool(safe_eval_state_expr(inv["expr"], st)):
                return {"type": "INVARIANT_VIOLATED", "id": inv["id"], "expr": inv["expr"], "description": inv.get("description", "")}
        for forb in forbidden:
            if bool(safe_eval_state_expr(forb["expr"], st)):
                return {"type": "FORBIDDEN_STATE_REACHED", "id": forb["id"], "expr": forb["expr"], "description": forb.get("description", "")}
        return None

    def replay_against_sut(action_names: List[str], expected_state: Dict[str, Any], disabled_actions: List[str]) -> Optional[Dict[str, Any]]:
        sut = factory(dict(initial))
        try:
            for act_name in action_names:
                sut.apply(act_name)
            observed = sut.observe()
            # Probe disabled/forbidden actions if SUT exposes rejects_forbidden()
            if hasattr(sut, "rejects_forbidden"):
                for da in disabled_actions:
                    if not sut.rejects_forbidden(da):
                        return {"type": "FORBIDDEN_ACTION_PERMITTED", "action": da, "at_trace": action_names}
        finally:
            if hasattr(sut, "close"):
                sut.close()
        compare_keys = binding.get("observe_keys") or list(expected_state.keys())
        mismatches = {}
        for k in compare_keys:
            if observed.get(k) != expected_state.get(k):
                mismatches[k] = {"expected_model": expected_state.get(k), "actual_src": observed.get(k)}
        if mismatches:
            return {"type": "IMPLEMENTATION_DIVERGENCE", "mismatches": mismatches, "observed_src_state": observed}
        return None

    t0 = time.perf_counter()
    visited: Set[str] = {freeze(initial)}
    queue = collections.deque([(initial, [])])
    transitions_checked = 0
    sut_replays = 0
    forbidden_probes = 0
    max_depth = 0

    init_viol = check_state(initial)
    if init_viol:
        return {"name": name, "file": str(fsm_path), "bound_to_src": bound_mode, "verdict": "FAIL", "status": "COUNTEREXAMPLE_FOUND", "violation": init_viol, "steps_to_failure": 0, "counterexample_trace": [], "states_explored": 1, "transitions_checked": 0, "sut_replays": 0, "duration_ms": round((time.perf_counter() - t0) * 1000, 2)}

    while queue:
        if len(visited) >= max_states:
            return {"name": name, "file": str(fsm_path), "bound_to_src": bound_mode, "verdict": "INCONCLUSIVE", "status": "STATE_LIMIT_REACHED", "states_explored": len(visited), "transitions_checked": transitions_checked, "sut_replays": sut_replays, "duration_ms": round((time.perf_counter() - t0) * 1000, 2)}

        state, trace = queue.popleft()
        max_depth = max(max_depth, len(trace))

        disabled_here = [a["name"] for a in actions if not bool(safe_eval_state_expr(a.get("guard", "True"), state))]
        for act in actions:
            if not bool(safe_eval_state_expr(act.get("guard", "True"), state)):
                continue
            transitions_checked += 1
            nxt = dict(state)
            for k, expr in act.get("updates", {}).items():
                nxt[k] = safe_eval_state_expr(str(expr), state)

            new_trace = trace + [{"action": act["name"], "resulting_state": nxt}]
            viol = check_state(nxt)
            if viol:
                return {"name": name, "file": str(fsm_path), "bound_to_src": bound_mode, "verdict": "FAIL", "status": "COUNTEREXAMPLE_FOUND", "violation": viol, "steps_to_failure": len(new_trace), "counterexample_trace": new_trace, "states_explored": len(visited), "transitions_checked": transitions_checked, "sut_replays": sut_replays, "duration_ms": round((time.perf_counter() - t0) * 1000, 2)}

            key = freeze(nxt)
            is_new = key not in visited
            if bound_mode and (binding.get("replay_all_transitions", True) or is_new):
                sut_replays += 1
                disabled_next = [a["name"] for a in actions if not bool(safe_eval_state_expr(a.get("guard", "True"), nxt))]
                forbidden_probes += len(disabled_next)
                div = replay_against_sut([s["action"] for s in new_trace], nxt, disabled_next)
                if div:
                    return {"name": name, "file": str(fsm_path), "bound_to_src": True, "verdict": "FAIL", "status": div["type"], "violation": div, "steps_to_failure": len(new_trace), "counterexample_trace": new_trace, "states_explored": len(visited), "transitions_checked": transitions_checked, "sut_replays": sut_replays, "duration_ms": round((time.perf_counter() - t0) * 1000, 2)}

            if is_new:
                visited.add(key)
                queue.append((nxt, new_trace))

    return {
        "name": name,
        "file": str(fsm_path),
        "bound_to_src": bound_mode,
        "verdict": "PASS",
        "status": "MODEL_TESTED_WITH_SRC" if bound_mode else "MODEL_ONLY_ABSTRACT",
        "states_explored": len(visited),
        "transitions_checked": transitions_checked,
        "sut_replays": sut_replays,
        "forbidden_probes": forbidden_probes,
        "max_depth": max_depth,
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
