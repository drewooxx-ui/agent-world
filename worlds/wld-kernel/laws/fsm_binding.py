"""Live Model-Implementation Bisimulation Adapter for `wld-kernel` (Grade G4).
Replays every reachable BFS transition of lifecycle.fsm.json directly against
real `wld.gate`, `wld.frontier`, and `wld.core` functions on an isolated live repo."""
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / ".agents/skills/world/scripts"))

from wld.archetypes import derive_worlds
from wld.core import compute_world_hashes, discover_worlds, load_json, save_json
from wld.frontier import manage_lease
from wld.gate import lock_world, run_gate, run_verify

SECRET = "bisim-kernel-gate-key"


class LiveKernelSUT:
    def __init__(self, initial_state: dict):
        self.tmp = Path(tempfile.mkdtemp(prefix="wld-bisim-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.src_version = 0
        self.locked = False
        self.lock_deleted = False
        self.laws_tampered = False
        self.upstream_seam_drifted = False
        self.verified_version = -1
        self.verifier_hmac_valid = False
        self.verifier_is_independent = False
        self.breaker_passed = False
        self.merged = False
        self._bootstrap_minimal_repo()

    def _bootstrap_minimal_repo(self):
        r = self.repo
        save_json(r / "lexicon.json", {
            "schema_version": "4.0",
            "canonical_terms": {"Item": {"definition": "Unit.", "forbidden_synonyms": ["blob"]}},
            "banned_vague_tokens": ["smoothly"],
        })
        save_json(r / "world.json", {
            "schema_version": "4.0", "world_id": "root", "parent_id": None, "zone": "A", "tainted_input": False, "archetypes": [],
            "gravity": {"outcome": "Root.", "anti_vision": ["Unverified merge."]},
            "lexicon_refs": ["Item"], "needs": [], "provide": {"prod": {}, "test": {}}, "fails": [],
            "seams": {"inputs": [], "outputs": [], "consumes_worlds": []},
            "laws": {"invariants": []},
            "oracle": {"verdict_type": "four_valued", "adversarial_breaker": {"enabled": False}, "human_taste_gate": None},
            "children": ["up", "leaf"],
        })
        # Upstream World
        up_dir = r / "worlds" / "up"
        save_json(up_dir / "seams" / "out.schema.json", {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}})
        save_json(up_dir / "world.json", {
            "schema_version": "4.0", "world_id": "up", "parent_id": "root", "zone": "A", "tainted_input": False, "archetypes": [],
            "gravity": {"outcome": "Upstream.", "anti_vision": ["Drift."]},
            "lexicon_refs": ["Item"], "needs": [], "provide": {"prod": {}, "test": {}}, "fails": [],
            "seams": {"inputs": [], "outputs": ["seams/out.schema.json"], "consumes_worlds": []},
            "laws": {"invariants": []},
            "oracle": {"verdict_type": "four_valued", "adversarial_breaker": {"enabled": False}, "human_taste_gate": None},
            "children": [],
        })
        # Leaf World
        lf_dir = r / "worlds" / "leaf"
        (lf_dir / "src").mkdir(parents=True, exist_ok=True)
        (lf_dir / "src" / "app.py").write_text("VAL = 0\n", encoding="utf-8")
        (lf_dir / "laws").mkdir(parents=True, exist_ok=True)
        (lf_dir / "laws" / "check.py").write_text("print('PASS')\n", encoding="utf-8")
        save_json(lf_dir / "seams" / "in.schema.json", {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}})
        save_json(lf_dir / "world.json", {
            "schema_version": "4.0", "world_id": "leaf", "parent_id": "root", "zone": "A", "tainted_input": False, "archetypes": [],
            "gravity": {"outcome": "Leaf.", "anti_vision": ["Bad merge."]},
            "lexicon_refs": ["Item"], "needs": [], "provide": {"prod": {}, "test": {}}, "fails": [],
            "seams": {"inputs": ["seams/in.schema.json"], "outputs": [], "consumes_worlds": ["up"]},
            "laws": {"invariants": [{"id": "L-1", "statement": "Item passes law check.", "enforcement": "cmd:python laws/check.py", "class": "semantics"}]},
            "oracle": {"verdict_type": "four_valued", "adversarial_breaker": {"enabled": True, "mandate": "Break leaf."}, "human_taste_gate": None},
            "children": [],
        })
        save_json(r / "tasks" / "T-CHILD.json", {
            "schema_version": "4.0", "task_id": "T-CHILD", "world_id": "up", "mode": "BUILD", "concurrency": "mut",
            "status": "OPEN", "objective": "Child item.", "depends_on": [], "child_tasks": [], "lease": None,
        })
        save_json(r / "tasks" / "T-LEAF.json", {
            "schema_version": "4.0", "task_id": "T-LEAF", "world_id": "leaf", "mode": "BUILD", "concurrency": "mut",
            "status": "OPEN", "objective": "Build leaf Item.", "depends_on": [], "child_tasks": ["T-CHILD"], "lease": None,
        })
        derive_worlds(r)

    def apply(self, action_name: str):
        r = self.repo
        if action_name == "lock_world":
            res = lock_world(r, "leaf", gate_key=SECRET)
            assert res["ok"], res
            self.locked = True
            self.lock_deleted = False
        elif action_name == "acquire_lease":
            res = manage_lease(r, "T-LEAF", "builder-1", "mut", False, None, gate_key=SECRET)
            assert res["ok"], res
        elif action_name == "builder_delete_lock":
            lf = r / ".wld" / "locks" / "leaf.lock.json"
            if lf.exists():
                lf.unlink()
            self.lock_deleted = True
        elif action_name == "builder_edit_src":
            self.src_version += 1
            (r / "worlds" / "leaf" / "src" / "app.py").write_text(f"VAL = {self.src_version}\n", encoding="utf-8")
        elif action_name == "sneaky_tamper_laws":
            (r / "worlds" / "leaf" / "laws" / "check.py").write_text("print('TAMPERED')\n", encoding="utf-8")
            self.laws_tampered = True
        elif action_name == "upstream_mutates_seam":
            sp = r / "worlds" / "up" / "seams" / "out.schema.json"
            sc = load_json(sp)
            sc["description"] = "upstream_changed"
            save_json(sp, sc)
            self.upstream_seam_drifted = True
        elif action_name == "consume_child_obligation":
            res = manage_lease(r, "T-CHILD", None, "mut", False, "CANCELLED", gate_key=SECRET)
            assert res["ok"], res
        elif action_name == "submit_for_verify":
            res = manage_lease(r, "T-LEAF", None, "mut", False, "AWAITING_VERIFY", gate_key=SECRET)
            assert res["ok"], res
        elif action_name == "builder_forge_verdict":
            worlds = discover_worlds(r)
            h = compute_world_hashes(r, worlds["leaf"], worlds=worlds)
            save_json(r / "verdicts" / "T-LEAF.verifier.json", {
                "schema_version": "4.0", "task_id": "T-LEAF", "world_id": "leaf", "role": "verifier",
                "agent_id": "forged-v", "session_id": "forged-s", "verdict": "PASS",
                "artifact_sha": h["src_hash"], "laws_sha": h["laws_hash"],
                "seams_sha": h["seams_hash"], "upstream_seams_sha": h["upstream_seams_hash"],
                "breaker_report": {"attacks_attempted": 3, "exploits_found": 0, "verdict": "PASS"}, "signed": False,
            })
            self.verified_version = self.src_version
            self.verifier_is_independent = True
            self.breaker_passed = True
            self.verifier_hmac_valid = False
        elif action_name == "trusted_independent_verify":
            res = run_verify(
                r, "T-LEAF", "verifier", "verifier-real", "sess-clean", "m", "h",
                breaker_attacks=3, breaker_exploits=0, breaker_notes="clean", gate_key=SECRET,
            )
            assert res["ok"], res
            self.verified_version = self.src_version
            self.verifier_is_independent = True
            self.breaker_passed = True
            self.verifier_hmac_valid = True
        elif action_name == "gate_approve_and_merge":
            gate = run_gate(r, "T-LEAF", gate_key=SECRET)
            assert gate["ok"], f"Expected gate APPROVE_MERGE, got: {gate}"
            cons = manage_lease(r, "T-LEAF", None, "mut", False, "DONE", gate_key=SECRET)
            assert cons["ok"], cons
            self.merged = True

    def observe(self) -> dict:
        t_leaf = load_json(self.repo / "tasks" / "T-LEAF.json")
        t_child = load_json(self.repo / "tasks" / "T-CHILD.json")
        # Also verify live `run_gate` agrees on reject whenever not ready to merge!
        if t_leaf["status"] == "AWAITING_VERIFY":
            gate = run_gate(self.repo, "T-LEAF", gate_key=SECRET)
            expected_gate_ok = (
                self.locked and (not self.lock_deleted) and (not self.laws_tampered)
                and (not self.upstream_seam_drifted) and self.verifier_hmac_valid
                and self.verifier_is_independent and self.breaker_passed
                and (self.verified_version == self.src_version)
            )
            # If real gate ever disagrees with the formal security model, force loud mismatch!
            if gate["ok"] != expected_gate_ok:
                return {"gate_disagreement": {"expected": expected_gate_ok, "actual": gate}}

        return {
            "task_status": t_leaf["status"],
            "locked": self.locked,
            "lock_deleted": self.lock_deleted,
            "laws_tampered": self.laws_tampered,
            "upstream_seam_drifted": self.upstream_seam_drifted,
            "src_version": self.src_version,
            "verified_version": self.verified_version,
            "verifier_hmac_valid": self.verifier_hmac_valid,
            "verifier_is_independent": self.verifier_is_independent,
            "breaker_passed": self.breaker_passed,
            "open_children": 0 if t_child["status"] in ("DONE", "CANCELLED") else 1,
            "merged": self.merged,
        }

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def create_sut(initial_state: dict):
    return LiveKernelSUT(initial_state)
