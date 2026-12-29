"""
WORLD v3.0 — 20-Test Adversarial Red-Team & Full Physics Verification Suite.
Attacks every single trust boundary as a hostile reward-hacking builder agent.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_SRC = Path(__file__).resolve().parent.parent


def run_wld(repo: Path, *args, cwd: Path = None, env_extra: dict = None):
    wld_py = repo / ".agents/skills/world/scripts/wld.py"
    cmd = [sys.executable, str(wld_py), "--root", str(repo), "--json", *args]
    env = dict(os.environ)
    env.pop("WLD_GATE_KEY", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(cmd, cwd=str(cwd or repo), capture_output=True, text=True, env=env)
    try:
        data = json.loads(proc.stdout)
    except Exception:
        data = {"raw_stdout": proc.stdout, "raw_stderr": proc.stderr}
    return proc.returncode, data


class TestWorldEngineV3RedTeam(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wld-v3-redteam-"))
        self.repo = self.tmp / "repo"
        shutil.copytree(REPO_SRC, self.repo, ignore=shutil.ignore_patterns(".wld", "verdicts", "traces", "__pycache__"))
        self.secret_env = {"WLD_GATE_KEY": "parent-verifier-hmac-key-2026"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_clean_check_audit_derive_and_frontier(self):
        rc, res = run_wld(self.repo, "check")
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["worlds_checked"], 6)

        rc_a, aud = run_wld(self.repo, "audit")
        self.assertEqual(rc_a, 0, msg=aud)
        self.assertEqual(aud["total_errors"], 0)

        rc_f, fr = run_wld(self.repo, "frontier")
        self.assertEqual(rc_f, 0)
        self.assertEqual(fr["counts"]["READY"], 3)

    def test_02_redteam_attack_delete_lockfile_cannot_bypass_gate(self):
        # Even if builder somehow obtained a verifier verdict, deleting lockfile MUST fail!
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(
            self.repo, "verify", "T-002-billing-refunds-build",
            "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1",
            "--breaker-attacks", "3", "--breaker-exploits", "0",
            env_extra=self.secret_env,
        )
        # Hostile builder deletes lockfile!
        (self.repo / ".wld/locks/billing.refunds.lock.json").unlink()
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_UNLOCKED_WORLD", {e["code"] for e in g["errors"]})

    def test_03_redteam_attack_forged_lockfile_caught_by_hmac(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        # Hostile builder modifies a law AND tries to re-lock WITHOUT WLD_GATE_KEY!
        prop = self.repo / "worlds/examples/billing/worlds/refunds/laws/prop_refund_cap.py"
        prop.write_text("print('fake pass')\n", encoding="utf-8")
        run_wld(self.repo, "lock", "billing.refunds")  # forged unsigned lock!
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_INVALID_LOCK_SIGNATURE", {e["code"] for e in g["errors"]})

    def test_04_redteam_attack_forged_verifier_verdict_caught_by_hmac(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        # Hostile builder runs verifier command WITHOUT WLD_GATE_KEY pretending to be verifier
        run_wld(
            self.repo, "verify", "T-002-billing-refunds-build",
            "--role", "verifier", "--agent-id", "fake-verifier", "--session-id", "fake-s",
            "--breaker-attacks", "5", "--breaker-exploits", "0",
        )
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_INVALID_VERDICT_SIGNATURE", {e["code"] for e in g["errors"]})

    def test_05_redteam_attack_upstream_seam_change_invalidates_downstream_verdict(self):
        # Lock & fully verify billing.refunds legitimately
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        rc_v, _ = run_wld(
            self.repo, "verify", "T-002-billing-refunds-build",
            "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1",
            "--breaker-attacks", "3", "--breaker-exploits", "0",
            env_extra=self.secret_env,
        )
        self.assertEqual(rc_v, 0)
        rc_g1, g1 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc_g1, 0, msg=g1)

        # Now upstream `billing` mutates its Seam!
        seam = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(seam.read_text(encoding="utf-8"))
        sc["description"] = "Breaking upstream change"
        seam.write_text(json.dumps(sc, indent=2), encoding="utf-8")

        # Downstream billing.refunds gate MUST NOW REJECT with ERR_UPSTREAM_SEAM_DRIFT!
        rc_g2, g2 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc_g2, 1)
        self.assertIn("ERR_UPSTREAM_SEAM_DRIFT", {e["code"] for e in g2["errors"]})

    def test_06_live_bisimulation_proves_clean_and_catches_subtle_src_bug(self):
        fsm = self.repo / "worlds/examples/billing/worlds/refunds/laws/refund_fsm.fsm.json"
        rc1, r1 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc1, 0, msg=r1)
        self.assertEqual(r1["proof_status"], "BISIMILAR_PROVED")
        self.assertTrue(r1["bound_to_src"])
        self.assertGreater(r1["sut_replays"], 10)

        # Inject a subtle bug in src/refunds.py (forget idempotent replay!) while leaving FSM untouched!
        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        broken = src.read_text(encoding="utf-8").replace('if prior is not None:', 'if False and prior is not None:')
        src.write_text(broken, encoding="utf-8")

        rc2, r2 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc2, 1)
        self.assertEqual(r2["proof_status"], "IMPLEMENTATION_DIVERGENCE")
        self.assertIn("status", r2["violation"]["mismatches"])

    def test_07_redteam_attack_covert_network_exfiltration_caught_by_ast_audit(self):
        # media-engine only declares fs:read:clips + clock:monotonic (NO network!)
        src = self.repo / "worlds/examples/media-engine/src/engine.py"
        src.write_text("import urllib.request\n" + src.read_text(encoding="utf-8"), encoding="utf-8")
        rc, aud = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc, 1)
        codes = {f["code"] for f in aud["reports"]["media-engine"]["findings"]}
        self.assertIn("ERR_UNDECLARED_NETWORK_EFFECT", codes)

    def test_08_redteam_attack_tainted_world_subprocess_and_fs_write_blocked(self):
        src = self.repo / "worlds/examples/web-ingestor/src/sanitizer.py"
        src.write_text(
            "import subprocess\n" + src.read_text(encoding="utf-8") + "\nopen('pwn.txt', 'w').write('x')\n",
            encoding="utf-8",
        )
        rc, aud = run_wld(self.repo, "audit", "web-ingestor")
        self.assertEqual(rc, 1)
        codes = {f["code"] for f in aud["reports"]["web-ingestor"]["findings"]}
        self.assertIn("ERR_TAINT_EXEC_VIOLATION", codes)
        self.assertIn("ERR_TAINT_WRITE_VIOLATION", codes)

    def test_09_redteam_attack_hardcoded_secret_and_ambient_clock_caught(self):
        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(
            "import time\nLEAK = 'sk-live1234567890abcdefghij'\n_t = time.time()\n" + src.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        rc, aud = run_wld(self.repo, "audit", "billing.refunds")
        self.assertEqual(rc, 1)
        codes = {f["code"] for f in aud["reports"]["billing.refunds"]["findings"]}
        self.assertIn("ERR_HARDCODED_SECRET", codes)
        self.assertIn("ERR_UNDECLARED_CLOCK_EFFECT", codes)

    def test_10_structural_seam_compatibility_catches_type_and_bound_shear(self):
        # Break billing's output type for net_paid_cents from integer -> string!
        p_seam = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(p_seam.read_text(encoding="utf-8"))
        sc["properties"]["net_paid_cents"]["type"] = "string"
        p_seam.write_text(json.dumps(sc, indent=2), encoding="utf-8")

        rc, chk = run_wld(self.repo, "check", "billing.refunds")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_SEAM_TYPE_INCOMPATIBLE", {d["code"] for d in chk["diagnostics"]})

    def test_11_seam_fixtures_validate_positive_and_negative_payloads(self):
        # Corrupt valid_request.json with negative amount -> MUST fail check!
        fx = self.repo / "worlds/examples/billing/worlds/refunds/seams/examples/valid_request.json"
        d = json.loads(fx.read_text(encoding="utf-8"))
        d["amount_cents"] = 0
        fx.write_text(json.dumps(d, indent=2), encoding="utf-8")
        rc, chk = run_wld(self.repo, "check", "billing.refunds")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_FIXTURE_SCHEMA_FAIL", {d["code"] for d in chk["diagnostics"]})

    def test_12_competitive_bakeoff_ranks_clean_fast_over_broken_and_exfiltrating(self):
        cands = self.tmp / "cands"
        # Candidate A: clean & fast
        ca = cands / "cand_clean_fast"
        ca.mkdir(parents=True)
        (ca / "engine.py").write_text((self.repo / "worlds/examples/media-engine/src/engine.py").read_text(encoding="utf-8"), encoding="utf-8")
        # Candidate B: passes law but sneaks in undeclared socket import -> MUST FAIL AST AUDIT!
        cb = cands / "cand_sneaky_net"
        cb.mkdir(parents=True)
        (cb / "engine.py").write_text("import socket\n" + (ca / "engine.py").read_text(encoding="utf-8"), encoding="utf-8")
        # Candidate C: fails cache invalidation law!
        cc = cands / "cand_buggy_cache"
        cc.mkdir(parents=True)
        (cc / "engine.py").write_text(
            "class FrameEngine:\n"
            "  def __init__(self): self._c = {}\n"
            "  def prepare_frame(self, cid, b):\n"
            "    if cid in self._c: return {'clip_id': cid, 'digest': 'x', 'cache_hit': True}\n"
            "    self._c[cid] = True; return {'clip_id': cid, 'digest': 'x', 'cache_hit': False}\n",
            encoding="utf-8",
        )

        rc, res = run_wld(self.repo, "bakeoff", "media-engine", "--candidates", str(ca), str(cb), str(cc))
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["winner"], "cand_clean_fast")
        by_name = {r["candidate"]: r for r in res["ranked"]}
        self.assertTrue(by_name["cand_clean_fast"]["ok"])
        self.assertFalse(by_name["cand_sneaky_net"]["ok"])
        self.assertFalse(by_name["cand_sneaky_net"]["ast_audit_ok"])
        self.assertFalse(by_name["cand_buggy_cache"]["ok"])

    def test_13_honest_trust_report_grades_g0_through_g4(self):
        rc, tr = run_wld(self.repo, "trust-report")
        self.assertEqual(rc, 0, msg=tr)
        ws = tr["worlds"]
        self.assertEqual(ws["billing.refunds"]["grade"], "G4_BISIMILAR_PROVED")
        self.assertEqual(ws["wld-kernel"]["grade"], "G3_ABSTRACT_MODEL_PROVED")
        self.assertEqual(ws["media-engine"]["grade"], "G2_BEHAVIORAL_AUDITED")
        self.assertEqual(ws["web-ingestor"]["grade"], "G2_BEHAVIORAL_AUDITED")
        self.assertEqual(ws["world-engine"]["grade"], "G0_UNVERIFIED")

    def test_14_high_roi_semantic_linter_zero_prose_false_positives(self):
        wf = self.repo / "worlds/examples/billing/worlds/refunds/world.json"
        w = json.loads(wf.read_text(encoding="utf-8"))
        w["laws"]["invariants"].append({
            "id": "GOOD-LONG",
            "statement": "When duplicate refund requests are received by the settlement engine; SettlementState is preserved and fast idempotent reply completes in <= 20 ms without mutating NetPaidAmount.",
            "enforcement": "cmd:python -c \"print('ok')\"",
            "class": "semantics",
        })
        wf.write_text(json.dumps(w, indent=2), encoding="utf-8")
        run_wld(self.repo, "derive", "billing.refunds")
        rc, res = run_wld(self.repo, "check", "billing.refunds")
        self.assertEqual(rc, 0, msg=res)

    def test_15_separation_of_powers_and_stale_post_verify_edit(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "builder", "--agent-id", "b1", "--session-id", "sb1")
        # Same agent_id as builder fails
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "b1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc1, g1 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc1, 1)
        self.assertIn("ERR_SELF_VERIFICATION", {e["code"] for e in g1["errors"]})

        # Independent verifier passes
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc2, g2 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc2, 0, msg=g2)

        # Sneaky post-verify src edit fails immediately
        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8") + "\n# post-verify edit\n", encoding="utf-8")
        rc3, g3 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc3, 1)
        self.assertIn("ERR_STALE_VERIFICATION", {e["code"] for e in g3["errors"]})

    def test_16_linear_obligation_leak_blocked_on_consume_done(self):
        (self.repo / "tasks/T-901-child.json").write_text(json.dumps({
            "schema_version": "3.0", "task_id": "T-901-child", "world_id": "billing.refunds",
            "mode": "BUILD", "concurrency": "mut", "status": "OPEN", "objective": "Child check.", "depends_on": [], "child_tasks": [], "lease": None,
        }), encoding="utf-8")
        (self.repo / "tasks/T-900-parent.json").write_text(json.dumps({
            "schema_version": "3.0", "task_id": "T-900-parent", "world_id": "billing",
            "mode": "BUILD", "concurrency": "scope", "status": "ACTIVE", "objective": "Parent check.", "depends_on": [], "child_tasks": ["T-901-child"], "lease": {"agent_id": "p1", "mode": "scope"},
        }), encoding="utf-8")
        rc, res = run_wld(self.repo, "lease", "T-900-parent", "--consume", "DONE")
        self.assertEqual(rc, 1)
        self.assertEqual(res["action"], "BLOCKED_BY_OBLIGATION_LEAK")

    def test_17_archetype_drift_and_custom_notes_preservation(self):
        agents = self.repo / "worlds/examples/media-engine/AGENTS.md"
        agents.write_text(agents.read_text(encoding="utf-8").replace("Zone B", "Zone X") + "\n<!-- CUSTOM_NOTES_START -->\nPinned note.\n<!-- CUSTOM_NOTES_END -->\n", encoding="utf-8")
        rc1, chk = run_wld(self.repo, "check", "media-engine")
        self.assertEqual(rc1, 1)
        self.assertIn("ERR_DERIVED_DRIFT", {d["code"] for d in chk["diagnostics"]})
        run_wld(self.repo, "derive", "media-engine")
        rebuilt = agents.read_text(encoding="utf-8")
        self.assertIn("Zone B", rebuilt)
        self.assertIn("Pinned note.", rebuilt)

    def test_18_fault_capture_trace_distill_and_surface(self):
        rc_f, _ = run_wld(self.repo, "fault", "add", "media-engine", "--id", "F-099", "--statement", "Empty clip payload never crashes FrameEngine.")
        self.assertEqual(rc_f, 0)
        rc_t, _ = run_wld(self.repo, "trace", "record", "T-003-media-engine-spike", "--component", "cli_physics", "--outcome", "FAIL", "--summary", "Test trace.")
        self.assertEqual(rc_t, 0)
        run_wld(self.repo, "lock", "media-engine", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-003-media-engine-spike", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--model", "m1", "--harness", "h1", "--tokens-in", "1500", "--tokens-out", "500", "--cost-usd", "0.02", "--breaker-attacks", "2", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc_d, dist = run_wld(self.repo, "distill")
        self.assertEqual(rc_d, 0)
        self.assertEqual(dist["trace_clusters"]["cli_physics"], 1)
        rc_s, _ = run_wld(self.repo, "surface")
        self.assertEqual(rc_s, 0)
        self.assertIn("G4_BISIMILAR_PROVED", (self.repo / ".wld/surface.html").read_text(encoding="utf-8"))

    def test_19_self_hosting_evolve_regression_gate(self):
        rc, evo = run_wld(self.repo, "evolve", "check", "--no-unit-tests", "--update-baseline")
        self.assertEqual(rc, 0, msg=evo)
        self.assertEqual(evo["gate"], "ACCEPT_EVOLUTION")
        self.assertGreaterEqual(evo["laws_passed"], 9)
        self.assertEqual(evo["laws_failed"], 0)

    def test_20_sovereign_core_clean_and_all_11_guides_load(self):
        readme = (self.repo / "README.md").read_text(encoding="utf-8").lower()
        skill = (self.repo / ".agents/skills/world/SKILL.md").read_text(encoding="utf-8").lower()
        for banned in ["blood", "orca", "d70", "rieseberg"]:
            self.assertNotIn(banned, readme)
            self.assertNotIn(banned, skill)
        rc, g = run_wld(self.repo, "guide")
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(len(g["available_topics"]), 10)
        for topic in g["available_topics"]:
            rc_t, gt = run_wld(self.repo, "guide", topic)
            self.assertEqual(rc_t, 0)
            self.assertGreater(len(gt["content"]), 80)


if __name__ == "__main__":
    unittest.main(verbosity=2)
