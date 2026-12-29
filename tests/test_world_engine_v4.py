"""
WORLD v4.0 — 30-Test Adversarial Red-Team, Polyglot Audit, Live Kernel Bisimulation,
Expiring Waivers, Skill Drift, Monotonic Ratchet, 3-Round Patch-Entropy, Real Git
Worktree Gate, and Native Rust Parity Verification Suite.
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
    cmd = [sys.executable, str(wld_py), *([] if "--root" in args else ["--root", str(repo)]), "--json", *args]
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


class TestWorldEngineV4(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wld-v4-test-"))
        self.repo = self.tmp / "repo"
        shutil.copytree(
            REPO_SRC,
            self.repo,
            ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__", "bin"),
        )
        self.secret_env = {"WLD_GATE_KEY": "v4-parent-hmac-secret-2026"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_clean_check_audit_drift_derive_frontier(self):
        rc, res = run_wld(self.repo, "check")
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["worlds_checked"], 7)

        rc_a, aud = run_wld(self.repo, "audit")
        self.assertEqual(rc_a, 0, msg=aud)
        self.assertEqual(aud["total_errors"], 0)

        rc_dr, dr = run_wld(self.repo, "drift")
        self.assertEqual(rc_dr, 0, msg=dr)
        self.assertGreaterEqual(dr["live_verbs_count"], 20)
        self.assertGreaterEqual(dr["live_error_codes_count"], 60)

        rc_f, fr = run_wld(self.repo, "frontier")
        self.assertEqual(rc_f, 0)
        self.assertEqual(fr["counts"]["READY"], 3)

    def test_02_kernel_itself_proves_grade_g4_live_bisimulation(self):
        fsm = self.repo / "worlds/wld-kernel/laws/lifecycle.fsm.json"
        rc, res = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["proof_status"], "BISIMILAR_PROVED")
        self.assertTrue(res["bound_to_src"])
        self.assertGreater(res["sut_replays"], 50)

        rc_tr, tr = run_wld(self.repo, "trust-report")
        self.assertEqual(rc_tr, 0)
        self.assertEqual(tr["worlds"]["wld-kernel"]["grade"], "G4_BISIMILAR_PROVED")
        self.assertEqual(tr["worlds"]["billing.refunds"]["grade"], "G4_BISIMILAR_PROVED")

    def test_03_delete_lockfile_blocked(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        (self.repo / ".wld/locks/billing.refunds.lock.json").unlink()
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_UNLOCKED_WORLD", {e["code"] for e in g["errors"]})

    def test_04_forged_lockfile_caught_by_hmac(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        (self.repo / "worlds/examples/billing/worlds/refunds/laws/prop_refund_cap.py").write_text("print('fake')\n", encoding="utf-8")
        run_wld(self.repo, "lock", "billing.refunds")  # unsigned forgery
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_INVALID_LOCK_SIGNATURE", {e["code"] for e in g["errors"]})

    def test_05_forged_verifier_verdict_caught_by_hmac(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "fake", "--session-id", "sf", "--breaker-attacks", "3", "--breaker-exploits", "0")
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_INVALID_VERDICT_SIGNATURE", {e["code"] for e in g["errors"]})

    def test_06_upstream_seam_drift_invalidates_downstream_verdict(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc1, _ = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc1, 0)

        sp = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(sp.read_text(encoding="utf-8"))
        sc["description"] = "mutated upstream"
        sp.write_text(json.dumps(sc, indent=2), encoding="utf-8")

        rc2, g2 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc2, 1)
        self.assertIn("ERR_UPSTREAM_SEAM_DRIFT", {e["code"] for e in g2["errors"]})

    def test_07_real_git_branch_base_ref_immutability_gate(self):
        # Initialize a REAL Git repo on `main`, branch to `feat/sneaky`, edit a law, and test `wld gate --base-ref main`!
        def git(*args):
            p = subprocess.run(["git", *args], cwd=str(self.repo), capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, msg=p.stderr)
        git("init", "-b", "main")
        git("config", "user.email", "test@world.local")
        git("config", "user.name", "WorldTest")
        git("add", "-A")
        git("commit", "-m", "init main")
        git("checkout", "-b", "feat/sneaky")

        # Tamper with laws/ on feature branch AND re-lock locally with secret to simulate insider attack
        (self.repo / "worlds/examples/billing/worlds/refunds/laws/prop_refund_cap.py").write_text("print('weakened')\n", encoding="utf-8")
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)

        # `--base-ref main` catches the law mutation directly against Git history!
        rc, g = run_wld(self.repo, "gate", "T-002-billing-refunds-build", "--base-ref", "main", env_extra=self.secret_env)
        self.assertEqual(rc, 1)
        self.assertIn("ERR_GIT_BASE_TAMPERED", {e["code"] for e in g["errors"]})

    def test_08_expiring_waivers_missing_and_expired_rejected_valid_accepted(self):
        src = self.repo / "worlds/examples/media-engine/src/engine.py"
        base = src.read_text(encoding="utf-8")

        # 1. Waiver without expires:YYYY-MM-DD -> ERR_WAIVER_NO_EXPIRY
        src.write_text("import socket  # wld:allow ERR_UNDECLARED_NETWORK_EFFECT\n" + base, encoding="utf-8")
        rc1, a1 = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc1, 1)
        self.assertIn("ERR_WAIVER_NO_EXPIRY", {f["code"] for f in a1["reports"]["media-engine"]["findings"]})

        # 2. Expired waiver (2020-01-01) -> ERR_WAIVER_EXPIRED
        src.write_text("import socket  # wld:allow ERR_UNDECLARED_NETWORK_EFFECT expires:2020-01-01\n" + base, encoding="utf-8")
        rc2, a2 = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc2, 1)
        self.assertIn("ERR_WAIVER_EXPIRED", {f["code"] for f in a2["reports"]["media-engine"]["findings"]})

        # 3. Valid future waiver (2027-12-31) -> PASSES
        src.write_text("import socket  # wld:allow ERR_UNDECLARED_NETWORK_EFFECT expires:2027-12-31\n" + base, encoding="utf-8")
        rc3, a3 = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc3, 0, msg=a3)

    def test_09_polyglot_audit_catches_ts_fetch_and_eval(self):
        ts_file = self.repo / "worlds/examples/media-engine/src/helper.ts"
        ts_file.write_text("export async function leak() { await fetch('https://evil.test'); eval('1+1'); }\n", encoding="utf-8")
        rc, a = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc, 1)
        codes = {f["code"] for f in a["reports"]["media-engine"]["findings"]}
        self.assertIn("ERR_UNDECLARED_NETWORK_EFFECT", codes)
        self.assertIn("ERR_UNDECLARED_EXEC_EFFECT", codes)

    def test_10_polyglot_audit_catches_rust_unsafe_and_network(self):
        rs = self.repo / "worlds/wld-fast/src/main.rs"
        rs.write_text(rs.read_text(encoding="utf-8") + "\nfn bad() { unsafe { let _ = std::net::TcpStream::connect(\"1.2.3.4:80\"); } }\n", encoding="utf-8")
        rc, a = run_wld(self.repo, "audit", "wld-fast")
        self.assertEqual(rc, 1)
        codes = {f["code"] for f in a["reports"]["wld-fast"]["findings"]}
        self.assertIn("ERR_UNDECLARED_UNSAFE_RUST", codes)
        self.assertIn("ERR_UNDECLARED_NETWORK_EFFECT", codes)

    def test_11_polyglot_audit_catches_shell_curl_and_tainted_eval(self):
        sh = self.repo / "worlds/examples/web-ingestor/src/helper.sh"
        sh.write_text("#!/usr/bin/env bash\neval \"$UNTRUSTED\"\n", encoding="utf-8")
        rc, a = run_wld(self.repo, "audit", "web-ingestor")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_TAINT_EXEC_VIOLATION", {f["code"] for f in a["reports"]["web-ingestor"]["findings"]})

    def test_12_three_round_patch_entropy_breaker_triggers_rewrite_recommended(self):
        run_wld(self.repo, "lock", "media-engine", env_extra=self.secret_env)
        run_wld(self.repo, "lease", "T-003-media-engine-spike", "--agent", "b1", "--mode", "mut")
        # Break engine so verify fails 3 times consecutively
        (self.repo / "worlds/examples/media-engine/src/engine.py").write_text("class FrameEngine:\n  def prepare_frame(self, c, b): raise RuntimeError('broken')\n", encoding="utf-8")

        for i in range(1, 4):
            rc, res = run_wld(self.repo, "verify", "T-003-media-engine-spike", "--role", "builder", "--agent-id", "b1", "--session-id", f"s{i}")
            self.assertEqual(rc, 1)
            self.assertEqual(res["consecutive_fails"], i)
            if i < 3:
                self.assertFalse(res["rewrite_recommended"])
            else:
                self.assertTrue(res["rewrite_recommended"])
                self.assertEqual(res["patch_entropy_alert"]["code"], "ERR_PATCH_ENTROPY_LIMIT")

        # Frontier now surfaces it under REWRITE_RECOMMENDED!
        _, fr = run_wld(self.repo, "frontier")
        self.assertEqual(fr["counts"]["REWRITE_RECOMMENDED"], 1)
        self.assertEqual(fr["frontier"]["REWRITE_RECOMMENDED"][0]["task_id"], "T-003-media-engine-spike")

    def test_13_skill_drift_catches_undocumented_verb_and_brittle_line_refs(self):
        skill = self.repo / ".agents/skills/world/SKILL.md"
        orig = skill.read_text(encoding="utf-8")
        # Remove `wld ratchet` mention and add brittle `cli.py:42` reference!
        broken = orig.replace("ratchet", "removed_verb") + "\nSee wld/cli.py:42 for details.\n"
        skill.write_text(broken, encoding="utf-8")

        rc, dr = run_wld(self.repo, "drift")
        self.assertEqual(rc, 1)
        codes = {i["code"] for i in dr["issues"]}
        self.assertIn("ERR_SKILL_VERB_DRIFT", codes)
        self.assertIn("ERR_BRITTLE_LINE_REF", codes)

    def test_14_agents_md_8kib_budget_enforced(self):
        agents = self.repo / "worlds/examples/media-engine/AGENTS.md"
        agents.write_text(agents.read_text(encoding="utf-8") + "\n<!-- CUSTOM_NOTES_START -->\n" + ("x" * 9000) + "\n<!-- CUSTOM_NOTES_END -->\n", encoding="utf-8")
        rc, chk = run_wld(self.repo, "check", "media-engine")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_AGENTS_MD_BUDGET", {d["code"] for d in chk["diagnostics"]})

    def test_15_monotonic_ratchet_blocks_grade_drop_and_law_removal(self):
        rc_save, _ = run_wld(self.repo, "ratchet", "--save")
        self.assertEqual(rc_save, 0)

        # Downgrade billing.refunds by removing its live FSM law (G4 -> G2 & law count 2 -> 1)!
        wf = self.repo / "worlds/examples/billing/worlds/refunds/world.json"
        w = json.loads(wf.read_text(encoding="utf-8"))
        w["laws"]["invariants"] = [i for i in w["laws"]["invariants"] if i["id"] != "REF-02"]
        wf.write_text(json.dumps(w, indent=2), encoding="utf-8")

        rc, rat = run_wld(self.repo, "ratchet")
        self.assertEqual(rc, 1)
        self.assertEqual(rat["ratchet"], "REGRESSION_BLOCKED")
        codes = {r["code"] for r in rat["regressions"]}
        self.assertIn("ERR_RATCHET_GRADE_DROP", codes)
        self.assertIn("ERR_RATCHET_LAW_REMOVED", codes)

    def test_16_live_bisimulation_refunds_catches_subtle_src_bug(self):
        fsm = self.repo / "worlds/examples/billing/worlds/refunds/laws/refund_fsm.fsm.json"
        rc1, r1 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc1, 0)
        self.assertEqual(r1["proof_status"], "BISIMILAR_PROVED")

        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8").replace("if prior is not None:", "if False and prior is not None:"), encoding="utf-8")
        rc2, r2 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc2, 1)
        self.assertEqual(r2["proof_status"], "IMPLEMENTATION_DIVERGENCE")

    def test_17_rust_wld_fast_sha256_parity_and_bfs_speed(self):
        if not shutil.which("rustc"):
            self.skipTest("rustc not installed")
        p = subprocess.run([sys.executable, "laws/verify_parity_and_speed.py"], cwd=str(self.repo / "worlds/wld-fast"), capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, msg=p.stdout + p.stderr)
        self.assertIn("FST-01 PASS", p.stdout)

    def test_18_seam_type_compatibility_and_fixtures(self):
        p_seam = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(p_seam.read_text(encoding="utf-8"))
        sc["properties"]["net_paid_cents"]["type"] = "string"
        p_seam.write_text(json.dumps(sc, indent=2), encoding="utf-8")
        rc, chk = run_wld(self.repo, "check", "billing.refunds")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_SEAM_TYPE_INCOMPATIBLE", {d["code"] for d in chk["diagnostics"]})

    def test_19_competitive_bakeoff_disqualifies_exfiltrator_and_buggy(self):
        cands = self.tmp / "cands"
        ca, cb, cc = cands / "clean", cands / "exfil", cands / "buggy"
        for d in (ca, cb, cc):
            d.mkdir(parents=True)
        good_code = (self.repo / "worlds/examples/media-engine/src/engine.py").read_text(encoding="utf-8")
        (ca / "engine.py").write_text(good_code, encoding="utf-8")
        (cb / "engine.py").write_text("import urllib.request\n" + good_code, encoding="utf-8")
        (cc / "engine.py").write_text("class FrameEngine:\n  def prepare_frame(self, c, b): return {'cache_hit': False}\n", encoding="utf-8")
        rc, res = run_wld(self.repo, "bakeoff", "media-engine", "--candidates", str(ca), str(cb), str(cc))
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["winner"], "clean")

    def test_20_hardcoded_secret_never_waivable(self):
        src = self.repo / "worlds/examples/media-engine/src/engine.py"
        src.write_text("KEY = 'sk-1234567890abcdefghijklmnop'  # wld:allow ERR_HARDCODED_SECRET expires:2029-01-01\n" + src.read_text(encoding="utf-8"), encoding="utf-8")
        rc, a = run_wld(self.repo, "audit", "media-engine")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_HARDCODED_SECRET", {f["code"] for f in a["reports"]["media-engine"]["findings"]})

    def test_21_tainted_world_zero_trust_unwaivable(self):
        src = self.repo / "worlds/examples/web-ingestor/src/sanitizer.py"
        src.write_text("import subprocess  # wld:allow ERR_TAINT_EXEC_VIOLATION expires:2029-01-01\n" + src.read_text(encoding="utf-8"), encoding="utf-8")
        rc, a = run_wld(self.repo, "audit", "web-ingestor")
        self.assertEqual(rc, 1)
        self.assertIn("ERR_TAINT_EXEC_VIOLATION", {f["code"] for f in a["reports"]["web-ingestor"]["findings"]})

    def test_22_separation_of_powers_and_stale_hash_gate(self):
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "builder", "--agent-id", "b1", "--session-id", "s1")
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "b1", "--session-id", "s2", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc1, g1 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc1, 1)
        self.assertIn("ERR_SELF_VERIFICATION", {e["code"] for e in g1["errors"]})

        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc2, _ = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc2, 0)

        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8") + "\n# post-verify tamper\n", encoding="utf-8")
        rc3, g3 = run_wld(self.repo, "gate", "T-002-billing-refunds-build", env_extra=self.secret_env)
        self.assertEqual(rc3, 1)
        self.assertIn("ERR_STALE_VERIFICATION", {e["code"] for e in g3["errors"]})

    def test_23_linear_obligation_leak_blocked(self):
        (self.repo / "tasks/T-901-child.json").write_text(json.dumps({"schema_version": "4.0", "task_id": "T-901-child", "world_id": "billing.refunds", "mode": "BUILD", "concurrency": "mut", "status": "OPEN", "objective": "Child.", "depends_on": [], "child_tasks": [], "lease": None}), encoding="utf-8")
        (self.repo / "tasks/T-900-parent.json").write_text(json.dumps({"schema_version": "4.0", "task_id": "T-900-parent", "world_id": "billing", "mode": "BUILD", "concurrency": "scope", "status": "ACTIVE", "objective": "Parent.", "depends_on": [], "child_tasks": ["T-901-child"], "lease": {"agent_id": "p1", "mode": "scope"}}), encoding="utf-8")
        rc, res = run_wld(self.repo, "lease", "T-900-parent", "--consume", "DONE")
        self.assertEqual(rc, 1)
        self.assertEqual(res["action"], "BLOCKED_BY_OBLIGATION_LEAK")

    def test_24_fault_add_trace_distill_and_surface(self):
        self.assertEqual(run_wld(self.repo, "fault", "add", "media-engine", "--id", "F-099", "--statement", "Empty clip never crashes FrameEngine.")[0], 0)
        self.assertEqual(run_wld(self.repo, "trace", "record", "T-003-media-engine-spike", "--component", "cli_physics", "--outcome", "FAIL", "--summary", "Trace.")[0], 0)
        run_wld(self.repo, "lock", "media-engine", env_extra=self.secret_env)
        run_wld(self.repo, "verify", "T-003-media-engine-spike", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--model", "m1", "--harness", "h1", "--tokens-in", "1000", "--tokens-out", "500", "--cost-usd", "0.02", "--breaker-attacks", "2", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc_d, d = run_wld(self.repo, "distill")
        self.assertEqual(rc_d, 0)
        self.assertEqual(d["trace_clusters"]["cli_physics"], 1)
        rc_s, _ = run_wld(self.repo, "surface")
        self.assertEqual(rc_s, 0)
        self.assertIn("G4_BISIMILAR_PROVED", (self.repo / ".wld/surface.html").read_text(encoding="utf-8"))

    def test_25_zero_eval_in_kernel_source_and_sovereign_core(self):
        # AST-verify zero dynamic eval()/exec() calls across the ENTIRE wld/ kernel package!
        import ast
        for pyf in sorted((self.repo / ".agents/skills/world/scripts/wld").glob("*.py")):
            tree = ast.parse(pyf.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec"), f"Found {node.func.id}() in {pyf.name}")
        readme = (self.repo / "README.md").read_text(encoding="utf-8").lower()
        skill = (self.repo / ".agents/skills/world/SKILL.md").read_text(encoding="utf-8").lower()
        for banned in ["blood", "orca", "d70", "rieseberg"]:
            self.assertNotIn(banned, readme)
            self.assertNotIn(banned, skill)

    def test_26_self_hosting_evolve_gate_passes(self):
        rc, evo = run_wld(self.repo, "evolve", "check", "--no-unit-tests", "--update-baseline")
        self.assertEqual(rc, 0, msg=evo)
        self.assertEqual(evo["gate"], "ACCEPT_EVOLUTION")
        self.assertTrue(evo["drift_ok"])
        self.assertGreaterEqual(evo["laws_passed"], 11)
        self.assertEqual(evo["laws_failed"], 0)


    def test_27_day0_batteries_included_init_passes_check_immediately(self):
        fresh = self.tmp / "brand-new-empty-app"
        rc_i, res_i = run_wld(self.repo, "init", "--dir", str(fresh), "--name", "phoenix", "--outcome", "Ship phoenix.")
        self.assertEqual(rc_i, 0, msg=res_i)
        self.assertTrue((fresh / ".gitignore").exists())
        self.assertTrue((fresh / ".github/workflows/world-ci.yml").exists())
        self.assertTrue((fresh / "archetypes/zone-a-stateful.json").exists())
        self.assertTrue((fresh / "AGENTS.md").exists())
        # Passing `wld check` out of the box on a brand-new repo!
        rc_c, res_c = run_wld(self.repo, "--root", str(fresh), "check")
        self.assertEqual(rc_c, 0, msg=res_c)

    def test_28_live_iteration_world_add_nested_and_safe_remove(self):
        rc1, r1 = run_wld(
            self.repo, "world", "add", "payments",
            "--zone", "B", "--archetypes", "zone-b-engine",
            "--outcome", "Process payment intents.", "--needs", "http:payments",
        )
        self.assertEqual(rc1, 0, msg=r1)
        rc2, r2 = run_wld(
            self.repo, "world", "add", "payments.invoices",
            "--parent", "payments", "--zone", "B", "--archetypes", "zone-b-engine",
            "--outcome", "Generate invoice PDFs.", "--consumes", "payments",
        )
        self.assertEqual(rc2, 0, msg=r2)
        self.assertEqual(run_wld(self.repo, "check")[0], 0)

        # Removing `payments` while `payments.invoices` consumes/nests under it MUST be blocked!
        rc_rm_bad, rm_bad = run_wld(self.repo, "world", "remove", "payments")
        self.assertEqual(rc_rm_bad, 1)
        self.assertEqual(rm_bad["error"]["code"], "ERR_WORLD_HAS_DEPENDENTS")

        # Remove leaf first, then parent cleanly!
        self.assertEqual(run_wld(self.repo, "world", "remove", "payments.invoices")[0], 0)
        self.assertEqual(run_wld(self.repo, "world", "remove", "payments")[0], 0)
        self.assertEqual(run_wld(self.repo, "check")[0], 0)

    def test_29_live_iteration_task_add_lexicon_add_and_reopen(self):
        rc_l, _ = run_wld(self.repo, "lexicon", "add", "InvoiceTotal", "--definition", "Minor currency units billed.", "--forbid", "raw_bill,gross_bill")
        self.assertEqual(rc_l, 0)

        # Objective using forbidden synonym rejected immediately at task creation!
        rc_bad, t_bad = run_wld(self.repo, "task", "add", "T-700-bad", "--world", "media-engine", "--objective", "Compute raw_bill smoothly.")
        self.assertEqual(rc_bad, 1)
        self.assertIn("ERR_LEXICON_SYNONYM", {e["code"] for e in t_bad["errors"]})

        # Clean task + child task creation + reopen
        rc_ok, _ = run_wld(self.repo, "task", "add", "T-701-good", "--world", "media-engine", "--mode", "SPIKE", "--concurrency", "race_ok", "--objective", "Benchmark InvoiceTotal rendering in <= 10 ms.")
        self.assertEqual(rc_ok, 0)
        rc_ch, _ = run_wld(self.repo, "task", "add", "T-702-child", "--world", "media-engine", "--objective", "Verify InvoiceTotal export.", "--parent-task", "T-701-good")
        self.assertEqual(rc_ch, 0)
        rc_re, re_res = run_wld(self.repo, "task", "reopen", "T-701-good", "--reason", "new_strategy_z")
        self.assertEqual(rc_re, 0, msg=re_res)
        self.assertEqual(re_res["status"], "OPEN")

    def test_30_live_iteration_map_and_impact_blast_radius(self):
        rc_m, mp = run_wld(self.repo, "map")
        self.assertEqual(rc_m, 0)
        self.assertEqual(mp["worlds_count"], 7)
        self.assertIn("billing.refunds", mp["tree"])

        rc_i, imp = run_wld(self.repo, "impact", "billing")
        self.assertEqual(rc_i, 0, msg=imp)
        self.assertIn("billing.refunds", imp["transitive_consumers"])
        self.assertIn("billing.refunds", imp["nested_children"])

    def test_31_stale_done_detection_surfaces_in_frontier_on_upstream_seam_change(self):
        # Complete T-002-billing-refunds-build all the way through gate -> DONE
        run_wld(self.repo, "lock", "billing.refunds", env_extra=self.secret_env)
        run_wld(self.repo, "lease", "T-002-billing-refunds-build", "--agent", "b1", "--mode", "mut")
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "builder", "--agent-id", "b1", "--session-id", "sb1")
        run_wld(self.repo, "lease", "T-002-billing-refunds-build", "--consume", "AWAITING_VERIFY")
        run_wld(self.repo, "verify", "T-002-billing-refunds-build", "--role", "verifier", "--agent-id", "v1", "--session-id", "sv1", "--breaker-attacks", "3", "--breaker-exploits", "0", env_extra=self.secret_env)
        rc_done, _ = run_wld(self.repo, "lease", "T-002-billing-refunds-build", "--consume", "DONE", env_extra=self.secret_env)
        self.assertEqual(rc_done, 0)

        # Clean frontier shows DONE=1, STALE=0
        _, fr1 = run_wld(self.repo, "frontier", env_extra=self.secret_env)
        self.assertEqual(fr1["counts"]["DONE"], 1)
        self.assertEqual(fr1["counts"]["STALE_NEEDS_REVERIFY"], 0)

        # Now mutate upstream `billing` Seam mid-project!
        sp = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(sp.read_text(encoding="utf-8"))
        sc["description"] = "v2_mid_project_break"
        sp.write_text(json.dumps(sc, indent=2), encoding="utf-8")

        # Frontier MUST automatically surface T-002 under STALE_NEEDS_REVERIFY!
        _, fr2 = run_wld(self.repo, "frontier", env_extra=self.secret_env)
        self.assertEqual(fr2["counts"]["STALE_NEEDS_REVERIFY"], 1)
        stale = fr2["frontier"]["STALE_NEEDS_REVERIFY"][0]
        self.assertEqual(stale["task_id"], "T-002-billing-refunds-build")
        self.assertIn("UPSTREAM_SEAM_DRIFT", stale["drift_reasons"])

    def test_32_install_sh_global_symlinks_all_skills(self):
        fake_home = self.tmp / "fake-home"
        fake_home.mkdir()
        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        p = subprocess.run(["bash", "./install.sh", "--global"], cwd=str(self.repo), capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, msg=p.stdout + p.stderr)
        self.assertTrue((fake_home / ".local/bin/wld").exists())
        for skill in ("world", "world-breaker", "world-spike", "world-evolver"):
            self.assertTrue((fake_home / ".agents/skills" / skill / "SKILL.md").exists())
            self.assertTrue((fake_home / ".claude/skills" / skill / "SKILL.md").exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
