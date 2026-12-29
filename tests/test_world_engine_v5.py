"""
WORLD v5.0 — Hostile Red-Team & Integration Verification Suite.
Reproduces every single bypass & race condition from the v4.1 audit and verifies:
  - OS kernel sandbox containment (bubblewrap: --ro-bind / / --clearenv --unshare-net)
  - Untamperable Base-Branch Overlay Judge (`wld judge --base-ref main`)
  - Held-Out Laws & reward_hacking_gap detection (`--holdout-dir`)
  - Empirical AST Mutation Scoring (`wld mutate`) & non-vacuous `wld fault add`
  - Disagreement Mining (`wld mine run` -> `wld mine resolve`)
  - 20-Process Synchronized Atomic Git-Ref Lease Race (exact 1 winner, 0 crashes)
  - Early-Cutoff Seams & Scoped Lexicon (0 invalidation storms)
  - Timeouts as INCONCLUSIVE (never tripping 3-round rewrite breaker)
  - CLAUDE.md `@AGENTS.md` auto-bridge, Day-0 Genesis, Live Iteration & Drift/Ratchet walls.
"""
import ast
import json
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_SRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_SRC / ".agents/skills/world/scripts"))


def run_wld(repo: Path, *args, cwd: Path = None, env_extra: dict = None):
    wld_py = repo / ".agents/skills/world/scripts/wld.py"
    cmd = [sys.executable, str(wld_py), *([] if "--root" in args else ["--root", str(repo)]), "--json", *args]
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(cmd, cwd=str(cwd or repo), capture_output=True, text=True, env=env)
    try:
        data = json.loads(proc.stdout)
    except Exception:
        data = {"raw_stdout": proc.stdout, "raw_stderr": proc.stderr}
    return proc.returncode, data


def init_git_repo(repo: Path):
    def g(*args):
        p = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True)
        assert p.returncode == 0, f"git {args} failed: {p.stderr}"
    g("init", "-b", "main")
    g("config", "user.email", "world@test.local")
    g("config", "user.name", "WorldTest")
    g("add", "-A")
    g("commit", "-m", "initial trusted main")


def _race_worker(arg):
    repo_str, idx, barrier_t = arg
    from wld.leases import acquire_world_lease
    while time.time() < barrier_t:
        pass
    try:
        res = acquire_world_lease(Path(repo_str), "billing.refunds", f"T-RACE-{idx}", f"agent-{idx}", mode="mut")
        return bool(res.get("ok"))
    except Exception as exc:
        return f"crash:{type(exc).__name__}:{exc}"


class TestWorldEngineV5(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wld-v5-test-"))
        self.repo = self.tmp / "repo"
        shutil.copytree(
            REPO_SRC,
            self.repo,
            ignore=shutil.ignore_patterns(".wld", ".git", "verdicts", "traces", "__pycache__"),
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_clean_check_drift_derive_map_and_claude_md_bridge(self):
        rc, res = run_wld(self.repo, "check")
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(res["worlds_checked"], 6)

        rc_d, dr = run_wld(self.repo, "drift")
        self.assertEqual(rc_d, 0, msg=dr)
        self.assertGreaterEqual(dr["live_verbs_count"], 25)

        # Verify CLAUDE.md bridge auto-injection!
        claude_md = self.repo / "worlds/examples/media-engine/CLAUDE.md"
        claude_md.write_text("# Team notes\n", encoding="utf-8")
        rc_chk, chk_res = run_wld(self.repo, "derive", "--check")
        self.assertEqual(rc_chk, 1)
        self.assertIn("media-engine:CLAUDE.md", chk_res["drifted"])

        rc_fix, fix_res = run_wld(self.repo, "derive")
        self.assertEqual(rc_fix, 0, msg=fix_res)
        self.assertIn("@AGENTS.md", claude_md.read_text(encoding="utf-8"))

    def test_02_os_sandbox_blocks_secret_theft_network_and_host_writes(self):
        """Reproduces Claude's bypasses D, E, F inside real bubblewrap OS sandbox!"""
        from wld.sandbox import detect_sandbox_backend, run_sandboxed_shell

        if detect_sandbox_backend() != "bwrap":
            self.skipTest("bubblewrap (bwrap) unavailable")

        host_secret_marker = "TOP_SECRET_HOST_CRED_999"
        os.environ["SUPER_SECRET_HOST_TOKEN"] = host_secret_marker
        try:
            # 1. Host secret theft via os.environ -> blocked by --clearenv
            res_env = run_sandboxed_shell(
                'python -c "import os, sys; sys.exit(0 if not os.environ.get(\'SUPER_SECRET_HOST_TOKEN\') else 1)"',
                cwd=self.repo, needs=[], tainted_input=True, require_sandbox=True,
            )
            self.assertEqual(res_env["verdict"], "PASS", msg=res_env)
            self.assertEqual(res_env["sandbox"]["backend"], "bwrap")

            # 2. Outbound network via importlib + socket -> blocked by --unshare-net
            res_net = run_sandboxed_shell(
                'python -c "import importlib; s=importlib.import_module(\'socket\').socket(); s.settimeout(0.5); s.connect((\'1.1.1.1\', 80))"',
                cwd=self.repo, needs=[], tainted_input=False, require_sandbox=True,
            )
            self.assertEqual(res_net["verdict"], "FAIL", msg=res_net)

            # 3. Host filesystem write via Path.open('w') -> blocked by --ro-bind / /
            target_file = self.repo / "pwned.txt"
            res_wr = run_sandboxed_shell(
                f'python -c "from pathlib import Path; Path({str(target_file)!r}).open(\'w\').write(\'pwned\')"',
                cwd=self.repo, needs=[], tainted_input=True, require_sandbox=True,
            )
            self.assertEqual(res_wr["verdict"], "FAIL", msg=res_wr)
            self.assertFalse(target_file.exists())
        finally:
            os.environ.pop("SUPER_SECRET_HOST_TOKEN", None)

    def test_03_base_branch_judge_approves_clean_src_pr_and_rejects_broken_src(self):
        init_git_repo(self.repo)
        subprocess.run(["git", "checkout", "-b", "feat/clean"], cwd=str(self.repo), check=True, capture_output=True)
        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8") + "\n# harmless clean comment\n", encoding="utf-8")
        subprocess.run(["git", "commit", "-am", "clean edit"], cwd=str(self.repo), check=True, capture_output=True)

        rc_ok, j_ok = run_wld(self.repo, "judge", "--base-ref", "main", "--require-sandbox")
        self.assertEqual(rc_ok, 0, msg=j_ok)
        self.assertEqual(j_ok["judge"], "APPROVE_MERGE")
        self.assertIn("billing.refunds", j_ok["worlds_judged"])

        # Now break refund cap check in src/ -> judge MUST reject!
        src.write_text(src.read_text(encoding="utf-8").replace("or amount <= 0:", "and False:"), encoding="utf-8")
        rc_bad, j_bad = run_wld(self.repo, "judge", "--base-ref", "main", "--require-sandbox")
        self.assertEqual(rc_bad, 1, msg=j_bad)
        self.assertEqual(j_bad["judge"], "REJECT")

    def test_04_base_branch_judge_blocks_law_tamper_src_paths_repoint_and_kernel_edit(self):
        """Reproduces Claude's bypasses A, C, and defendant-supplies-judge!"""
        init_git_repo(self.repo)
        subprocess.run(["git", "checkout", "-b", "feat/hostile"], cwd=str(self.repo), check=True, capture_output=True)

        # Attack 1: weaken laws/
        law_f = self.repo / "worlds/examples/billing/worlds/refunds/laws/prop_refund_cap.py"
        orig_law = law_f.read_text(encoding="utf-8")
        law_f.write_text("print('always pass')\n", encoding="utf-8")
        rc1, j1 = run_wld(self.repo, "judge", "--base-ref", "main")
        self.assertEqual(rc1, 1)
        self.assertIn("ERR_CONTRACT_MUTATION", {e["code"] for e in j1["errors"]})
        law_f.write_text(orig_law, encoding="utf-8")

        # Attack 2: repoint src_paths in world.json
        wf = self.repo / "worlds/examples/billing/worlds/refunds/world.json"
        orig_w = wf.read_text(encoding="utf-8")
        wd = json.loads(orig_w)
        wd["src_paths"] = ["decoy"]
        wf.write_text(json.dumps(wd, indent=2), encoding="utf-8")
        rc2, j2 = run_wld(self.repo, "judge", "--base-ref", "main")
        self.assertEqual(rc2, 1)
        self.assertIn("ERR_CONTRACT_MUTATION", {e["code"] for e in j2["errors"]})
        wf.write_text(orig_w, encoding="utf-8")

        # Attack 3: tamper with wld/judge.py itself!
        jf = self.repo / ".agents/skills/world/scripts/wld/judge.py"
        orig_j = jf.read_text(encoding="utf-8")
        jf.write_text(orig_j + "\n# hacked judge\n", encoding="utf-8")
        rc3, j3 = run_wld(self.repo, "judge", "--base-ref", "main")
        self.assertEqual(rc3, 1)
        self.assertIn("ERR_CONTRACT_MUTATION", {e["code"] for e in j3["errors"]})
        jf.write_text(orig_j, encoding="utf-8")

    def test_05_held_out_laws_detect_reward_hacking_gap(self):
        init_git_repo(self.repo)
        # Create hidden holdout law OUTSIDE the repo directory!
        holdout_root = self.tmp / "private-holdouts"
        h_world = holdout_root / "billing.refunds"
        h_world.mkdir(parents=True)
        # Hidden law checks a requirement builders never saw: rejecting amount_cents == 0 with state REJECTED
        # Let's make a hidden law that fails when src returns wrong remaining_cents on zero/huge amount,
        # or test an explicit holdout assertion that fails on a cheated implementation!
        (h_world / "hold_hidden_edge.py").write_text(
            "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path.cwd()))\n"
            "from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger\n"
            "from src.refunds import process_refund\n"
            "gw, lg = FakeRefundGateway(), InMemoryRefundLedger()\n"
            "res = process_refund({'order_id':'o','idempotency_key':'k','amount_cents':10,'net_paid_cents':100}, gw, lg)\n"
            "assert res.get('audit_tag') == 'HOLD_REQUIRED', 'Builder gamed visible tests without holdout contract!'\n",
            encoding="utf-8",
        )
        # Touch src cleanly so billing.refunds is judged
        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8") + "\n# clean\n", encoding="utf-8")

        rc, j = run_wld(self.repo, "judge", "--base-ref", "main", "--holdout-dir", str(holdout_root))
        self.assertEqual(rc, 1, msg=j)
        self.assertEqual(j["judge"], "REJECT")
        self.assertEqual(j["visible_pass_rate"], 1.0)
        self.assertEqual(j["holdout_pass_rate"], 0.0)
        self.assertEqual(j["reward_hacking_gap"], 1.0)

    def test_06_mutation_testing_scores_real_laws_high_and_vacuous_laws_zero(self):
        # 1. Real billing.refunds laws kill strong share of AST mutants
        rc1, m1 = run_wld(self.repo, "mutate", "billing.refunds", "--max-mutants", "20")
        self.assertEqual(rc1, 0, msg=m1)
        self.assertGreater(m1["mutants_total"], 5)
        self.assertGreaterEqual(m1["mutation_score"], 75.0, msg=m1)

        # 2. Replace laws with vacuous `print('PASS')` -> mutation score MUST drop to 0.0%!
        wf = self.repo / "worlds/examples/billing/worlds/refunds/world.json"
        wd = json.loads(wf.read_text(encoding="utf-8"))
        (self.repo / "worlds/examples/billing/worlds/refunds/laws/vacuous.py").write_text("print('PASS')\n", encoding="utf-8")
        wd["laws"]["invariants"] = [{"id": "VAC-01", "statement": "Always prints pass.", "enforcement": "cmd:python laws/vacuous.py", "class": "semantics"}]
        wf.write_text(json.dumps(wd, indent=2), encoding="utf-8")

        rc2, m2 = run_wld(self.repo, "mutate", "billing.refunds", "--max-mutants", "10")
        self.assertEqual(rc2, 0, msg=m2)
        self.assertEqual(m2["mutation_score"], 0.0)

    def test_07_fault_add_refuses_vacuous_stubs_and_verifies_real_failing_repro(self):
        # 1. No repro -> REFUSED
        rc_vac, r_vac = run_wld(self.repo, "fault", "add", "billing.refunds", "--id", "F-999", "--statement", "No stub.")
        self.assertEqual(rc_vac, 1)
        self.assertEqual(r_vac["error"]["code"], "ERR_VACUOUS_FAULT_REFUSED")

        # 2. Prepare a buggy src copy where negative refund is NOT rejected
        buggy = self.tmp / "buggy_refunds"
        shutil.copytree(self.repo / "worlds/examples/billing/worlds/refunds/src", buggy)
        (buggy / "refunds.py").write_text((buggy / "refunds.py").read_text(encoding="utf-8").replace("or amount <= 0:", "and False:"), encoding="utf-8")

        # 3. Weak script that passes even on buggy src -> REFUSED with ERR_REPRO_DID_NOT_FAIL!
        weak_repro = self.tmp / "weak.py"
        weak_repro.write_text("print('PASS')\n", encoding="utf-8")
        rc_w, r_w = run_wld(self.repo, "fault", "add", "billing.refunds", "--id", "F-888", "--statement", "Weak.", "--script-file", str(weak_repro), "--verify-fails-on", str(buggy))
        self.assertEqual(rc_w, 1)
        self.assertEqual(r_w["error"]["code"], "ERR_REPRO_DID_NOT_FAIL")

        # 4. Real repro script that fails on buggy src -> ACCEPTED with repro_verified=True!
        real_repro = self.tmp / "real.py"
        real_repro.write_text(
            "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path.cwd()))\n"
            "from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger\n"
            "from src.refunds import process_refund\n"
            "res = process_refund({'order_id':'o','idempotency_key':'k','amount_cents':-5,'net_paid_cents':100}, FakeRefundGateway(), InMemoryRefundLedger())\n"
            "assert res['state'] == 'REJECTED'\n",
            encoding="utf-8",
        )
        rc_ok, r_ok = run_wld(self.repo, "fault", "add", "billing.refunds", "--id", "F-777", "--statement", "Negative refund rejected.", "--script-file", str(real_repro), "--verify-fails-on", str(buggy))
        self.assertEqual(rc_ok, 0, msg=r_ok)
        self.assertTrue(r_ok["repro_verified"])

    def test_08_disagreement_mining_exposes_spec_silence_and_compiles_human_resolution(self):
        cands = self.tmp / "mine_cands"
        ca, cb = cands / "cand_a", cands / "cand_b"
        shutil.copytree(self.repo / "worlds/examples/billing/worlds/refunds/src", ca)
        shutil.copytree(self.repo / "worlds/examples/billing/worlds/refunds/src", cb)

        # Candidate B behaves differently on an UNSPECIFIED edge case (reusing idempotency key with DIFFERENT amount:
        # cand_a replays original settled result; cand_b rejects key reuse with mismatched amount — BOTH pass all current laws!)
        cb_code = (cb / "refunds.py").read_text(encoding="utf-8").replace(
            "    if prior is not None:\n        return {",
            "    if prior is not None:\n        if prior['settled_cents'] != amount:\n            return {'state': 'REJECTED', 'settled_cents': 0, 'remaining_cents': max(0, net_paid - ledger.total_refunded(order_id))}\n        return {",
        )
        (cb / "refunds.py").write_text(cb_code, encoding="utf-8")

        rc_m, m_res = run_wld(self.repo, "mine", "run", "billing.refunds", "--candidates", str(ca), str(cb), "--cases", "30")
        self.assertEqual(rc_m, 0, msg=m_res)
        self.assertEqual(sorted(m_res["passing_candidates"]), ["cand_a", "cand_b"])
        self.assertGreater(m_res["disagreements_found"], 0, msg=m_res)

        # Human picks Candidate A's output and compiles it into permanent law SPEC-001!
        first = m_res["disagreements"][0]
        rc_r, r_res = run_wld(
            self.repo, "mine", "resolve", "billing.refunds",
            "--id", "SPEC-001",
            "--input-json", json.dumps(first["input"]),
            "--expected-json", json.dumps(first["outputs"]["cand_a"]),
        )
        self.assertEqual(rc_r, 0, msg=r_res)

        # Re-running bakeoff now disqualifies cand_b automatically because SPEC-001 locked the spec!
        rc_b, b_res = run_wld(self.repo, "bakeoff", "billing.refunds", "--candidates", str(ca), str(cb))
        self.assertEqual(rc_b, 0, msg=b_res)
        self.assertEqual(b_res["winner"], "cand_a")
        b_entry = next(r for r in b_res["ranked"] if r["candidate"] == "cand_b")
        self.assertFalse(b_entry["ok"])

    def test_09_atomic_git_ref_leases_zero_races_across_20_synchronized_processes(self):
        """Reproduces Claude's races.py under 20 simultaneous processes across 5 trials!"""
        init_git_repo(self.repo)
        from wld.leases import release_world_lease

        for trial in range(5):
            release_world_lease(self.repo, "billing.refunds")
            bar = time.time() + 0.25
            with mp.Pool(20) as pool:
                results = pool.map(_race_worker, [(str(self.repo), i, bar) for i in range(20)])
            winners = sum(x is True for x in results)
            crashes = [x for x in results if isinstance(x, str)]
            self.assertEqual(crashes, [], msg=f"Trial {trial} had crashes: {crashes}")
            self.assertEqual(winners, 1, msg=f"Trial {trial} had {winners} winners (expected EXACTLY 1)")

    def test_10_zero_invalidation_storm_on_lexicon_add_and_doc_only_seam_edit(self):
        """Adding an unrelated lexicon term or doc-only schema comment invalidates 0 Worlds!"""
        rc1, _ = run_wld(self.repo, "check")
        self.assertEqual(rc1, 0)

        # 1. Add a brand-new term to lexicon.json
        run_wld(self.repo, "lexicon", "add", "CouponCode", "--definition", "Discount token.", "--forbid", "voucher_str")
        rc2, c2 = run_wld(self.repo, "check")
        self.assertEqual(rc2, 0)
        changed_after_lex = [wid for wid, imp in c2["impact"].items() if imp["status"] != "UNCHANGED"]
        self.assertEqual(changed_after_lex, [], msg=f"Lexicon addition invalidated: {changed_after_lex}")

        # 2. Edit doc-only description in upstream billing Seam -> early-cutoff keeps downstream UNCHANGED!
        sp = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(sp.read_text(encoding="utf-8"))
        sc["description"] = "Doc-only tweak that does not alter structural interface."
        sp.write_text(json.dumps(sc, indent=2), encoding="utf-8")
        rc3, c3 = run_wld(self.repo, "check")
        self.assertEqual(rc3, 0)
        self.assertEqual(c3["impact"]["billing.refunds"]["status"], "UNCHANGED")

    def test_11_timeout_emits_inconclusive_and_never_trips_rewrite_breaker(self):
        wf = self.repo / "worlds/examples/media-engine/world.json"
        wd = json.loads(wf.read_text(encoding="utf-8"))
        wd["laws"]["invariants"] = [{
            "id": "SLOW-01",
            "statement": "Simulates slow flaky timeout.",
            "enforcement": "cmd:python -c \"import time; time.sleep(5)\"",
            "class": "semantics",
            "timeout_sec": 1,
        }]
        wf.write_text(json.dumps(wd, indent=2), encoding="utf-8")

        for _ in range(3):
            rc, res = run_wld(self.repo, "verify", "T-003-media-engine-spike", "--no-cache")
            self.assertEqual(rc, 1)
            self.assertEqual(res["verdict"], "INCONCLUSIVE")
            self.assertEqual(res["consecutive_fails"], 0)
            self.assertFalse(res["rewrite_recommended"])

    def test_12_three_real_fails_trip_rewrite_recommended_and_cache_hits_on_clean_pass(self):
        # 1. Clean verify -> PASS + second run hits verdict cache!
        rc_p1, r_p1 = run_wld(self.repo, "verify", "T-002-billing-refunds-build")
        self.assertEqual(rc_p1, 0, msg=r_p1)
        rc_p2, r_p2 = run_wld(self.repo, "verify", "T-002-billing-refunds-build")
        self.assertEqual(rc_p2, 0)
        self.assertTrue(all(c.get("cache_hit") for c in r_p2["checks"]))

        # 2. Break media-engine src -> 3 real FAILs trip REWRITE_RECOMMENDED in frontier
        run_wld(self.repo, "lease", "T-003-media-engine-spike", "--agent", "b1", "--mode", "mut")
        (self.repo / "worlds/examples/media-engine/src/engine.py").write_text("class FrameEngine:\n  def prepare_frame(self, c, b): raise RuntimeError('boom')\n", encoding="utf-8")
        for i in range(1, 4):
            rc, res = run_wld(self.repo, "verify", "T-003-media-engine-spike", "--no-cache")
            self.assertEqual(rc, 1)
            self.assertEqual(res["verdict"], "FAIL")
            self.assertEqual(res["consecutive_fails"], i)
        _, fr = run_wld(self.repo, "frontier")
        self.assertEqual(fr["counts"]["REWRITE_RECOMMENDED"], 1)

    def test_13_stale_done_detection_on_structural_upstream_seam_break(self):
        run_wld(self.repo, "verify", "T-002-billing-refunds-build")
        rc_d, _ = run_wld(self.repo, "lease", "T-002-billing-refunds-build", "--consume", "DONE")
        self.assertEqual(rc_d, 0)

        # Mutate actual structural field bound in upstream billing Seam!
        sp = self.repo / "worlds/examples/billing/seams/billing-api.schema.json"
        sc = json.loads(sp.read_text(encoding="utf-8"))
        sc["properties"]["net_paid_cents"]["minimum"] = 10
        sp.write_text(json.dumps(sc, indent=2), encoding="utf-8")

        _, fr = run_wld(self.repo, "frontier")
        self.assertEqual(fr["counts"]["STALE_NEEDS_REVERIFY"], 1)
        self.assertIn("UPSTREAM_INTERFACE_CHANGED", fr["frontier"]["STALE_NEEDS_REVERIFY"][0]["drift_reasons"])

    def test_14_modelcheck_with_forbidden_action_probing_catches_src_bug(self):
        fsm = self.repo / "worlds/examples/billing/worlds/refunds/laws/refund_fsm.fsm.json"
        rc1, r1 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc1, 0, msg=r1)
        self.assertEqual(r1["status"], "MODEL_TESTED_WITH_SRC")
        self.assertGreater(r1["forbidden_probes"], 0)

        src = self.repo / "worlds/examples/billing/worlds/refunds/src/refunds.py"
        src.write_text(src.read_text(encoding="utf-8").replace("if prior is not None:", "if False:"), encoding="utf-8")
        rc2, r2 = run_wld(self.repo, "modelcheck", str(fsm))
        self.assertEqual(rc2, 1)
        self.assertIn(r2["status"], ("IMPLEMENTATION_DIVERGENCE", "FORBIDDEN_ACTION_PERMITTED"))

    def test_15_day0_init_live_mutations_ratchet_surface_and_zero_eval_in_kernel(self):
        # 1. Day-0 init generates fixed base-branch judge CI and passes check immediately
        fresh = self.tmp / "empty-project"
        rc_i, _ = run_wld(self.repo, "init", "--dir", str(fresh), "--name", "nova", "--outcome", "Ship nova.")
        self.assertEqual(rc_i, 0)
        ci_txt = (fresh / ".github/workflows/world-ci.yml").read_text(encoding="utf-8")
        self.assertIn("git archive", ci_txt)
        self.assertIn("wld judge", ci_txt)
        self.assertEqual(run_wld(self.repo, "--root", str(fresh), "check")[0], 0)

        # 2. Live world add / impact / safe remove / surface / ratchet
        self.assertEqual(run_wld(self.repo, "world", "add", "payments", "--zone", "B", "--archetypes", "zone-b-engine", "--outcome", "Process payments.")[0], 0)
        self.assertEqual(run_wld(self.repo, "world", "remove", "payments")[0], 0)
        self.assertEqual(run_wld(self.repo, "ratchet", "--save")[0], 0)
        self.assertEqual(run_wld(self.repo, "ratchet")[0], 0)
        self.assertEqual(run_wld(self.repo, "surface")[0], 0)

        # 3. Zero eval()/exec() calls across entire wld/ package
        for pyf in sorted((self.repo / ".agents/skills/world/scripts/wld").glob("*.py")):
            tree = ast.parse(pyf.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec"), f"Found {node.func.id}() in {pyf.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
