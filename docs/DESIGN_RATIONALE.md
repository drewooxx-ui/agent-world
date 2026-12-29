# Design Rationale & Hostile Red-Team Audit History (v5.0)

WORLD v5.0 is the direct result of running a hostile adversarial code audit against v4.1 and ruthlessly deleting every layer that relied on pattern-matching or honor-system secrets.

## What v5.0 Deleted (Security Theater)
1. **HMAC Signing (`WLD_GATE_KEY`), `.wld/locks/`, and Self-Reported Agent/Breaker IDs:** If the verifier holds a secret key and executes builder-authored code in the same environment, builder code steals the key in two lines. And if CI checks out `wld` from the PR branch, the defendant supplies the judge. **Replacement:** `wld judge --base-ref main` extracts `wld`, `world.json`, `laws/`, and `seams/` strictly from the trusted base branch, overlays ONLY PR `src/`, and executes inside a clean-environment `bubblewrap` OS sandbox.
2. **Static Regex/AST `audit` as a Security Control:** Pattern-matching untrusted code is an unwinnable arms race (`importlib`, `os.execv`, `asyncio`, `.jsx`, self-issued 2099 waivers). **Replacement:** Real OS kernel containment (`bubblewrap`: `--ro-bind / / --clearenv --unshare-net`); `wld audit` remains purely as a fast pre-sandbox linter (`WARN`).
3. **Vanity `G0–G4` Proof Labels & Unwired Trophy Binaries (`wld-fast`):** Replaced with empirical **AST Mutation Score (`% mutants killed`)** via `wld mutate`, source-bound model-based testing with **forbidden-action probing** (`rejects_forbidden`), and **Disagreement Mining** (`wld mine`).

## What v5.0 Hardened for 50–500 Parallel Agents
1. **Atomic `git update-ref` CAS Leases:** Guarantees exactly 1 winner under 20+ synchronized processes across separate Git worktrees (0 races, 0 torn writes).
2. **Scoped Lexicon + Early-Cutoff `interface_hash`:** Adding one lexicon term or schema description comment invalidates **0 unrelated Worlds**.
3. **Timeouts Emit `INCONCLUSIVE`:** Flaky or slow tests never trip the 3-round `ERR_PATCH_ENTROPY_LIMIT` rewrite breaker.
4. **Held-Out Laws (`--holdout-dir`):** Measures visible vs. hidden pass rate (`reward_hacking_gap`) to catch test-gaming directly.
5. **Dual-Layer Intelligence Boundary:** Meta-governance stays 100% deterministic OS/Git/CI physics; specialized non-generative models (e.g., multimodal Decision Models) plug strictly into project-specific World oracles as **reject/escalate sensors**, never solo merge approvers.
