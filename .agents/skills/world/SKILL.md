---
name: world
description: >-
  Fractal World Engine v5.0 meta-skill for autonomous multi-agent swarms. Enforces
  real OS kernel sandboxing (bubblewrap from needs[]), untamperable base-branch PR
  judging with held-out laws, empirical AST mutation scoring, disagreement mining
  across bakeoff candidates, atomic Git-ref leases, early-cutoff incremental caching,
  Day-0 Genesis onboarding, and live mid-project iteration.
---

# WORLD v5.0 — OS-Sandboxed, Base-Branch Judged Physics for Agent Swarms

Plain files in Git are the single source of truth; `.agents/skills/world/scripts/wld.py` (`wld`) compiles World contracts into real OS kernel isolation and base-branch merge judging.

## Cold-Start vs. Active Repo Trigger

- **Empty repo / Day-0 braindump (no `world.json`):** Read `wld guide genesis`. Compile the braindump into ONE concrete top-down Genesis Blueprint (Outcome, Anti-Vision, Zone A/B/Tainted Worlds, Wave-1 `BUILD` + `SPIKE` `race_ok` split, starter Lexicon, max 2–3 blind-spot questions). On approval, materialize via `wld init`, `wld world add`, `wld task add`, `wld lexicon add`, `wld derive`, and fan out Wave 1.
- **Established WORLD repo:** Run `wld map` + `wld frontier --json`. Check `STALE_NEEDS_REVERIFY` and `REWRITE_RECOMMENDED` first. Read `wld guide iterate` before breaking Seams.

## Core Physics (v5.0)

1. **Untamperable Base-Branch Judge (`wld judge`):** The trusted base branch (`main`) supplies `wld`, `world.json`, `laws/`, `seams/`, `archetypes/`, and `lexicon.json`; ONLY PR `src/` files are overlaid. Contract edits must land in separate human-approved PRs (`--allow-contract-changes`).
2. **OS Kernel Sandbox (`needs[]` -> `bubblewrap`):** Every law executes under `--ro-bind / / --tmpfs /tmp --clearenv --unshare-net` (unless `needs[]` declares network). Zero host secrets leak into builder code across any language.
3. **Held-Out Laws (`--holdout-dir`):** Hidden acceptance laws stored outside the repo measure `reward_hacking_gap = visible_pass_rate - holdout_pass_rate`.
4. **Empirical Mutation Score (`wld mutate`):** Grades law strength by `% mutants killed` rather than vanity labels; `wld fault add` refuses vacuous pass-stubs and verifies real failing repros (`--verify-fails-on`).
5. **Disagreement Mining (`wld mine`):** Runs passing `bakeoff` candidates on a shared corpus inside the sandbox, surfaces exact spec-silence inputs where candidates disagree, and compiles human answers into permanent laws (`wld mine resolve`).
6. **Atomic Git-Ref Leases (`wld lease`):** Compare-and-swap via `git update-ref` guarantees exactly 1 exclusive `mut` winner across 100+ parallel worktrees.
7. **Flake-Safe 3-Round Breaker & Early-Cutoff Caching:** Timeouts emit `INCONCLUSIVE` (never tripping `ERR_PATCH_ENTROPY_LIMIT`). Incremental hashing uses scoped `lexicon_refs[]` and doc-stripped `interface_hash` to eliminate invalidation storms.
8. **Zero Doc Drift & Clean Context (`wld drift`, `wld derive`):** Pins `SKILL.md` and `guides/diagnostics.md` to live CLI verbs and error codes, enforces <=8 KiB stacked `AGENTS.md`, and auto-adds `@AGENTS.md` to `CLAUDE.md`.

## Complete Live CLI Surface

```bash
wld init --dir . --name <id>           # Batteries-included Day-0 repo + base-branch judge CI
wld map                                # Compact fractal World topology tree
wld impact <world_id> --json           # Exact blast radius before breaking a Seam
wld world add|remove ...               # Atomically add/remove nested Worlds & re-derive
wld task add|reopen ...                # Create tasks or reopen stale tasks
wld lexicon add <Term> ...             # Evolve canonical terms & non-canonical synonyms
wld context [world_id] --json          # Inherited orientation & effective archetype physics
wld derive [world_id] [--check]        # Compile drift-free AGENTS.md + CLAUDE.md bridge
wld check [world_id] --json            # Structural seams, capabilities, obligations, lint hints
wld audit [world_id] --json            # Fast pre-sandbox polyglot static lint
wld modelcheck <fsm.json>              # Zero-eval BFS model-based tester + forbidden-action probes
wld verify <task_id> [--fast]          # Local OS-sandboxed inner-loop verification + verdict cache
wld judge --base-ref main [opts]       # Untamperable base-branch overlay judge + --holdout-dir
wld mutate <world_id>                  # AST mutation testing (% mutants killed)
wld mine run|resolve ...               # Disagreement mining across passing bakeoff candidates
wld bakeoff <world> --candidates ...   # OS-sandboxed competitive candidate evaluator
wld frontier --json                    # Deterministic DAG sweep (READY/STALE/REWRITE/JUDGE)
wld lease <task_id> ...                # Atomic git update-ref CAS leases (mut | race_ok | scope)
wld trust-report [--with-mutation]     # Honest empirical evidence & explicit blind spots
wld drift                              # Pin SKILL.md & guides against live verbs & ERR_* codes
wld ratchet [--base-ref main|--save]   # Monotonic quality ratchet (laws, complexity, mutation score)
wld fault add <world> --id F-XXX ...   # Capture real failing reproducer as permanent fault law
wld trace record <task> ...            # Archive harness failure trace outside builder context
wld distill                            # Compile cost-per-verified-pass reliability ledger
wld evolve check                       # Full self-hosting regression gate (check + drift + laws + tests)
wld migrate                            # Upgrade older manifests cleanly to schema v5.0
wld surface                            # Generate exposure-only HTML projection dashboard
wld guide <topic>                      # genesis | iterate | architecture | judge | mutate | mine | lexicon | laws | audit | archetypes | evolve | ratchet | diagnostics | spike | hillclimb | worktrees
```
