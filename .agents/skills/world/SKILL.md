---
name: world
description: >-
  Fractal World Engine skill for autonomous multi-agent swarms. Enforces frozen seams
  with structural provider-consumer compatibility, static AST capability containment,
  live model-implementation bisimulation proofs, cryptographic HMAC/Git-anchored
  Separation-of-Powers merge gating, metaprogrammed archetypes, competitive bake-offs,
  honest G0-G4 trust reporting, and self-hosting evolution.
---

# WORLD v3.0 — Sovereign Physics for Autonomous Swarms

Plain files in Git are the single source of truth; `.agents/skills/world/scripts/wld.py` (`wld`) enforces non-negotiable mechanical physics over those folders.

## Non-Negotiable Physics

1. **Outcome Physics, Not Process Choreography:** You are never scripted on how to reason. You are bounded strictly by frozen `seams/`, executable `laws/`, statically audited `needs[]` capabilities, and `gravity.anti_vision`.
2. **Real Capability Containment (`wld audit`):** `needs[]` is NOT a paper promise. `wld audit` statically scans `src/` ASTs to block undeclared network, shell/subprocess, dynamic exec, filesystem write, ambient wall-clock, and hardcoded secret leaks.
3. **Model-Implementation Bisimulation (`wld modelcheck`):** Abstract FSM models can lie if real code drifts. Bind critical `.fsm.json` specs directly to real `src/` adapters so every reachable transition replays against live code (`G4_BISIMILAR_PROVED`).
4. **Hardened Separation of Powers (`wld lock` + `wld gate`):** Deleting a lockfile NEVER bypasses tamper checks (`ERR_UNLOCKED_WORLD`). Use `WLD_GATE_KEY` (HMAC-SHA256) and/or `--base-ref main` so builders cannot forge lockfiles or verifier verdicts. Any upstream Seam edit automatically invalidates downstream verdicts (`ERR_UPSTREAM_SEAM_DRIFT`).
5. **Disposable Code & Competitive Bake-Offs (`wld bakeoff`):** Never patch spaghetti 10 times. Lock `seams/` + `laws/`, race 2–5 implementations, and let `wld bakeoff` rank them mechanically on proof pass, AST audit, speed, complexity, and LOC.
6. **Honest Anti-Delusion Reporting (`wld trust-report`):** Every World carries an honest proof grade (`G0`–`G4`) and explicitly lists what is NOT yet proven.
7. **Metaprogrammed Orientation & Self-Evolution:** Compile `AGENTS.md` cleanly via `wld derive`, lock discovered bugs via `wld fault add`, and gate meta-system edits via `wld evolve check`.

## Entrypoint Commands

```bash
wld frontier --json            # Deterministic DAG sweep (zero LLM overhead)
wld context --json             # Inherited orientation + effective archetype physics
wld check --json               # Compiler wall: lexicon, seam compatibility, AST audit, archetypes, obligations
wld audit --json               # Static AST capability containment & security scan
wld trust-report               # Honest G0–G4 proof coverage & explicit blind spots
wld derive [--check]           # Compile drift-free AGENTS.md files
wld bakeoff <world> --candidates <dirA> <dirB>
wld guide <topic>              # architecture | lexicon | laws | audit | bisimulation | verify | archetypes | evolve | spike | hillclimb | worktrees
```
