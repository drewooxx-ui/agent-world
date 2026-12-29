---
name: world-evolver
description: >-
  Outer-loop self-improvement skill for evolving the WORLD v3.0 meta-system itself.
  Mines traces/ and cost-per-pass telemetry in memory/reliability.json, maps failure
  clusters to the 7 harness components, captures permanent faults via `wld fault add`,
  and accepts diffs ONLY when `wld evolve check` returns ACCEPT_EVOLUTION.
---

# WORLD EVOLVER — Outer-Loop Meta-System Self-Improvement

1. **Mine Raw Traces & Telemetry:** Run `wld distill --json` and `wld trust-report --json`; inspect raw failure records under `traces/<task_id>/`.
2. **Map to the 7 Harness Components:** `agents_md | skill_doc | archetype | law_sensor | lexicon | cli_physics | task_routing`.
3. **Lock a Permanent Fault First:** `wld fault add wld-kernel --id F-XXX --statement "<invariant>"` BEFORE patching the kernel, archetype, or skill.
4. **Clear the Regression Gate:** Run `wld derive` and `wld evolve check --json`. Accept ONLY on `ACCEPT_EVOLUTION` with zero regressions.
