# WORLD (`wld`) v3.0

**A sovereign, folder-first, cryptographically gated, self-hosting physics kernel for autonomous multi-agent swarms.**

Plain files in Git remain the single source of truth; a zero-dependency CLI (`wld`, pure Python 3 stdlib) enforces deterministic physics that text prompts alone cannot uphold.

---

## Core Capabilities

| Capability | Mechanical Guarantee | Commands |
| :--- | :--- | :--- |
| **Fractal Worlds & Metaprogrammed Archetypes** | Recursive directories (`world.json`, `seams/`, `laws/`, `src/`) with reusable `archetypes/*.json` compiling drift-free `AGENTS.md` files automatically. | `wld init`, `wld context`, `wld derive` |
| **Structural Seam Compatibility & Fixtures** | Validates JSON Schemas, checks provider->consumer field/type/required/minimum compatibility (`seams.bindings[]`), and runs schema fixtures. | `wld check` |
| **Static AST Capability Containment** | Audits `src/` ASTs to prove Worlds never import undeclared network, shell/subprocess, dynamic exec, filesystem writes, ambient clocks, or hardcoded secrets. | `wld audit`, `wld check` |
| **Live Model-Implementation Bisimulation** | Exhaustive BFS finite-state model checker that replays EVERY reachable transition directly against real `src/` code to prove zero model-code divergence (**Grade G4**). | `wld modelcheck` |
| **Cryptographic Separation of Powers** | Mandatory lockfiles (deletion = `ERR_UNLOCKED_WORLD`), HMAC-SHA256 authenticated locks & verdicts (`WLD_GATE_KEY`), Git `--base-ref` immutability, upstream Seam drift invalidation (`ERR_UPSTREAM_SEAM_DRIFT`), and Adversarial Breaker enforcement. | `wld lock`, `wld verify`, `wld gate` |
| **Competitive Bake-Offs & Honest Trust Reports** | Evaluates competing candidate implementations against identical frozen laws + AST audits; grades every World honestly (`G0`–`G4`) with explicit blind spots. | `wld bakeoff`, `wld trust-report` |
| **Self-Hosting Continuous Evolution** | Governs itself (`worlds/wld-kernel/`), compiles bugs into permanent regression faults, archives failure traces outside builder context, tracks cost-per-verified-pass, and gates meta-system edits. | `wld fault add`, `wld trace record`, `wld distill`, `wld evolve check`, `wld migrate`, `wld surface` |

## Quickstart

```bash
./install.sh
wld derive --check
wld check
wld trust-report
wld evolve check
wld surface
```

See `docs/DESIGN_RATIONALE.md` for architecture notes, red-team threat model, and constraint ROI rationale.
