# WORLD (`wld`) v4.0

**A sovereign, folder-first, cryptographically gated, self-hosting physics kernel for autonomous multi-agent swarms.**

Plain files in Git remain the single source of truth. A zero-dependency CLI (`wld`, pure Python 3 stdlib, paired with an optional zero-`unsafe` compiled Rust accelerator `worlds/wld-fast/`) enforces deterministic physics that text prompts alone cannot uphold.

---

## Core Architecture (v4.0)

| Layer | Mechanical Guarantee | Commands |
| :--- | :--- | :--- |
| **Fractal Worlds & Archetypes** | Recursive `world.json` boundaries with metaprogrammed `archetypes/*.json` compiling drift-free, <=8 KiB `AGENTS.md` chains. | `wld init`, `wld context`, `wld derive` |
| **Seam Compatibility & Fixtures** | Zero-dependency JSON Schema validator verifying provider->consumer field/type/required/minimum bounds (`seams.bindings[]`) and fixtures. | `wld check` |
| **Polyglot Capability Containment** | Static capability & security audit across **Python, TypeScript/JS, Rust, and Shell** with mandatory **expiring waivers** (`expires:YYYY-MM-DD`). | `wld audit`, `wld check` |
| **Live Bisimulation Proofs (Grade G4)** | Pure zero-`eval` BFS model checker replaying every reachable transition directly against live `src/` code — including **`wld-kernel` itself**. | `wld modelcheck`, `wld trust-report` |
| **Cryptographic Merge Gate & Stop-Patching** | Mandatory lockfiles, HMAC-SHA256 signatures (`WLD_GATE_KEY`), Git `--base-ref` immutability, upstream Seam drift detection, and **3-round patch-entropy breaker** (`REWRITE_RECOMMENDED`). | `wld lock`, `wld verify`, `wld gate`, `wld frontier`, `wld lease` |
| **Zero-Drift Docs & Monotonic Ratchets** | Pins `SKILL.md` and `guides/diagnostics.md` to live CLI verbs and `ERR_*` codes; blocks Proof Grade, law-count, or complexity regressions in CI. | `wld drift`, `wld ratchet` |
| **Self-Hosting Evolution & Dual-Engine Bake-Offs** | Permanent fault capture, trace clustering, cost-per-verified-pass ledger, multi-candidate bake-offs, and a compiled Rust accelerator benchmark (`worlds/wld-fast/`). | `wld fault add`, `wld bakeoff`, `wld distill`, `wld evolve check`, `wld surface` |

## Quickstart

```bash
./install.sh
wld derive --check
wld drift
wld trust-report
wld evolve check
wld surface
```

See `docs/DESIGN_RATIONALE.md` for architecture rationale, threat model, and constraint ROI notes.
