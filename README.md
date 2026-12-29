# WORLD (`wld`) v4.0

**A sovereign, folder-first, cryptographically gated, self-hosting physics kernel for autonomous multi-agent swarms.**

Plain files in Git remain the single source of truth. A zero-dependency CLI (`wld`, pure Python 3 stdlib, paired with an optional zero-`unsafe` compiled Rust accelerator `worlds/wld-fast/`) enforces deterministic physics from **Day-0 Genesis** through **Day-100 multi-agent iteration**.

---

## Core Architecture (v4.0)

| Layer | Mechanical Guarantee | Commands |
| :--- | :--- | :--- |
| **Day-0 Genesis & Global Onboarding** | `./install.sh --global` exposes WORLD skills inside any empty repo; `wld init` drops starter archetypes, `.gitignore`, CI, and derived `AGENTS.md` passing `wld check` immediately. | `./install.sh --global`, `wld init`, `wld guide genesis` |
| **Live Mid-Project Iteration** | Atomically add/remove nested Worlds, create/reopen tasks, evolve canonical lexicon terms, inspect blast radius before breaking Seams, and auto-detect stale `DONE` work in `wld frontier`. | `wld map`, `wld impact`, `wld world`, `wld task`, `wld lexicon`, `wld frontier` |
| **Metaprogrammed Archetypes** | Reusable `archetypes/*.json` enforce zone/taint/law rules and compile drift-free, <=8 KiB stacked `AGENTS.md` files automatically. | `wld context`, `wld derive` |
| **Seam Compatibility & Fixtures** | Zero-dependency JSON Schema validator verifying provider->consumer field/type/required/minimum bounds (`seams.bindings[]`) and fixtures. | `wld check` |
| **Polyglot Capability Containment** | Static capability & security audit across **Python, TypeScript/JS, Rust, and Shell** with mandatory **expiring waivers** (`expires:YYYY-MM-DD`). | `wld audit`, `wld check` |
| **Live Bisimulation Proofs (Grade G4)** | Pure zero-`eval` BFS model checker replaying every reachable transition directly against live `src/` code — including **`wld-kernel` itself**. | `wld modelcheck`, `wld trust-report` |
| **Cryptographic Merge Gate & Stop-Patching** | Mandatory lockfiles, HMAC-SHA256 signatures (`WLD_GATE_KEY`), Git `--base-ref` immutability, upstream Seam drift detection, and **3-round patch-entropy breaker** (`REWRITE_RECOMMENDED`). | `wld lock`, `wld verify`, `wld gate`, `wld lease` |
| **Zero-Drift Docs, Ratchets & Evolution** | Pins `SKILL.md` and `guides/diagnostics.md` to live CLI verbs and `ERR_*` codes; blocks Proof Grade/law/complexity drops in CI; captures bugs as permanent faults and races candidates via `wld bakeoff`. | `wld drift`, `wld ratchet`, `wld fault add`, `wld bakeoff`, `wld distill`, `wld evolve check`, `wld surface` |

## Quickstart

```bash
./install.sh --global   # Installs `wld` + global skills so any brand-new empty repo works on Turn 1
wld map
wld drift
wld trust-report
wld evolve check
```

See `docs/DESIGN_RATIONALE.md` for architecture rationale, threat model, and constraint ROI notes.
