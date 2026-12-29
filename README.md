# WORLD (`wld`) v5.0

**A sovereign, folder-first, OS-sandboxed, base-branch-judged physics kernel for autonomous multi-agent swarms.**

Plain files in Git remain the single source of truth. A zero-dependency Python 3 stdlib CLI (`wld`) compiles World contracts directly into real OS kernel isolation (`bubblewrap`), untamperable base-branch CI judging, atomic Git-ref leases, AST mutation testing, and disagreement mining.

---

## Architecture (v5.0)

| Primitive | Real Mechanical Guarantee | Commands |
| :--- | :--- | :--- |
| **OS Kernel Sandbox (`needs[]` -> `bwrap`)** | Runs every law under `--ro-bind / / --tmpfs /tmp --clearenv --unshare-net` (unless `needs[]` declares network). Zero host secrets leak; enforces capabilities identically across every language. | `wld verify`, `wld judge` |
| **Untamperable Base-Branch Judge + Held-Out Laws** | Extracts `wld`, `world.json`, `laws/`, `seams/`, `archetypes/`, and `lexicon.json` strictly from `main` and overlays ONLY PR `src/`. Supports hidden `--holdout-dir` laws to measure `reward_hacking_gap`. | `wld judge` |
| **Empirical Mutation Scoring & Real Fault Repros** | Plants real single-point AST bugs into `src/` and measures `% mutants killed` inside the OS sandbox (vacuous `print("PASS")` scores 0.0%). `wld fault add` refuses vacuous stubs. | `wld mutate`, `wld fault add`, `wld trust-report` |
| **Disagreement Mining** | Runs passing `bakeoff` candidates on a shared deterministic corpus, surfaces exact inputs where passing candidates disagree (spec silence), and compiles human resolutions into permanent laws. | `wld mine run`, `wld mine resolve`, `wld bakeoff` |
| **Atomic Multi-Agent Git-Ref Leases** | Uses `git update-ref <ref> <new> <old>` compare-and-swap so 100+ parallel worktrees get exactly 1 exclusive `mut` winner with zero race collisions or torn JSON writes. | `wld lease`, `wld frontier` |
| **Early-Cutoff Incremental Cache & Scoped Lexicon** | Caches verdicts by content hash; strips doc-only comments from `interface_hash` and scopes `lexicon.json` to each World's `lexicon_refs[]` to eliminate invalidation storms. | `wld check`, `wld impact` |
| **Day-0 Genesis, Live Iteration & Drift/Ratchet Walls** | `./install.sh --global` works in empty repos; `wld derive` auto-bridges `CLAUDE.md`; `wld drift` pins docs to live CLI/codes; `wld ratchet` blocks law/mutation/complexity drops. | `wld init`, `wld map`, `wld world`, `wld task`, `wld derive`, `wld drift`, `wld ratchet` |

## Quickstart

```bash
./install.sh --global
wld map
wld check
wld mutate billing.refunds
wld trust-report --with-mutation
wld evolve check
```

See `docs/DESIGN_RATIONALE.md` for architecture notes, hostile red-team audit history, and why v5.0 deleted security theater in favor of OS/Git physics.
