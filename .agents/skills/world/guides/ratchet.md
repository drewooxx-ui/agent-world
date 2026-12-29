# Guide: Monotonic Quality Ratchet & Patch-Entropy Breaker
- **`wld ratchet --base-ref main`** (or `--save`): Mechanically blocks any PR that downgrades a World's Proof Grade (`G0`–`G4`), deletes executable laws, introduces new compiler warnings/errors, or spikes cyclomatic complexity.
- **`wld drift`**: Pins `SKILL.md` and `guides/diagnostics.md` directly against live `wld/cli.py` verbs and `ERR_*` codes, and forbids brittle line-number references.
- **Three-Round Patch-Entropy Breaker (`ERR_PATCH_ENTROPY_LIMIT`):** Three consecutive `FAIL` verdicts on the same task move it to `REWRITE_RECOMMENDED` in `wld frontier` — stop patching, delete `src/`, and regenerate cleanly or run `wld bakeoff`.
