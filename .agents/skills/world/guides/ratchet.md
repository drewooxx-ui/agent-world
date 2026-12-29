# Guide: Monotonic Quality Ratchet & Patch-Entropy Breaker
- `wld ratchet --base-ref main` (or `--save`) blocks law removals, compiler error increases, complexity spikes, and (with `--with-mutation`) mutation score drops.
- `wld drift` pins `SKILL.md` and `guides/diagnostics.md` against all live CLI verbs and `ERR_*` codes.
- **3-Round Patch-Entropy Breaker (`ERR_PATCH_ENTROPY_LIMIT`):** Three consecutive real `FAIL` verdicts move a task to `REWRITE_RECOMMENDED` (timeouts emit `INCONCLUSIVE` and NEVER trip the breaker).
