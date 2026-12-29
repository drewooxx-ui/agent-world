# Guide: Untamperable Base-Branch Judge, OS Sandbox & Held-Out Laws (`wld judge`)
WORLD v5.0 deletes HMAC/lockfile theater in favor of real kernel & Git isolation:
1. **Base-Branch Judge (`wld judge --base-ref main --require-sandbox`):** Extracts `wld`, `world.json`, `laws/`, `seams/`, `archetypes/`, and `lexicon.json` strictly from `main`. Overlays ONLY the PR's changed `src/` files. Any PR editing protected contract files fails with `ERR_CONTRACT_MUTATION` unless explicitly approved (`--allow-contract-changes`).
2. **OS Kernel Sandbox (`needs[]` -> `bubblewrap`):** Every law runs under `--ro-bind / / --tmpfs /tmp --clearenv --unshare-net` (unless `needs[]` declares network). Zero host secrets leak; works across Python, JS/TS, Rust, Go, C, and Bash.
3. **Held-Out Laws (`--holdout-dir /path/outside/repo`):** Runs hidden acceptance laws invisible to builders and reports `reward_hacking_gap = visible_pass_rate - holdout_pass_rate`.
4. **Timeouts Are `INCONCLUSIVE`:** Flaky timeouts never increment the 3-round rewrite breaker.
