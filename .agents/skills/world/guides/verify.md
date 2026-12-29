# Guide: Cryptographic Separation of Powers & Merge Gate
`wld gate <task_id>` rejects merges unless ALL hold:
1. `wld check` exits 0 (including `wld audit`, seam compatibility, derived `AGENTS.md`).
2. Mandatory lockfile exists (`ERR_UNLOCKED_WORLD` blocks lockfile deletion!) with valid HMAC-SHA256 when `WLD_GATE_KEY` is configured (`ERR_INVALID_LOCK_SIGNATURE`).
3. Zero tampering of `laws/`, `seams/`, `lexicon.json`, `archetypes/`, or Git `--base-ref` immutable paths.
4. Independent verifier (`agent_id != builder`, distinct `session_id`) signed `PASS` with valid HMAC (`ERR_INVALID_VERDICT_SIGNATURE`), matching live `src_hash` AND live `upstream_seams_sha`.
5. Adversarial Breaker survived (`attacks_attempted >= 1`, `exploits_found == 0`) + any `human_taste_gate` approval.