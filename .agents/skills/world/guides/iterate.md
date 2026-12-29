# Guide: Live Project Iteration (Adding, Changing & Breaking Things Safely)

Complex projects evolve continuously. Use atomic `wld` commands instead of hand-editing raw JSON:

1. **Orient Fast:** Run `wld map` (fractal topology) and `wld frontier --json`.
2. **Add New Subsystems Anytime:** `wld world add <id> --parent <pid> --zone A|B --archetypes <a1> --outcome "..."` — atomically scaffolds folders, updates parent `children[]`, and compiles derived `AGENTS.md`.
3. **Add New Tasks & Vocabulary:** `wld task add <tid> --world <wid> --mode BUILD|SPIKE|HILL_CLIMB --objective "..."` (lints objective immediately) and `wld lexicon add <Term> --definition "..." --forbid syn1,syn2`.
4. **Check Blast Radius BEFORE Breaking a Seam:** Run `wld impact <world_id> --json` to see every transitive consumer World, child World, and `DONE` task that will invalidate.
5. **Re-Verify Stale Work Automatically:** After updating a Seam or Law and re-locking (`wld lock <wid>`), `wld frontier` automatically moves affected previously-`DONE` tasks into **`STALE_NEEDS_REVERIFY`** with exact drift reasons (`UPSTREAM_SEAM_DRIFT`, `LAW_CHANGED`, `SEAM_CHANGED`, `SRC_CHANGED`). Reopen cleanly via `wld task reopen <tid> --reason "..."`.
6. **Prune Dead Subsystems Safely:** `wld world remove <wid>` checks dependents first and refuses if any consumer World still depends on it.
