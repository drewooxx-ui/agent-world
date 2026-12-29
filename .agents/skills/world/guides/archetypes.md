# Guide: Metaprogramming with World Archetypes (`wld derive`)
Declare `"archetypes": ["zone-a-stateful"]` in `world.json` and run `wld derive`.
Compiles deterministic, budget-safe `AGENTS.md` files (preserving `<!-- CUSTOM_NOTES_START --> ... <!-- CUSTOM_NOTES_END -->`), enforces zone/taint/law classes, and locks archetype hashes under `wld lock`.