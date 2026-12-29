# Guide: Disagreement Mining (`wld mine`)
Turn scarce human attention directly into permanent specification:
1. Run 2+ competing implementations (`wld bakeoff` / `race_ok`) that **both pass all current laws**.
2. Run `wld mine run <world_id> --candidates dirA dirB` to execute them on a shared deterministic input corpus (`seams/mine_probe.py`) inside the OS sandbox.
3. Every input where passing candidates return **different outputs** exposes exact **spec silence** (`"Input X -> A returned 10, B returned REJECTED: which is right?"`).
4. Compile the human's answer into a permanent law in one command:
   `wld mine resolve <world_id> --id SPEC-001 --input-json '...' --expected-json '...'`
