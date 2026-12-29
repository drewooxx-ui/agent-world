# Guide: Day-0 Genesis (Empty Repo -> Running Swarm)

When invoked in an empty repository with a human braindump, NEVER run a slow multi-turn bureaucracy and NEVER jump straight into writing `src/`. Compile top-down in **one turn**:

1. **Parse the Braindump Directly into WORLD Primitives:**
   - Overall goal -> root `gravity.outcome`
   - "Without sacrificing X" -> root `gravity.anti_vision` + measurable Law (or `human_taste_gate` if subjective taste)
   - Multi-platform starting with Platform X -> platform-neutral Core Seam + Wave-1 Platform X Adapter World
   - Settled stack choices -> **Zone A** (`zone-a-stateful`) foundation (zero wasted debate)
   - "Test alternatives using Strategy Z" -> **Zone B `SPIKE` (`concurrency: race_ok`)** + frozen benchmark Seam for `wld bakeoff`
   - Available resources/tools -> explicit `needs[]` capabilities + budgets
2. **Present ONE Tight Genesis Blueprint (Turn 1):**
   - Outcome + falsifiable anti-vision walls
   - Fractal World map (Zone A / Zone B / Tainted)
   - Wave 1 split: what starts immediately (`BUILD` + parallel `SPIKE` bake-offs) vs. what stays `BLOCKED` on Spikes
   - 5–10 starter canonical terms + forbidden synonyms
   - Max 2–3 sharp blind-spot questions (ONLY decisions that change topology or Laws)
3. **Materialize & Launch on Approval (Turn 2):**
   - `wld init --dir . --name <project> --outcome "..."`
   - `wld lexicon add ...` for domain terms
   - `wld world add ...` for each Wave-1 subsystem
   - Write frozen `seams/*.schema.json` + initial `laws/`
   - `wld task add ...` (`BUILD`, `SPIKE` `race_ok`, and downstream `BLOCKED`)
   - `wld derive && wld check && wld lock <world>` -> initial commit -> fan out Wave-1 workers inside each World `cwd`.
