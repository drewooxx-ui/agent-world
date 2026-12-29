# Guide: Self-Hosting Continuous Evolution
1. Capture real bugs with failing reproducers: `wld fault add <world> --id F-XXX --script-file repro.py --verify-fails-on buggy_src/`.
2. Measure law strength empirically: `wld mutate <world>`.
3. Mine spec gaps from passing bakeoff candidates: `wld mine run` -> `wld mine resolve`.
4. Track cost-per-verified-pass (`wld distill`) and archive raw traces (`wld trace record`).
5. Gate all meta-system edits through `wld evolve check` and `wld ratchet --base-ref main`.
