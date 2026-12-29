# Guide: Self-Hosting Continuous Evolution & Bake-Offs
- Capture bugs permanently: `wld fault add <world_id> --id F-XXX --statement "<invariant>"`.
- Archive harness traces cleanly: `wld trace record <task_id> --component <7-way> --outcome FAIL --summary "..."`.
- Run competitive implementation bake-offs: `wld bakeoff <world_id> --candidates dirA dirB dirC`.
- Track cost-per-verified-pass: `wld distill`.
- Gate meta-system edits: `wld evolve check`.