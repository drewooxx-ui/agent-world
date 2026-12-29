# Guide: Executable Laws, Model-Based Testing & Mutation Score
Every law declares an executable target (`cmd:`, `property_test:`, `model_check:`, or `fault:`) executed inside the `bwrap` OS sandbox.
- `wld modelcheck <fsm.json>` explores every reachable state, replays enabled transitions against live `src/`, AND probes disabled/forbidden transitions (`rejects_forbidden`).
- `wld mutate <world_id>` grades real law strength empirically (`% mutants killed`).
- `wld trust-report --with-mutation` reports empirical evidence and explicit blind spots.
