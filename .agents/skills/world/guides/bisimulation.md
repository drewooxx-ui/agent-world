# Guide: Live Model-Implementation Bisimulation (`wld modelcheck`)
Abstract finite-state models only prove paper diagrams. To reach **Grade G4 (`G4_BISIMILAR_PROVED`)**:
1. Add `"binding": {"module": "laws/fsm_binding.py", "factory": "create_sut", "observe_keys": [...]}` to your `.fsm.json`.
2. Implement `create_sut(initial_state)` returning an object with `.apply(action_name)` (driving your real `src/` functions!) and `.observe()` (returning live state dict).
3. `wld modelcheck` replays EVERY reachable BFS path directly against your real `src/` code and fails loudly with `IMPLEMENTATION_DIVERGENCE` + shortest counterexample trace if code and model ever disagree.