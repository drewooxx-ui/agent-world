# Guide: Executable Laws & Proof Grades (G0–G4)
Every law declares an executable enforcement target: `cmd:`, `property_test:`, `model_check:`, or `fault:`.
Run `wld trust-report` to see each World's honest Proof Grade:
- `G0_UNVERIFIED / G0_FAILED`
- `G1_PLUMBING_ONLY`
- `G2_BEHAVIORAL_AUDITED` (semantic/property laws + clean AST audit)
- `G3_ABSTRACT_MODEL_PROVED` (FSM proved, NOT yet bound to real `src/`)
- `G4_BISIMILAR_PROVED` (FSM bound to live `src/` + clean AST audit)