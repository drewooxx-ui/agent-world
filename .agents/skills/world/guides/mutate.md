# Guide: Empirical AST Mutation Testing (`wld mutate`)
Coverage and green unit tests can lie (a vacuous `print("PASS")` passes every test).
Run `wld mutate <world_id>` to plant real single-point AST bugs into `src/` (comparison flips, boolean flips, negated `if` guards, arithmetic swaps, integer perturbations) and measure **`% mutants killed`** inside the OS sandbox.
- Vacuous laws score **0.0%** automatically.
- `wld fault add` refuses vacuous stubs and supports `--verify-fails-on <buggy_src_dir>` to prove a new fault law actually catches the bug before registering.
