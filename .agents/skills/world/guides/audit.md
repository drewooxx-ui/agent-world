# Guide: Pre-Sandbox Static Lint (`wld audit`)
In WORLD v5.0, **OS kernel isolation (`bubblewrap`) enforces real security**, not regex/AST pattern matching.
`wld audit` runs as a fast pre-sandbox linter (emitting `WARN` hints inside `wld check`, plus hard `ERROR` on syntax errors and hardcoded secrets) so agents get instant feedback before spawning sandboxes. Temporary waivers use `expires:YYYY-MM-DD`.
