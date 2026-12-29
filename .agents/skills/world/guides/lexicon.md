# Guide: High-ROI Semantic Precision & Lexicon
Register 1 (`laws.invariants[].statement`, `tasks[].objective`) blocks ONLY high-ROI swarm failure modes:
1. `ERR_LEXICON_SYNONYM`: Never use a `forbidden_synonym`; use the canonical term from `lexicon.json`.
2. `ERR_UNFALSIFIABLE_WEASEL`: Replace vague modifiers (`smoothly`, `properly`, `robust`, bare `fast`) with measurable bounds or attach `human_taste_gate`. Quantified terms (`fast (<= 16 ms)`) pass automatically.
Zero word-count caps, zero semicolon bans, zero passive-voice false positives.