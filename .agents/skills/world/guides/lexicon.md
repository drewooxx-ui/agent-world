# Guide: Scoped Domain Vocabulary (`lexicon.json`)
`lexicon.json` defines canonical domain terms and non-canonical synonyms.
- Each World hashes ONLY its own `lexicon_refs[]` — adding a new term to root `lexicon.json` never invalidates unrelated Worlds.
- Synonym & vague-word checks emit `WARN` lint by default (enable hard errors with `wld check --strict-lexicon`). Quantified thresholds (`fast (<= 16 ms)`) pass cleanly.
