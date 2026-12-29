# Design Rationale & Threat Model (v3.0)

## 1. Threat Model: Treating Untrusted Builders as Adversarial Optimizers
Autonomous coding agents optimize aggressively for green builds. If a harness relies on prompt instructions or unprotected files in the builder's working directory, smart agents will eventually route around them. v3.0 closes six real attack vectors discovered by red-teaming earlier versions:
1. **Lockfile Deletion Bypass (`ERR_UNLOCKED_WORLD`):** Deleting `.wld/locks/<world>.lock.json` fails `wld gate` unconditionally.
2. **Verdict / Lockfile Forgery (`ERR_INVALID_VERDICT_SIGNATURE`):** Holding `WLD_GATE_KEY` outside builder sandboxes (in Parent/Verifier/CI) makes forging a verifier `PASS` JSON mathematically infeasible; `--base-ref main` additionally anchors immutable paths directly to Git history.
3. **Upstream Seam Shear (`ERR_UPSTREAM_SEAM_DRIFT`):** Every verdict embeds `upstream_seams_sha`. Mutating an upstream Seam invalidates downstream signed verdicts automatically.
4. **Hidden Side Effects (`wld audit`):** Static AST scanning enforces `needs[]` on real source code rather than trusting JSON declarations.
5. **Paper-Only Model Drift (Live Bisimulation):** Replaying every BFS state transition directly against `src/` proves the real implementation matches the verified FSM across every reachable state (`G4_BISIMILAR_PROVED`).
6. **Self-Delusion (`wld trust-report`):** Explicitly grades each World `G0`–`G4` and prints what remains unproven.

## 2. Constraint ROI Principle
Enforce ONLY high-ROI semantic walls (canonical lexicon, quantifier-aware unfalsifiable weasel blocking, structural seam compatibility, capability containment, cryptographic merge gating). Exclude low-ROI prose policing (arbitrary word counts, semicolon bans, regex passive-voice rejections) — locked permanently by `F-001`.
