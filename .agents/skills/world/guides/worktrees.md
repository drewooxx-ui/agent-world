# Guide: Parallel Worktrees & Multi-Terminal Swarms
1. Launch worker terminals with `cwd` inside the target World folder so nested `AGENTS.md` stacks upward automatically.
2. Hold `WLD_GATE_KEY` ONLY in parent/verifier/CI environments — never expose it inside untrusted builder sandboxes.
3. Pass `--base-ref main` to `wld gate` in Git worktree workflows for Git-object-anchored immutability.
4. Vertical messaging (Parent <-> Child) is live; horizontal sibling API changes are forbidden (escalate to Parent to update frozen `seams/`).