# Guide: Fractal Worlds, Early-Cutoff Seams & Atomic Leases
- **Worlds:** Recursive directories (`world.json`, derived `AGENTS.md`, `seams/`, `laws/`, `src/`) in Zone A (audited core) or Zone B (disposable engines).
- **Early-Cutoff Seams:** `interface_hash` strips doc-only comments (`title`, `description`) and `children[]` so editing docs or adding sibling Worlds never triggers downstream invalidation storms.
- **Atomic Multi-Agent Leases (`wld lease`):** Backed by `git update-ref <ref> <new> <old>` compare-and-swap (zero race winners across 100+ parallel worktrees; `fcntl.flock` fallback outside Git).
- **CLAUDE.md Bridge:** `wld derive` auto-injects `@AGENTS.md` into any existing `CLAUDE.md` so derived orientation never silently drops.
