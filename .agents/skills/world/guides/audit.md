# Guide: Polyglot Static Capability Containment & Expiring Waivers (`wld audit`)
`needs[]` is mechanically enforced across **Python (full AST), TypeScript/JS, Rust, and Shell**:
- Network APIs (`urllib`, `fetch`, `reqwest`, `curl`) require `http:/net:/gateway:` in `needs[]`.
- Process/exec APIs (`subprocess`, `child_process`, `std::process::Command`, `eval`) require `exec:/proc:` and are strictly banned in `tainted_input: true` Worlds.
- Filesystem writes require `fs:write` / `fs:readwrite` and are banned in tainted Worlds.
- Rust `unsafe` requires `unsafe:/ffi:` (`ERR_UNDECLARED_UNSAFE_RUST`).
- Ambient wall-clock (`time.time`, `datetime.now`) requires `clock:` in Zone A.
- Hardcoded secrets fail unconditionally with zero waivers (`ERR_HARDCODED_SECRET`).
- **Expiring Waivers:** Temporary escapes MUST include `# wld:allow <CODE> expires:YYYY-MM-DD` (or `// wld:allow ...`). Waivers without expiry (`ERR_WAIVER_NO_EXPIRY`) or past date (`ERR_WAIVER_EXPIRED`) fail automatically.
