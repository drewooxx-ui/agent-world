# Guide: Static Capability Containment (`wld audit`)
`needs[]` is mechanically enforced by AST inspection of `src/`:
- Network imports (`urllib`, `http`, `socket`, `requests`, ...) require `http:/net:/gateway:` in `needs[]`.
- Process/FFI imports (`subprocess`, `ctypes`, `os.system`) require `exec:/proc:` and are strictly banned in `tainted_input: true` Worlds.
- File writes (`open(..., 'w')`, `.write_text()`, `shutil.rmtree`) require `fs:write` / `fs:readwrite` and are banned in tainted Worlds.
- Ambient wall-clock (`time.time`, `datetime.now`) requires `clock:` in Zone A.
- Hardcoded secrets fail immediately (`ERR_HARDCODED_SECRET`).
Explicit audited overrides require `# wld:allow <CODE>` (reviewed by `world-breaker`, banned in tainted exec/write).