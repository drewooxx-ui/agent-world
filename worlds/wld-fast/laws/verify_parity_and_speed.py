"""Compiles Rust wld-fast (if rustc present), proves byte-for-byte SHA-256 parity
with Python wld/core.py, and benchmarks native Rust vs Python BFS state exploration."""
import collections
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

WORLD_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = WORLD_DIR.parent.parent
sys.path.insert(0, str(REPO_ROOT / ".agents/skills/world/scripts"))
from wld.core import hash_path_tree

rustc = shutil.which("rustc")
if not rustc:
    print("FST-01 SKIP: rustc not installed in this environment (Python fallback active).")
    sys.exit(0)

bin_dir = WORLD_DIR / "bin"
bin_dir.mkdir(exist_ok=True)
bin_path = bin_dir / "wld-fast"
src_path = WORLD_DIR / "src" / "main.rs"

if (not bin_path.exists()) or bin_path.stat().st_mtime < src_path.stat().st_mtime:
    c = subprocess.run([rustc, "-O", str(src_path), "-o", str(bin_path)], capture_output=True, text=True)
    assert c.returncode == 0, f"rustc compile failed: {c.stderr}"

# 1. Exact SHA-256 parity proof against Python hash_path_tree
target = REPO_ROOT / ".agents/skills/world/scripts/wld"
t0 = time.perf_counter()
py_digest = hash_path_tree([target], REPO_ROOT)
py_hash_ms = (time.perf_counter() - t0) * 1000

p = subprocess.run([str(bin_path), "hash-tree", str(target), str(REPO_ROOT)], capture_output=True, text=True)
assert p.returncode == 0, p.stderr
rs_hash = json.loads(p.stdout)
assert rs_hash["sha256"] == py_digest, f"SHA-256 mismatch! Rust={rs_hash['sha256']} Python={py_digest}"

# 2. Head-to-head BFS state-space benchmark (101x101 = 10,201 states, 40,804 transitions)
t1 = time.perf_counter()
vis = {(0, 0)}
q = collections.deque([(0, 0)])
trans = 0
while q:
    a, b = q.popleft()
    for na, nb in ((min(a + 1, 100), b), (a, min(b + 1, 100)), (max(a - 1, 0), b), (a, max(b - 1, 0))):
        trans += 1
        if (na, nb) not in vis:
            vis.add((na, nb))
            q.append((na, nb))
py_bfs_ms = (time.perf_counter() - t1) * 1000

p2 = subprocess.run([str(bin_path), "bfs-bench", "100"], capture_output=True, text=True)
assert p2.returncode == 0, p2.stderr
rs_bfs = json.loads(p2.stdout)
assert rs_bfs["states"] == len(vis) and rs_bfs["transitions"] == trans
speedup = py_bfs_ms / max(rs_bfs["duration_ms"], 0.001)
print(
    f"FST-01 PASS: SHA-256 byte-exact parity ({py_digest[:12]}...) | "
    f"10,201-state BFS: Python={py_bfs_ms:.2f}ms vs Rust={rs_bfs['duration_ms']:.2f}ms ({speedup:.1f}x speedup)"
)
