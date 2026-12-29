import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.engine import FrameEngine

eng = FrameEngine()
payload = b"frame-data-v1" * 1024
assert eng.prepare_frame("clip-1", payload)["cache_hit"] is False
t0 = time.perf_counter()
r2 = eng.prepare_frame("clip-1", payload)
ms = (time.perf_counter() - t0) * 1000
assert r2["cache_hit"] is True and ms <= 16.0
assert eng.prepare_frame("clip-1", b"frame-data-v2" * 1024)["cache_hit"] is False
print(f"MED-01 PASS: cached RenderFrame prepared in {ms:.4f}ms.")
