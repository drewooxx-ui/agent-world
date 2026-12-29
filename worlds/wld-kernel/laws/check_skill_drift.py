import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".agents/skills/world/scripts"))
from wld.drift import run_drift_check

res = run_drift_check(ROOT)
assert res["ok"], f"KRN-03 DRIFT FAILED: {res['issues']}"
print(f"KRN-03 PASS: {res['live_verbs_count']} CLI verbs and {res['live_error_codes_count']} diagnostic codes in sync with docs.")
