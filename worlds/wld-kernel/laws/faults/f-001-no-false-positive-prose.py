import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / ".agents/skills/world/scripts"))
from wld.core import load_json
from wld.linter import lint_semantic_precision

lex = load_json(ROOT / "lexicon.json")
statement = (
    "When duplicate idempotency keys are received by the gateway during a partial outage; "
    "SettlementState is preserved as IDEMPOTENT_REPLAY and fast recovery completes in <= 50 ms "
    "without mutating RefundLedger or exceeding NetPaidAmount."
)
assert lint_semantic_precision(statement, "fault:F-001", lex) == []
print("F-001 PASS: zero false positives on long/passive/quantified invariants.")
