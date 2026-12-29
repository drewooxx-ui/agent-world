"""Deterministic Disagreement Mining probe for `billing.refunds`.
Runs `src/refunds.py::process_refund` over a deterministic corpus of edge-case
inputs (or one `--single-input` JSON) and prints canonical JSON results."""
import argparse
import json
import random
import sys
from pathlib import Path

WORLD_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORLD_DIR))
from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger
from src.refunds import process_refund


def eval_case(case: dict) -> dict:
    gw = FakeRefundGateway()
    ledger = InMemoryRefundLedger()
    last = None
    for op in case["ops"]:
        last = process_refund(
            {
                "order_id": "ord-1",
                "idempotency_key": op["key"],
                "amount_cents": op["amount_cents"],
                "net_paid_cents": case["net_paid_cents"],
            },
            gw,
            ledger,
        )
    return {
        "last_state": last["state"] if last else "NONE",
        "last_settled_cents": last["settled_cents"] if last else 0,
        "last_remaining_cents": last["remaining_cents"] if last else case["net_paid_cents"],
        "total_refunded": ledger.total_refunded("ord-1"),
        "gateway_calls": len(gw.calls),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=50)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--single-input", default=None)
    args = p.parse_args()

    if args.single_input:
        print(json.dumps(eval_case(json.loads(args.single_input)), sort_keys=True))
        return

    rng = random.Random(args.seed)
    records = []
    fixed = [
        {"net_paid_cents": 100, "ops": [{"key": "k1", "amount_cents": 40}, {"key": "k1", "amount_cents": 60}]},
        {"net_paid_cents": 100, "ops": [{"key": "k1", "amount_cents": 100}, {"key": "k2", "amount_cents": 1}]},
        {"net_paid_cents": 0, "ops": [{"key": "k1", "amount_cents": 1}]},
    ]
    for case in fixed:
        records.append({"input": case, "output": eval_case(case)})
    for _ in range(max(0, args.cases - len(fixed))):
        net_paid = rng.choice([0, 50, 100, 500])
        n = rng.randint(1, 5)
        ops = [{"key": f"k{rng.randint(1, 3)}", "amount_cents": rng.choice([-10, 0, 25, 50, 100, 150])} for _ in range(n)]
        case = {"net_paid_cents": net_paid, "ops": ops}
        records.append({"input": case, "output": eval_case(case)})

    print(json.dumps(records))


if __name__ == "__main__":
    main()
