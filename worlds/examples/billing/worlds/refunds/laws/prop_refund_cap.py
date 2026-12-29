import argparse, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger
from src.refunds import process_refund


def run_sequence(net_paid: int, ops: list):
    gw, ledger = FakeRefundGateway(), InMemoryRefundLedger()
    for i, (amt, key) in enumerate(ops):
        prior = ledger.get_by_key(key)
        before_total = ledger.total_refunded("ord-1")
        res = process_refund({"order_id": "ord-1", "idempotency_key": key, "amount_cents": amt, "net_paid_cents": net_paid}, gw, ledger)
        after_total = ledger.total_refunded("ord-1")
        if after_total > net_paid:
            return False, f"Over-refund at step {i}"
        expected_rem = max(0, net_paid - after_total)
        if res.get("remaining_cents") != expected_rem:
            return False, f"Wrong remaining_cents at step {i}: got {res.get('remaining_cents')}, expected {expected_rem}"
        if prior is None and amt <= 0:
            if res["state"] != "REJECTED" or res["settled_cents"] != 0:
                return False, f"Non-positive amount {amt} not cleanly rejected: {res}"
        elif prior is None and before_total + amt > net_paid:
            if res["state"] != "REJECTED" or res["settled_cents"] != 0:
                return False, f"Over-refund {amt} not cleanly rejected: {res}"
        elif prior is None:
            if res["state"] != "SETTLED" or res["settled_cents"] != amt or after_total != before_total + amt:
                return False, f"Valid refund {amt} failed to settle cleanly: {res}"
        elif res["state"] == "SETTLED":
            return False, f"Duplicate settle on existing key {key}"
    if sum(c[2] for c in gw.calls) != ledger.total_refunded("ord-1"):
        return False, "Gateway/ledger drift"
    return True, "OK"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=1000)
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()
    rng = random.Random(args.seed)
    # Explicit boundary checks (0-amount, exact net_paid full refund, over-by-1, negative)
    fixed_cases = [
        (100, [(0, "k-zero"), (-1, "k-neg"), (1, "k-one"), (99, "k-rest"), (1, "k-over"), (1, "k-one")]),
        (0, [(0, "k0"), (1, "k1")]),
    ]
    for idx, (np_val, ops) in enumerate(fixed_cases):
        ok, err = run_sequence(np_val, ops)
        if not ok:
            print(f"FAIL fixed={idx} err={err}")
            sys.exit(1)
    for idx in range(args.cases):
        net_paid = rng.randint(0, 50000)
        ops = [(rng.randint(-500, 30000), f"k-{rng.randint(0, 8)}") for _ in range(rng.randint(1, 20))]
        ok, err = run_sequence(net_paid, ops)
        if not ok:
            print(f"FAIL case={idx} err={err}")
            sys.exit(1)
    print(f"REF-01 PASS: {args.cases} randomized sequences verified.")


if __name__ == "__main__":
    main()
