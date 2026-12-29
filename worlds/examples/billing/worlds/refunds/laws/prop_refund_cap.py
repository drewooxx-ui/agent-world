import argparse, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger
from src.refunds import process_refund

def run_sequence(net_paid: int, ops: list):
    gw, ledger = FakeRefundGateway(), InMemoryRefundLedger()
    for i, (amt, key) in enumerate(ops):
        res = process_refund({"order_id": "ord-1", "idempotency_key": key, "amount_cents": amt, "net_paid_cents": net_paid}, gw, ledger)
        if ledger.total_refunded("ord-1") > net_paid:
            return False, f"Over-refund at step {i}"
        if res["state"] == "SETTLED" and amt <= 0:
            return False, f"Non-positive settle {amt}"
    if sum(c[2] for c in gw.calls) != ledger.total_refunded("ord-1"):
        return False, "Gateway/ledger drift"
    return True, "OK"

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=1000)
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()
    rng = random.Random(args.seed)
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
