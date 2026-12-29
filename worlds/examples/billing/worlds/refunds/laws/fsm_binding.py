"""Live Bisimulation Binding: replays every BFS FSM transition directly against real src/refunds.py."""
from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger
from src.refunds import process_refund


class RefundSUT:
    def __init__(self, initial_state: dict):
        self.net_paid = int(initial_state["net_paid"])
        self.gw = FakeRefundGateway()
        self.ledger = InMemoryRefundLedger()
        self.last_status = "IDLE"
        self.last_key = None

    def apply(self, action_name: str):
        if action_name == "settle_40_key1":
            self.last_key = "k-1"
            res = process_refund({"order_id": "ord-1", "idempotency_key": "k-1", "amount_cents": 40, "net_paid_cents": self.net_paid}, self.gw, self.ledger)
            self.last_status = res["state"]
        elif action_name == "settle_40_key2":
            self.last_key = "k-2"
            res = process_refund({"order_id": "ord-1", "idempotency_key": "k-2", "amount_cents": 40, "net_paid_cents": self.net_paid}, self.gw, self.ledger)
            self.last_status = res["state"]
        elif action_name == "replay_key1":
            res = process_refund({"order_id": "ord-1", "idempotency_key": "k-1", "amount_cents": 40, "net_paid_cents": self.net_paid}, self.gw, self.ledger)
            self.last_status = res["state"]
        elif action_name == "attempt_over_refund_50":
            res = process_refund({"order_id": "ord-1", "idempotency_key": "k-over", "amount_cents": 50, "net_paid_cents": self.net_paid}, self.gw, self.ledger)
            self.last_status = res["state"]
        elif action_name == "attempt_negative_refund":
            res = process_refund({"order_id": "ord-1", "idempotency_key": "k-neg", "amount_cents": -10, "net_paid_cents": self.net_paid}, self.gw, self.ledger)
            self.last_status = res["state"]

    def observe(self) -> dict:
        return {
            "status": self.last_status,
            "net_paid": self.net_paid,
            "refunded": self.ledger.total_refunded("ord-1"),
            "gateway_calls": len(self.gw.calls),
            "k1_used": self.ledger.get_by_key("k-1") is not None,
            "k2_used": self.ledger.get_by_key("k-2") is not None,
        }


def create_sut(initial_state: dict):
    return RefundSUT(initial_state)
