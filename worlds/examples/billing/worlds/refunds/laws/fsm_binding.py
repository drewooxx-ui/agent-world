"""Model-based test binding with forbidden-action probing for `billing.refunds`."""
from seams.fake_gateway import FakeRefundGateway, InMemoryRefundLedger
from src.refunds import process_refund


class RefundSUT:
    def __init__(self, initial_state: dict):
        self.net_paid = int(initial_state["net_paid"])
        self.gw = FakeRefundGateway()
        self.ledger = InMemoryRefundLedger()
        self.last_status = "IDLE"

    def _call(self, key: str, amount: int) -> dict:
        return process_refund(
            {"order_id": "ord-1", "idempotency_key": key, "amount_cents": amount, "net_paid_cents": self.net_paid},
            self.gw,
            self.ledger,
        )

    def apply(self, action_name: str):
        if action_name == "settle_40_key1":
            self.last_status = self._call("k-1", 40)["state"]
        elif action_name == "settle_40_key2":
            self.last_status = self._call("k-2", 40)["state"]
        elif action_name == "replay_key1":
            self.last_status = self._call("k-1", 40)["state"]
        elif action_name == "attempt_over_refund_50":
            self.last_status = self._call("k-over", 50)["state"]
        elif action_name == "attempt_negative_refund":
            self.last_status = self._call("k-neg", -10)["state"]

    def rejects_forbidden(self, disabled_action: str) -> bool:
        """Probe disabled transitions to verify real code rejects what the model forbids."""
        before_calls = len(self.gw.calls)
        before_total = self.ledger.total_refunded("ord-1")
        if disabled_action == "settle_40_key1" and self.ledger.get_by_key("k-1") is not None:
            res = self._call("k-1", 40)
            return res["state"] != "SETTLED" and len(self.gw.calls) == before_calls and self.ledger.total_refunded("ord-1") == before_total
        if disabled_action == "settle_40_key2" and self.ledger.get_by_key("k-2") is not None:
            res = self._call("k-2", 40)
            return res["state"] != "SETTLED" and len(self.gw.calls) == before_calls and self.ledger.total_refunded("ord-1") == before_total
        return True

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
