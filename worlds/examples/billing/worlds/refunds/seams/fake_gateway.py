class FakeRefundGateway:
    def __init__(self):
        self.calls = []
    def settle(self, order_id: str, idempotency_key: str, amount_cents: int) -> bool:
        self.calls.append((order_id, idempotency_key, amount_cents))
        return True

class InMemoryRefundLedger:
    def __init__(self):
        self._by_order = {}
        self._by_key = {}
    def total_refunded(self, order_id: str) -> int:
        return sum(self._by_order.get(order_id, []))
    def get_by_key(self, idempotency_key: str):
        return self._by_key.get(idempotency_key)
    def append(self, order_id: str, idempotency_key: str, amount_cents: int, result: dict):
        self._by_order.setdefault(order_id, []).append(amount_cents)
        self._by_key[idempotency_key] = result
