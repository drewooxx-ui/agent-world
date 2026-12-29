def process_refund(request: dict, gateway, ledger) -> dict:
    order_id = request["order_id"]
    idem_key = request["idempotency_key"]
    amount = request["amount_cents"]
    net_paid = request["net_paid_cents"]

    prior = ledger.get_by_key(idem_key)
    if prior is not None:
        return {"state": "IDEMPOTENT_REPLAY", "settled_cents": prior["settled_cents"], "remaining_cents": max(0, net_paid - ledger.total_refunded(order_id))}

    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        return {"state": "REJECTED", "settled_cents": 0, "remaining_cents": max(0, net_paid - ledger.total_refunded(order_id)), "error": "ERR_NON_POSITIVE_AMOUNT"}

    already = ledger.total_refunded(order_id)
    if already + amount > net_paid:
        return {"state": "REJECTED", "settled_cents": 0, "remaining_cents": max(0, net_paid - already), "error": "ERR_OVER_REFUND"}

    gateway.settle(order_id, idem_key, amount)
    res = {"state": "SETTLED", "settled_cents": amount, "remaining_cents": net_paid - (already + amount)}
    ledger.append(order_id, idem_key, amount, res)
    return res
