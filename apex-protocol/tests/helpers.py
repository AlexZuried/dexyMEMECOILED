"""Shared test helpers."""

from core.intent.intent import ActionType, KeyPair, create_signed_intent

PAIR = ("ETH", "USDC")
FAR_FUTURE = 4_000_000_000  # fixed, so test runs are reproducible


def key(label: str) -> KeyPair:
    return KeyPair.from_label(label)


def buy(kp: KeyPair, nonce: int, qty: int, quote_budget: int, *, stake: int = 500,
        deadline: int = FAR_FUTURE, pair: tuple = PAIR):
    """Limit buy: receive ``qty`` base, spending at most ``quote_budget`` quote."""
    return create_signed_intent(
        kp, intent_id=nonce, action=ActionType.BUY, asset_pair=pair,
        amount_in=quote_budget, min_amount_out=qty, deadline=deadline, stake_deposit=stake)


def sell(kp: KeyPair, nonce: int, qty: int, quote_floor: int, *, stake: int = 500,
         deadline: int = FAR_FUTURE, pair: tuple = PAIR):
    """Limit sell: give ``qty`` base, receiving at least ``quote_floor`` quote."""
    return create_signed_intent(
        kp, intent_id=nonce, action=ActionType.SELL, asset_pair=pair,
        amount_in=qty, min_amount_out=quote_floor, deadline=deadline, stake_deposit=stake)


def net_by_asset(balance_changes) -> dict:
    totals = {}
    for assets in balance_changes.values():
        for asset, delta in assets.items():
            totals[asset] = totals.get(asset, 0) + delta
    return totals
