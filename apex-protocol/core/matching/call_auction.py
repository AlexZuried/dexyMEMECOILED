"""
APEX Protocol - Uniform-price call auction (single asset pair)

Given a set of limit orders for one pair, find the single price that maximizes
executed volume and allocate fills. Everything is exact integer / ``Fraction``
arithmetic and independent of the order in which orders are supplied, so every
node (and every watcher) derives byte-identical results.

Algorithm
---------
1. Candidate prices are the distinct limit prices of all orders. Demand and supply
   are step functions that only change at those prices, so the maximum executable
   volume ``min(demand(p), supply(p))`` is attained at a candidate price.
2. All candidates attaining the maximum form a contiguous interval; the clearing
   price is its exact midpoint (deterministic, and fair to both sides).
3. The short side fills completely. The long side is rationed by *price priority*
   (better limit first) and then by the orders' deterministic priority key.

Rounding (per order, so amounts stay integral):
* a buyer pays ``min(ceil(P * q), floor(limit * q))`` - never more than the limit;
* a seller receives ``max(floor(P * q), ceil(limit * q))`` - never less than the limit.
Any difference between what buyers pay and sellers receive ("dust", at most one
quote unit per fill, of either sign) is absorbed by the settling solver.
"""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import Dict, List, Optional, Sequence, Tuple


class Side(Enum):
    BUY = "BUY"
    SELL = "SELL"


@dataclass(frozen=True)
class Order:
    """A normalized limit order. ``quantity`` is in base units."""
    key: str  # unique identifier (the intent hash)
    side: Side
    quantity: int
    limit: Fraction  # quote per base; max price for buys, min price for sells
    priority: tuple  # deterministic tie-break, lower sorts first


@dataclass(frozen=True)
class Fill:
    """Result of clearing one order."""
    key: str
    side: Side
    base_amount: int
    quote_amount: int


@dataclass(frozen=True)
class PairClearing:
    """Outcome of clearing a single pair."""
    price: Optional[Fraction]  # None if nothing trades
    volume: int  # base units traded
    fills: Tuple[Fill, ...]


NO_TRADE = PairClearing(price=None, volume=0, fills=())


def quote_for_buyer(price: Fraction, limit: Fraction, base_amount: int) -> int:
    """Quote a buyer pays for ``base_amount`` at ``price`` (never above their limit)."""
    ceil_at_price = -((-price.numerator * base_amount) // price.denominator)
    floor_at_limit = (limit.numerator * base_amount) // limit.denominator
    return min(ceil_at_price, floor_at_limit)


def quote_for_seller(price: Fraction, limit: Fraction, base_amount: int) -> int:
    """Quote a seller receives for ``base_amount`` at ``price`` (never below their limit)."""
    floor_at_price = (price.numerator * base_amount) // price.denominator
    ceil_at_limit = -((-limit.numerator * base_amount) // limit.denominator)
    return max(floor_at_price, ceil_at_limit)


def _volume_at(price: Fraction, buy_limits: List[Fraction], buy_suffix: List[int],
               sell_limits: List[Fraction], sell_prefix: List[int]) -> Tuple[int, int]:
    """(demand, supply) at ``price``: buys with limit >= price, sells with limit <= price."""
    demand = buy_suffix[bisect_left(buy_limits, price)]
    supply = sell_prefix[bisect_right(sell_limits, price)]
    return demand, supply


def clear_pair(orders: Sequence[Order]) -> PairClearing:
    """Clear one pair's orders at a single uniform price."""
    buys = sorted((o for o in orders if o.side == Side.BUY), key=lambda o: o.limit)
    sells = sorted((o for o in orders if o.side == Side.SELL), key=lambda o: o.limit)
    if not buys or not sells or buys[-1].limit < sells[0].limit:
        return NO_TRADE

    buy_limits = [o.limit for o in buys]
    sell_limits = [o.limit for o in sells]
    # buy_suffix[i] = total qty of buys[i:], sell_prefix[i] = total qty of sells[:i]
    buy_suffix = [0] * (len(buys) + 1)
    for i in range(len(buys) - 1, -1, -1):
        buy_suffix[i] = buy_suffix[i + 1] + buys[i].quantity
    sell_prefix = [0]
    for o in sells:
        sell_prefix.append(sell_prefix[-1] + o.quantity)

    candidates = sorted(set(buy_limits) | set(sell_limits))
    best_volume = 0
    best_prices: List[Fraction] = []
    for p in candidates:
        demand, supply = _volume_at(p, buy_limits, buy_suffix, sell_limits, sell_prefix)
        volume = min(demand, supply)
        if volume > best_volume:
            best_volume, best_prices = volume, [p]
        elif volume == best_volume and volume > 0:
            best_prices.append(p)
    if best_volume == 0:
        return NO_TRADE

    price = (best_prices[0] + best_prices[-1]) / 2
    demand, supply = _volume_at(price, buy_limits, buy_suffix, sell_limits, sell_prefix)
    if min(demand, supply) != best_volume:  # defensive; the interval argument guarantees equality
        price = best_prices[0]

    fills: List[Fill] = []
    eligible_buys = sorted((o for o in buys if o.limit >= price),
                           key=lambda o: (-o.limit, o.priority))
    eligible_sells = sorted((o for o in sells if o.limit <= price),
                            key=lambda o: (o.limit, o.priority))

    remaining = best_volume
    for o in eligible_buys:
        if remaining == 0:
            break
        qty = min(o.quantity, remaining)
        remaining -= qty
        fills.append(Fill(o.key, Side.BUY, qty, quote_for_buyer(price, o.limit, qty)))

    remaining = best_volume
    for o in eligible_sells:
        if remaining == 0:
            break
        qty = min(o.quantity, remaining)
        remaining -= qty
        fills.append(Fill(o.key, Side.SELL, qty, quote_for_seller(price, o.limit, qty)))

    return PairClearing(price=price, volume=best_volume, fills=tuple(fills))
