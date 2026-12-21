"""Property tests for the call auction and batch clearing (seeded, so fully reproducible)."""

import random
import unittest
from fractions import Fraction

from core.batch.auction import GENESIS_STATE_ROOT, Batch, clear_batch
from core.batch.settlement import (
    balance_changes_from_executions,
    trader_surplus,
    validate_commitments,
)
from core.intent.intent import ActionType
from core.matching.call_auction import Order, Side, clear_pair
from tests.helpers import buy, key, net_by_asset, sell


def _order(i, side, qty, limit):
    return Order(key=f"o{i}", side=side, quantity=qty, limit=Fraction(limit), priority=(i,))


def _random_orders(rng, with_sub_unit_prices=False):
    orders = []
    for i in range(rng.randint(2, 14)):
        side = rng.choice([Side.BUY, Side.SELL])
        denominator = rng.randint(1, 4) if not with_sub_unit_prices else rng.randint(2, 9)
        orders.append(_order(i, side, rng.randint(1, 60),
                             Fraction(rng.randint(80, 120), denominator)))
    return orders


def _brute_force_max_volume(orders):
    """Independent O(n^2) reference for the maximum executable volume."""
    best = 0
    for p in {o.limit for o in orders}:
        demand = sum(o.quantity for o in orders if o.side == Side.BUY and o.limit >= p)
        supply = sum(o.quantity for o in orders if o.side == Side.SELL and o.limit <= p)
        best = max(best, min(demand, supply))
    return best


class TestCallAuction(unittest.TestCase):

    def test_simple_cross_uses_midpoint(self):
        result = clear_pair([_order(1, Side.BUY, 10, 2100), _order(2, Side.SELL, 10, 1900)])
        self.assertEqual(result.price, 2000)
        self.assertEqual(result.volume, 10)

    def test_no_trade_cases(self):
        self.assertIsNone(clear_pair([]).price)
        self.assertIsNone(clear_pair([_order(1, Side.BUY, 10, 5)]).price)
        self.assertIsNone(clear_pair([_order(1, Side.BUY, 10, 5), _order(2, Side.SELL, 10, 6)]).price)

    def test_touching_limits_trade_at_that_price(self):
        result = clear_pair([_order(1, Side.BUY, 4, 7), _order(2, Side.SELL, 4, 7)])
        self.assertEqual((result.price, result.volume), (7, 4))

    def test_volume_is_maximal_and_balanced(self):
        rng = random.Random(7)
        for _ in range(1500):
            orders = _random_orders(rng)
            result = clear_pair(orders)
            self.assertEqual(result.volume, _brute_force_max_volume(orders))
            if result.price is None:
                continue
            bought = sum(f.base_amount for f in result.fills if f.side == Side.BUY)
            sold = sum(f.base_amount for f in result.fills if f.side == Side.SELL)
            self.assertEqual(bought, result.volume)
            self.assertEqual(sold, result.volume)

    def test_limits_are_respected_exactly(self):
        rng = random.Random(11)
        for sub_unit in (False, True):
            for _ in range(1500):
                orders = _random_orders(rng, with_sub_unit_prices=sub_unit)
                by_key = {o.key: o for o in orders}
                for fill in clear_pair(orders).fills:
                    order = by_key[fill.key]
                    self.assertLessEqual(fill.base_amount, order.quantity)
                    cross_lhs = fill.quote_amount * order.limit.denominator
                    cross_rhs = order.limit.numerator * fill.base_amount
                    if order.side == Side.BUY:
                        self.assertLessEqual(cross_lhs, cross_rhs)
                    else:
                        self.assertGreaterEqual(cross_lhs, cross_rhs)

    def test_result_independent_of_input_order(self):
        rng = random.Random(3)
        for _ in range(1000):
            orders = _random_orders(rng)
            self.assertEqual(clear_pair(orders), clear_pair(rng.sample(orders, len(orders))))

    def test_better_priced_orders_fill_first(self):
        orders = [_order(1, Side.BUY, 5, 110), _order(2, Side.BUY, 5, 105),
                  _order(3, Side.BUY, 5, 102), _order(4, Side.SELL, 7, 100)]
        filled = {f.key: f.base_amount for f in clear_pair(orders).fills if f.side == Side.BUY}
        self.assertEqual(filled, {"o1": 5, "o2": 2})


class TestBatchProperties(unittest.TestCase):
    """End-to-end properties of clear_batch on random signed intents."""

    def _random_batch(self, rng, traders, with_liquidate=False):
        intents = []
        for n in range(rng.randint(2, 10)):
            kp = rng.choice(traders)
            qty = rng.randint(1, 40) * 10 ** 15
            price = rng.randint(1850, 2150)  # quote units per 1e15 base
            quote = qty * price // 10 ** 15
            if rng.random() < 0.5:
                intents.append(buy(kp, n, qty, quote))
            else:
                intents.append(sell(kp, n, qty, quote))
        return Batch(rng.randint(0, 50), intents, 0, GENESIS_STATE_ROOT)

    def test_clearing_is_legal_conserving_and_nonnegative_surplus(self):
        rng = random.Random(99)
        traders = [key(f"t{i}") for i in range(6)]
        traded = 0
        for _ in range(250):
            batch = self._random_batch(rng, traders)
            result = clear_batch(batch)
            commitments = result.to_commitments()
            self.assertEqual(validate_commitments(batch, commitments), [])
            self.assertGreaterEqual(trader_surplus(batch, commitments), 0)
            changes = balance_changes_from_executions(result.executions, "solver")
            self.assertTrue(all(v == 0 for v in net_by_asset(changes).values()))
            # nothing is both filled and "unmatched"
            filled = {e.intent_hash for e in result.executions}
            self.assertTrue(filled.isdisjoint(result.unmatched_intents))
            # repeatable
            self.assertEqual(result.result_hash(), clear_batch(batch).result_hash())
            traded += bool(result.executions)
        self.assertGreater(traded, 50)  # the generator really does produce crossing books

    def test_solver_pnl_is_dust_plus_fee_share_when_unsubsidized(self):
        rng = random.Random(5)
        traders = [key(f"t{i}") for i in range(4)]
        for _ in range(100):
            batch = self._random_batch(rng, traders)
            result = clear_batch(batch)
            changes = balance_changes_from_executions(result.executions, "solver")
            solver_usdc = changes.get("solver", {}).get("USDC", 0)
            fees = sum(e.fee for e in result.executions)
            # 70% of fees (rounded down) plus rounding dust of at most one unit per fill
            self.assertGreaterEqual(solver_usdc, fees * 7 // 10 - len(result.executions))
            self.assertLessEqual(solver_usdc, fees + len(result.executions))

    def test_multiple_pairs_clear_independently(self):
        a, b = key("a"), key("b")
        batch = Batch(0, [
            buy(a, 1, 10 ** 18, 2000 * 10 ** 6), sell(b, 1, 10 ** 18, 1900 * 10 ** 6),
            buy(a, 2, 10 ** 8, 60000 * 10 ** 6, pair=("BTC", "USDC")),
            sell(b, 2, 10 ** 8, 59000 * 10 ** 6, pair=("BTC", "USDC")),
        ], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        self.assertEqual(set(result.clearing_prices), {("ETH", "USDC"), ("BTC", "USDC")})
        self.assertEqual(len(result.executions), 4)


if __name__ == '__main__':
    unittest.main()
