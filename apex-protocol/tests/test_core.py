"""
APEX Protocol - Test Suite

Tests for the core protocol components: intents, batch auction, state, solver competition.
"""

import json
import time
import unittest
from dataclasses import replace

from core.batch.auction import GENESIS_STATE_ROOT, Batch, BatchAuctionEngine, clear_batch
from core.batch.settlement import (
    balance_changes_from_executions,
    build_settlement,
    executions_from_commitments,
    trader_surplus,
    validate_commitments,
)
from core.intent.intent import (
    ActionType,
    IntentCommitment,
    IntentValidator,
    KeyPair,
    TradingIntent,
    create_signed_intent,
)
from core.state.state_manager import CompressedSnapshot, DeterministicStateManager, StateDelta
from solver.competition.solver_competition import SolverBid, SolverCompetition
from solver.engine.engine import SolverEngine
from tests.helpers import PAIR, buy, key, net_by_asset, sell

ETH = 10 ** 18
USDC = 10 ** 6


class TestTradingIntent(unittest.TestCase):
    """Tests for TradingIntent."""

    def setUp(self):
        self.alice = key("alice")

    def _intent(self, **overrides):
        args = dict(intent_id=1, action=ActionType.BUY, asset_pair=PAIR,
                    amount_in=2000 * USDC, min_amount_out=ETH,
                    deadline=int(time.time()) + 300, stake_deposit=100)
        args.update(overrides)
        return create_signed_intent(self.alice, **args)

    def test_create_valid_intent(self):
        intent = self._intent()
        self.assertEqual(intent.trader, self.alice.address)
        self.assertEqual(intent.action, ActionType.BUY)
        self.assertEqual(len(intent.hash()), 32)
        self.assertTrue(intent.verify_signature())

    def test_expired_intent_still_deserializes(self):
        """Replay must work years later: constructing an expired intent is legal."""
        expired = self._intent(deadline=int(time.time()) - 100)
        restored = TradingIntent.from_dict(expired.to_dict())
        self.assertEqual(restored, expired)
        self.assertTrue(restored.verify_signature())

    def test_expired_intent_rejected_by_validator(self):
        expired = self._intent(deadline=int(time.time()) - 100)
        result = IntentValidator().validate_intent(expired, time.time())
        self.assertFalse(result.valid)
        self.assertIn("expired", result.error_message)

    def test_malformed_intents_rejected(self):
        for bad in ({"amount_in": 0}, {"min_amount_out": -1}, {"stake_deposit": 0},
                    {"asset_pair": ("ETH", "ETH")}, {"asset_pair": ("ETH",)}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self._intent(**bad)

    def test_intent_hash_deterministic_and_signature_independent(self):
        deadline = int(time.time()) + 300
        a = self._intent(deadline=deadline)
        b = self._intent(deadline=deadline)
        self.assertEqual(a.hash(), b.hash())
        self.assertEqual(a.hash(), replace(a, signature="").hash())

    def test_hash_covers_every_field(self):
        base = self._intent()
        for change in ({"amount_in": base.amount_in + 1}, {"min_amount_out": base.min_amount_out + 1},
                       {"deadline": base.deadline + 1}, {"stake_deposit": 101},
                       {"intent_id": 2}, {"action": ActionType.SELL}, {"nonce": 9}):
            self.assertNotEqual(replace(base, **change).hash(), base.hash(), str(change))

    def test_tampering_breaks_signature(self):
        intent = self._intent()
        self.assertFalse(replace(intent, amount_in=intent.amount_in * 2).verify_signature())

    def test_signature_from_other_key_rejected(self):
        intent = self._intent()
        forged = replace(intent, trader=key("mallory").address)  # claims to be someone else
        self.assertFalse(forged.verify_signature())
        self.assertFalse(replace(intent, signature="").verify_signature())
        self.assertFalse(replace(intent, signature="zz").verify_signature())

    def test_accepts_fill_is_exact(self):
        buy_intent = buy(self.alice, 1, qty=3, quote_budget=10)  # max price 10/3
        self.assertTrue(buy_intent.accepts_fill(3, 10))
        self.assertFalse(buy_intent.accepts_fill(3, 11))
        self.assertTrue(buy_intent.accepts_fill(1, 3))   # 3/1 <= 10/3
        self.assertFalse(buy_intent.accepts_fill(1, 4))  # 4/1 > 10/3
        self.assertFalse(buy_intent.accepts_fill(4, 1))  # larger than the order
        sell_intent = sell(self.alice, 2, qty=3, quote_floor=10)  # min price 10/3
        self.assertTrue(sell_intent.accepts_fill(3, 10))
        self.assertFalse(sell_intent.accepts_fill(3, 9))
        self.assertTrue(sell_intent.accepts_fill(1, 4))
        self.assertFalse(sell_intent.accepts_fill(1, 3))


class TestIntentValidator(unittest.TestCase):
    """Tests for IntentValidator."""

    def setUp(self):
        self.validator = IntentValidator(base_stake=100)
        self.alice = key("alice")

    def _intent(self, nonce=1, stake=500, **kw):
        return buy(self.alice, nonce, ETH, 2000 * USDC, stake=stake, **kw)

    def test_validate_valid_intent(self):
        result = self.validator.validate_intent(self._intent(), time.time(), network_load_bps=1000)
        self.assertTrue(result.valid)
        self.assertIsNone(result.error_message)

    def test_replay_prevention(self):
        intent = self._intent()
        self.assertTrue(self.validator.validate_intent(intent, time.time(), 1000).valid)
        self.validator.mark_intent_processed(intent)
        result = self.validator.validate_intent(intent, time.time(), 1000)
        self.assertFalse(result.valid)
        self.assertIn("Duplicate nonce", result.error_message)

    def test_pruned_nonces_cannot_be_replayed(self):
        """Bounded memory must not reopen the replay window."""
        first = self._intent(nonce=0)
        self.validator.mark_intent_processed(first)
        for n in range(1, 1100):
            self.validator.mark_intent_processed(self._intent(nonce=n))
        result = self.validator.validate_intent(first, time.time(), 1000)
        self.assertFalse(result.valid)
        self.assertIn("nonce", result.error_message.lower())

    def test_insufficient_stake(self):
        result = self.validator.validate_intent(self._intent(stake=10), time.time(), 5000)
        self.assertFalse(result.valid)
        self.assertIn("Insufficient stake", result.error_message)
        self.assertIsNotNone(result.required_stake)

    def test_unsigned_and_forged_intents_rejected(self):
        intent = self._intent()
        for bad in (replace(intent, signature=""),
                    replace(intent, trader=key("mallory").address)):
            result = self.validator.validate_intent(bad, time.time(), 1000)
            self.assertFalse(result.valid)
            self.assertIn("signature", result.error_message)

    def test_liquidate_not_admitted(self):
        liq = create_signed_intent(self.alice, intent_id=1, action=ActionType.LIQUIDATE,
                                   asset_pair=PAIR, amount_in=1000, min_amount_out=1000,
                                   deadline=int(time.time()) + 100, stake_deposit=500)
        self.assertFalse(self.validator.validate_intent(liq, time.time(), 1000).valid)

    def test_required_stake_scales_with_load_and_reputation(self):
        low = self.validator.calculate_required_stake("t", 10 ** 9, 0)
        high = self.validator.calculate_required_stake("t", 10 ** 9, 10_000)
        self.assertGreater(high, low)
        self.validator.trader_reputation["good"] = 10_000
        self.assertLess(self.validator.calculate_required_stake("good", 10 ** 9, 5000),
                        self.validator.calculate_required_stake("t", 10 ** 9, 5000))

    def test_reputation_updates(self):
        trader = self.alice.address
        initial = self.validator.get_reputation(trader)
        self.assertEqual(initial, 5000)
        self.validator.update_reputation(trader, success=True)
        after_success = self.validator.get_reputation(trader)
        self.assertGreater(after_success, initial)
        self.validator.update_reputation(trader, success=False)
        self.assertLess(self.validator.get_reputation(trader), after_success)
        self.assertIsInstance(after_success, int)


class TestBatchAuction(unittest.TestCase):
    """Tests for batch construction and uniform-price clearing."""

    def setUp(self):
        self.alice, self.bob, self.carol = key("alice"), key("bob"), key("carol")

    def test_batch_creation_and_window(self):
        engine = BatchAuctionEngine(batch_window_ms=200)
        engine.add_intent(buy(self.alice, 1, ETH, 2100 * USDC))
        engine.add_intent(sell(self.bob, 1, ETH, 1900 * USDC))
        now = time.time()
        engine.last_batch_time = now - 1.0
        batch = engine.collect_intents(now)
        self.assertEqual(len(batch.intents), 2)
        self.assertEqual(batch.batch_id, 0)
        self.assertEqual(batch.creation_time_ms % 200, 0)  # aligned to the window
        self.assertIsNone(engine.collect_intents(now + 0.05))  # window still open

    def test_duplicate_intents_ignored(self):
        engine = BatchAuctionEngine()
        intent = buy(self.alice, 1, ETH, 2100 * USDC)
        self.assertTrue(engine.add_intent(intent))
        self.assertFalse(engine.add_intent(intent))
        self.assertEqual(len(engine.pending_intents), 1)

    def test_expired_intents_dropped_from_batches(self):
        engine = BatchAuctionEngine()
        engine.add_intent(buy(self.alice, 1, ETH, 2100 * USDC, deadline=int(time.time()) - 5))
        self.assertIsNone(engine.collect_intents(time.time() + 1))

    def test_batch_does_not_mutate_input_and_is_canonical(self):
        intents = [buy(self.alice, 1, ETH, 2100 * USDC, stake=100),
                   sell(self.bob, 1, ETH, 1900 * USDC, stake=900),
                   buy(self.carol, 1, ETH, 2050 * USDC, stake=500)]
        original = list(intents)
        b1 = Batch(0, intents, 1000, GENESIS_STATE_ROOT)
        b2 = Batch(0, list(reversed(intents)), 1000, GENESIS_STATE_ROOT)
        self.assertEqual(intents, original)
        self.assertEqual(b1.hash(), b2.hash())
        self.assertEqual([i.stake_deposit for i in b1.intents], [900, 500, 100])

    def test_clearing_crossing_orders(self):
        batch = Batch(0, [buy(self.alice, 1, ETH, 2100 * USDC),
                          sell(self.bob, 1, ETH, 1900 * USDC)], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        self.assertEqual(len(result.executions), 2)
        self.assertEqual(result.volume_by_pair[PAIR], ETH)
        # midpoint of the 1900..2100 crossing interval
        self.assertEqual(result.notional_by_pair[PAIR], 2000 * USDC)
        self.assertEqual(result.clearing_prices[PAIR] * ETH, 2000 * USDC)

    def test_no_crossing_orders(self):
        batch = Batch(0, [buy(self.alice, 1, ETH, 1000 * USDC),
                          sell(self.bob, 1, ETH, 3000 * USDC)], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        self.assertEqual(result.executions, [])
        self.assertEqual(result.volume_by_pair, {})
        self.assertEqual(len(result.unmatched_intents), 2)

    def test_partial_fill_prefers_better_price(self):
        # 3 ETH wanted at 2100 (alice) / 2050 (carol); only 2 ETH for sale at 1900.
        batch = Batch(0, [buy(self.alice, 1, 2 * ETH, 4200 * USDC),
                          buy(self.carol, 1, ETH, 2050 * USDC),
                          sell(self.bob, 1, 2 * ETH, 3800 * USDC)], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        filled = {e.trader: e.base_amount for e in result.executions}
        self.assertEqual(filled[self.bob.address], 2 * ETH)
        self.assertEqual(filled[self.alice.address], 2 * ETH)  # higher limit filled first
        self.assertNotIn(self.carol.address, filled)
        self.assertEqual(len(result.unmatched_intents), 1)

    def test_liquidate_intents_are_not_treated_as_sells(self):
        liq = create_signed_intent(self.carol, intent_id=1, action=ActionType.LIQUIDATE,
                                   asset_pair=PAIR, amount_in=ETH, min_amount_out=1 * USDC,
                                   deadline=int(time.time()) + 100, stake_deposit=500)
        batch = Batch(0, [buy(self.alice, 1, ETH, 2100 * USDC), liq], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        self.assertEqual(result.executions, [])
        self.assertIn(liq.hash_hex, result.rejected_intents)

    def test_clearing_is_order_independent_and_repeatable(self):
        intents = [buy(self.alice, 1, ETH, 2100 * USDC), sell(self.bob, 1, ETH, 1900 * USDC),
                   buy(self.carol, 1, ETH // 2, 1000 * USDC)]
        hashes = {clear_batch(Batch(0, order, 0, GENESIS_STATE_ROOT)).result_hash()
                  for order in (intents, list(reversed(intents)), intents[1:] + intents[:1])}
        self.assertEqual(len(hashes), 1)

    def test_settlement_conserves_every_asset_and_charges_fee(self):
        batch = Batch(0, [buy(self.alice, 1, ETH, 2100 * USDC),
                          sell(self.bob, 1, ETH, 1900 * USDC)], 0, GENESIS_STATE_ROOT)
        result = clear_batch(batch)
        changes = balance_changes_from_executions(result.executions, "solver")
        self.assertEqual(net_by_asset(changes), {"ETH": 0, "USDC": 0})
        # 0.04% of 2000 USDC per side, 70/30 between solver and relayer pool
        self.assertEqual(sum(e.fee for e in result.executions), 2 * 800_000)
        self.assertEqual(changes[self.alice.address]["USDC"], -(2000 * USDC + 800_000))
        self.assertEqual(changes[self.bob.address]["USDC"], 2000 * USDC - 800_000)
        self.assertEqual(changes["solver"]["USDC"], 1_120_000)
        self.assertEqual(changes["apex:relayer_pool"]["USDC"], 480_000)

    def test_requeue_unmatched_until_deadline(self):
        engine = BatchAuctionEngine()
        engine.add_intent(buy(self.alice, 1, ETH, 1000 * USDC))
        now = time.time()
        engine.last_batch_time = now - 1
        batch = engine.collect_intents(now)
        result = engine.compute_clearing_prices(batch)
        engine.requeue_unmatched(batch, result, now)
        self.assertEqual(len(engine.pending_intents), 1)

    def test_price_history_twap(self):
        engine = BatchAuctionEngine()
        engine.price_history[PAIR] = [(0, 100), (10_000, 200)]  # 10s at 100, then 200
        from fractions import Fraction
        self.assertEqual(engine.get_last_price(PAIR, now=20.0), 200)
        self.assertEqual(engine.get_twap_price(PAIR, now=20.0), Fraction(150))
        self.assertIsNone(engine.get_last_price(PAIR, now=20.0, window_seconds=5))


class TestStateManager(unittest.TestCase):
    """Tests for DeterministicStateManager."""

    def setUp(self):
        self.manager = DeterministicStateManager(snapshot_interval=100)

    def _fund(self, batch_id=0):
        return self.manager.apply_batch(
            batch_id, {"0x123": {"ETH": 5 * ETH, "USDC": 9000 * USDC}, "0x456": {"ETH": 3 * ETH}},
            [], {"0xsolver1": 10000})

    def test_apply_batch(self):
        delta = self._fund()
        self.assertEqual(delta.batch_id, 0)
        self.assertEqual(delta.new_state_root, self.manager.state_root)
        self.assertNotEqual(delta.new_state_root, delta.previous_state_root)

    def test_state_root_deterministic(self):
        self._fund()
        other = DeterministicStateManager(snapshot_interval=100)
        other.apply_batch(0, {"0x456": {"ETH": 3 * ETH}, "0x123": {"USDC": 9000 * USDC, "ETH": 5 * ETH}},
                          [], {"0xsolver1": 10000})
        self.assertEqual(self.manager.state_root, other.state_root)

    def test_balance_queries(self):
        self._fund()
        self.assertEqual(self.manager.get_balance("0x123", "ETH"), 5 * ETH)
        self.assertEqual(self.manager.get_balance("0x123", "BTC"), 0)
        self.assertEqual(self.manager.get_balance("nobody", "ETH"), 0)

    def test_root_is_history_independent(self):
        """A balance that was drained and refilled leaves no trace: same state, same root."""
        funding = {"0x123": {"ETH": 5 * ETH}, "0x456": {"ETH": 3 * ETH}}
        a = DeterministicStateManager(100)
        a.apply_batch(0, funding, [], {})
        a.apply_batch(1, {"0x123": {"ETH": -5 * ETH}, "0x456": {"ETH": 5 * ETH}}, [], {})
        a.apply_batch(2, {"0x123": {"ETH": 5 * ETH}, "0x456": {"ETH": -5 * ETH}}, [], {})
        b = DeterministicStateManager(100)
        b.apply_batch(0, funding, [], {})
        b.apply_batch(1, {}, [], {})
        b.apply_batch(2, {}, [], {})
        self.assertEqual(a.balances, b.balances)
        self.assertEqual(a.state_root, b.state_root)
        # drained accounts are removed entirely, not stored as zero
        a.apply_batch(3, {"0x123": {"ETH": -5 * ETH}, "0x456": {"ETH": 5 * ETH}}, [], {})
        self.assertNotIn("0x123", a.balances)

    def test_solvency_enforced_and_atomic(self):
        self._fund()
        root = self.manager.state_root
        with self.assertRaises(ValueError):
            self.manager.apply_batch(1, {"0x123": {"ETH": -6 * ETH}, "0x456": {"ETH": 6 * ETH}}, [], {})
        self.assertEqual(self.manager.state_root, root)
        self.assertEqual(self.manager.get_balance("0x456", "ETH"), 3 * ETH)
        self.assertEqual(self.manager.current_batch_id, 0)

    def test_batch_ids_must_increase(self):
        self._fund(batch_id=5)
        with self.assertRaises(ValueError):
            self.manager.apply_batch(5, {}, [], {})
        with self.assertRaises(ValueError):
            self.manager.apply_batch(3, {}, [], {})

    def test_intent_cannot_complete_twice(self):
        self._fund()
        self.manager.apply_batch(1, {}, ["abc"], {})
        with self.assertRaises(ValueError):
            self.manager.apply_batch(2, {}, ["abc"], {})
        with self.assertRaises(ValueError):
            self.manager.apply_batch(2, {}, ["x", "x"], {})

    def test_state_reconstruction_from_genesis(self):
        """Replay must include batch 0 and reproduce the exact root."""
        for i in range(5):
            self.manager.apply_batch(i, {f"0x{i:03x}": {"ETH": ETH * (i + 1)}}, [f"i{i}"], {})
        original_root = self.manager.state_root
        self.assertTrue(self.manager.reconstruct_state(4))
        self.assertEqual(self.manager.state_root, original_root)
        self.assertEqual(self.manager.compute_state_root(), original_root)

    def test_reconstruct_to_earlier_batch_and_forward_again(self):
        roots = []
        for i in range(6):
            self.manager.apply_batch(i, {"0xabc": {"ETH": ETH}}, [], {})
            roots.append(self.manager.state_root)
        self.assertTrue(self.manager.reconstruct_state(2))
        self.assertEqual(self.manager.state_root, roots[2])
        self.assertEqual(self.manager.get_balance("0xabc", "ETH"), 3 * ETH)
        with self.assertRaises(ValueError):  # behind the log: refuse to fork history
            self.manager.apply_batch(3, {}, [], {})
        self.assertTrue(self.manager.reconstruct_state(5))
        self.assertEqual(self.manager.state_root, roots[5])
        self.assertFalse(self.manager.reconstruct_state(99))

    def test_reconstruction_uses_snapshots(self):
        manager = DeterministicStateManager(snapshot_interval=3)
        roots = {}
        for i in range(10):
            manager.apply_batch(i, {"0xabc": {"ETH": ETH}}, [f"i{i}"], {})
            roots[i] = manager.state_root
        self.assertIn(9, manager.snapshots)
        # drop the early log: only the snapshot at 9 can explain state at 9 ... keep log, verify path
        self.assertTrue(manager.reconstruct_state(7))
        self.assertEqual(manager.state_root, roots[7])
        self.assertTrue(manager.reconstruct_state(9))
        self.assertEqual(manager.get_balance("0xabc", "ETH"), 10 * ETH)

    def test_snapshot_roundtrip_and_corruption_detected(self):
        self._fund()
        snap = self.manager.create_snapshot(0)
        restored = CompressedSnapshot.deserialize(snap.serialize())
        fresh = DeterministicStateManager(100)
        fresh._load_snapshot(restored)
        self.assertEqual(fresh.state_root, self.manager.state_root)
        self.assertEqual(fresh.balances, self.manager.balances)
        bad = CompressedSnapshot(snap.height, 0, b"\x01" * 32, snap.compressed_data)
        with self.assertRaises(ValueError):
            DeterministicStateManager(100)._load_snapshot(bad)

    def test_tampered_log_is_detected(self):
        for i in range(3):
            self.manager.apply_batch(i, {"0xabc": {"ETH": ETH}}, [], {})
        batch_id, raw = self.manager.event_log[1]
        forged = json.loads(raw)
        forged["balance_changes"]["0xabc"]["ETH"] = 100 * ETH
        self.manager.event_log[1] = (batch_id, json.dumps(forged, sort_keys=True).encode())
        root = self.manager.state_root
        self.assertFalse(self.manager.reconstruct_state(2))
        self.assertEqual(self.manager.state_root, root)  # failed rebuild leaves state untouched

    def test_delta_serialization_roundtrip(self):
        delta = self._fund()
        self.assertEqual(StateDelta.deserialize(delta.serialize()), delta)

    def test_merkle_balance_proofs(self):
        self._fund()
        root = self.manager.state_root
        proof = self.manager.prove_balance("0x123", "ETH")
        self.assertTrue(DeterministicStateManager.verify_balance_proof(root, "0x123", "ETH", 5 * ETH, proof))
        self.assertFalse(DeterministicStateManager.verify_balance_proof(root, "0x123", "ETH", 6 * ETH, proof))
        self.assertFalse(DeterministicStateManager.verify_balance_proof(
            b"\x00" * 32, "0x123", "ETH", 5 * ETH, proof))
        self.assertIsNone(self.manager.prove_balance("0x123", "BTC"))

    def test_preview_root_matches_applied_root(self):
        self._fund()
        changes = {"0x123": {"ETH": -ETH}, "0x456": {"ETH": ETH}}
        preview = self.manager.preview_root(changes, ["h1"], {"0xsolver1": 5})
        before = self.manager.state_root
        self.assertEqual(self.manager.state_root, before)  # preview does not mutate
        self.manager.apply_batch(1, changes, ["h1"], {"0xsolver1": 5})
        self.assertEqual(self.manager.state_root, preview)


class TestSolverCompetition(unittest.TestCase):
    """Tests for SolverCompetition."""

    def setUp(self):
        self.alice, self.bob = key("alice"), key("bob")
        self.solvers = [SolverEngine(key(f"solver{i}")) for i in range(3)]
        self.competition = SolverCompetition(min_solvers=2)
        for s in self.solvers:
            self.competition.register_solver(s.address, 50_000)
        self.batch = self._batch(0)

    def _batch(self, batch_id):
        return Batch(batch_id, [buy(self.alice, 1, ETH, 2100 * USDC),
                                sell(self.bob, 1, ETH, 1900 * USDC)],
                     1000, GENESIS_STATE_ROOT)

    def _open(self, batch):
        return self.competition.request_solver_bids(batch)

    def test_bid_submission(self):
        auction = self._open(self.batch)
        bid = self.solvers[0].build_bid(self.batch, 10_000)
        self.assertTrue(self.competition.submit_bid(bid, now=1.0))
        self.assertEqual(len(auction.bids), 1)

    def test_invalid_bids_rejected(self):
        auction = self._open(self.batch)
        good = self.solvers[0].build_bid(self.batch, 10_000)
        cases = {
            "invalid signature": replace(good, performance_bond=9_999),
            "solver not registered": SolverEngine(key("stranger")).build_bid(self.batch, 10_000),
            "bond exceeds stake": self.solvers[1].build_bid(self.batch, 60_000),
            "bond below minimum": self.solvers[1].build_bid(self.batch, 0),
        }
        for reason, bid in cases.items():
            self.assertFalse(self.competition.submit_bid(bid, now=1.0), reason)
            self.assertIn(reason, auction.rejections[bid.solver], reason)
        self.assertEqual(auction.bids, [])
        self.assertFalse(self.competition.submit_bid(
            replace(good, batch_id=99), now=1.0))  # no such auction

    def test_late_bid_and_duplicate_rejected(self):
        auction = self._open(self.batch)
        bid = self.solvers[0].build_bid(self.batch, 10_000)
        self.assertFalse(self.competition.submit_bid(bid, now=auction.bid_deadline + 1))
        self.assertTrue(self.competition.submit_bid(bid, now=1.0))
        self.assertFalse(self.competition.submit_bid(bid, now=1.0))
        self.assertEqual(auction.rejections[bid.solver], "duplicate bid")

    def test_illegal_commitments_rejected(self):
        auction = self._open(self.batch)
        solver = self.solvers[0]
        commitments = solver.reference_commitments(self.batch)
        # make the seller accept less than their limit: a "better" price for the buyer, illegal for the seller
        actions = {h: i.action for h, i in self.batch.intent_by_hash().items()}
        greedy = [replace(c, quote_amount=c.quote_amount - 300 * USDC)
                  if actions[c.intent_hash] == ActionType.SELL else c
                  for c in commitments]
        bid = SolverBid(solver.address, 0, greedy, 10_000).signed_by(solver.keypair)
        self.assertFalse(self.competition.submit_bid(bid, now=1.0))
        self.assertIn("illegal commitments", auction.rejections[solver.address])
        unknown = SolverBid(solver.address, 0, [IntentCommitment("00" * 32, 1, 1)], 10_000)
        self.assertFalse(self.competition.submit_bid(
            unknown.signed_by(solver.keypair), now=1.0))

    def test_bid_below_baseline_rejected(self):
        auction = self._open(self.batch)
        solver = self.solvers[0]
        self.assertTrue(auction.baseline_surplus > 0)
        bid = SolverBid(solver.address, 0, [], 10_000).signed_by(solver.keypair)  # fills nothing
        self.assertFalse(self.competition.submit_bid(bid, now=1.0))
        self.assertEqual(auction.rejections[solver.address], "surplus below baseline")

    def test_winner_is_best_surplus(self):
        self._open(self.batch)
        competition = SolverCompetition(min_solvers=2, rotation_tolerance_bps=0)
        competition.auctions = self.competition.auctions
        for s in self.solvers:
            competition.register_solver(s.address, 50_000)
        for improvement, solver in zip((0, 10, 5), self.solvers):
            self.assertTrue(competition.submit_bid(
                solver.build_bid(self.batch, 10_000, improvement_bps=improvement), now=1.0))
        winner = competition.select_winning_bid(0)
        self.assertEqual(winner.solver, self.solvers[1].address)  # 10 bps improvement
        self.assertTrue(competition.auctions[0].competitive)
        self.assertEqual(competition.auctions[0].status, "FINALIZED")

    def test_improvement_beats_baseline_surplus(self):
        auction = self._open(self.batch)
        improved = self.solvers[0].improved_commitments(self.batch, 25)
        self.assertGreater(trader_surplus(self.batch, improved), auction.baseline_surplus)
        self.assertEqual(validate_commitments(self.batch, improved), [])

    def test_rotation_among_equal_bids(self):
        winners = []
        for batch_id in range(9):
            batch = self._batch(batch_id)
            self._open(batch)
            for s in self.solvers:
                self.assertTrue(self.competition.submit_bid(s.build_bid(batch, 10_000), now=1.0))
            winners.append(self.competition.select_winning_bid(batch_id).solver)
        self.assertEqual(set(winners), {s.address for s in self.solvers})
        self.assertEqual({winners.count(w) for w in set(winners)}, {3})  # perfectly even
        self.assertEqual(self.competition.detect_concentration(), [])

    def test_tolerance_zero_means_strict_best(self):
        competition = SolverCompetition(min_solvers=2, rotation_tolerance_bps=0)
        for s in self.solvers:
            competition.register_solver(s.address, 50_000)
        for batch_id in range(6):
            batch = self._batch(batch_id)
            competition.request_solver_bids(batch)
            competition.submit_bid(self.solvers[0].build_bid(batch, 10_000), now=1.0)
            competition.submit_bid(self.solvers[1].build_bid(batch, 10_000, 50), now=1.0)
            self.assertEqual(competition.select_winning_bid(batch_id).solver,
                             self.solvers[1].address)
        self.assertEqual(competition.detect_concentration(), [self.solvers[1].address])

    def test_selection_independent_of_arrival_order(self):
        winners = set()
        for order in ((0, 1, 2), (2, 1, 0), (1, 2, 0)):
            competition = SolverCompetition(min_solvers=2)
            batch = self._batch(7)
            competition.request_solver_bids(batch)
            for s in self.solvers:
                competition.register_solver(s.address, 50_000)
            for idx in order:
                competition.submit_bid(self.solvers[idx].build_bid(batch, 10_000), now=1.0)
            winners.add(competition.select_winning_bid(7).solver)
        self.assertEqual(len(winners), 1)

    def test_no_bids_no_winner(self):
        self._open(self.batch)
        self.assertIsNone(self.competition.select_winning_bid(0))
        self.assertIsNone(self.competition.select_winning_bid(123))

    def test_slashing_and_performance(self):
        solver = self.solvers[0].address
        self.assertEqual(self.competition.slash_solver(solver, 20_000, "test"), 20_000)
        self.assertEqual(self.competition.slash_solver(solver, 99_999, "test"), 30_000)
        self.assertEqual(self.competition.solver_stakes[solver], 0)
        self.assertEqual(self.competition.slash_solver("nobody", 1, "test"), 0)
        self.assertEqual(self.competition.solver_performance[solver].total_slashed, 50_000)
        self.competition.update_solver_performance(solver, True, surplus=5)
        self.competition.update_solver_performance(solver, False)
        perf = self.competition.solver_performance[solver]
        self.assertEqual((perf.total_batches, perf.successful_executions, perf.total_surplus), (2, 1, 5))
        self.assertEqual(self.competition.get_eligible_solvers(1), sorted(
            [s.address for s in self.solvers[1:]]))


if __name__ == '__main__':
    unittest.main()
