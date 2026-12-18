"""
APEX Protocol - Test Suite

Tests for core protocol components.
"""

import time
import unittest

from cryptography.exceptions import InvalidSignature

from apex_protocol.core.batch.auction import Batch, BatchAuctionEngine
from apex_protocol.core.encoding import PRICE_SCALE, canonical_bytes
from apex_protocol.core.intent.intent import (
    ActionType,
    IntentCommitment,
    IntentValidator,
    TradingIntent,
)
from apex_protocol.core.state.state_manager import (
    DeterministicStateManager,
    StateDelta,
    StateOrderError,
)
from apex_protocol.solver.competition.solver_competition import (
    MIN_SOLVER_BOND,
    SolverBid,
    SolverCompetition,
)
from apex_protocol.utils.crypto import generate_keypair, public_key_hex, sign

BASE = ("ETH", "USDC")
# Fixed-point price for 2000 USDC (6 decimals) per 1 ETH (18 decimals):
# (2000 * 10**6) * 10**18 / 10**18 = 2000 * 10**6
PRICE_2000_FP = 2000 * 10**6
PRICE_1900_FP = 1900 * 10**6


def make_signed_intent(private_key, trader, action, amount_in, min_amount_out,
                       deadline=None, stake=100, nonce=1, intent_id=None,
                       pair=BASE):
    """Create a properly signed TradingIntent for tests."""
    deadline = deadline if deadline is not None else int(time.time()) + 300
    intent = TradingIntent(
        trader=trader,
        intent_id=intent_id if intent_id is not None else nonce,
        action=action,
        asset_pair=pair,
        amount_in=amount_in,
        min_amount_out=min_amount_out,
        deadline=deadline,
        stake_deposit=stake,
        signature="",
        nonce=nonce,
    )
    intent.signature = sign(private_key, intent.signing_payload())
    return intent


class TestTradingIntent(unittest.TestCase):
    """Tests for TradingIntent class."""

    def setUp(self):
        self.key, self.trader = generate_keypair()
        self.intent = make_signed_intent(
            self.key, self.trader, ActionType.BUY, 2000 * 10**6, 10**18, nonce=1
        )

    def test_create_valid_intent(self):
        self.assertEqual(self.intent.trader, self.trader)
        self.assertEqual(self.intent.action, ActionType.BUY)
        self.assertIsNotNone(self.intent.hash())

    def test_structural_validation(self):
        with self.assertRaises(ValueError):
            TradingIntent(
                trader=self.trader, intent_id=1, action=ActionType.BUY,
                asset_pair=BASE, amount_in=0, min_amount_out=1,
                deadline=1, stake_deposit=100, signature="sig",
            )
        with self.assertRaises(ValueError):
            TradingIntent(
                trader=self.trader, intent_id=1, action=ActionType.BUY,
                asset_pair=("ETH",), amount_in=1, min_amount_out=1,
                deadline=1, stake_deposit=100, signature="sig",
            )

    def test_expired_intent_can_be_deserialized_for_replay(self):
        """Expiry is not checked in the constructor (replay must be possible)."""
        intent = make_signed_intent(
            self.key, self.trader, ActionType.BUY, 100, 100,
            deadline=int(time.time()) - 100,
        )
        restored = TradingIntent.from_dict(intent.to_dict())
        self.assertEqual(restored.hash(), intent.hash())

    def test_intent_hash_deterministic(self):
        restored = TradingIntent.from_dict(self.intent.to_dict())
        self.assertEqual(restored.hash(), self.intent.hash())
        self.assertEqual(self.intent.hash(), self.intent.hash())

    def test_signature_verification(self):
        self.assertTrue(self.intent.verify_signature())
        self.intent.amount_in += 1
        self.assertFalse(self.intent.verify_signature())

    def test_signature_rejects_other_key(self):
        _, other = generate_keypair()
        forged = TradingIntent(
            trader=other, intent_id=1, action=ActionType.BUY, asset_pair=BASE,
            amount_in=100, min_amount_out=100, deadline=10**9, stake_deposit=100,
            signature=self.intent.signature, nonce=1,
        )
        self.assertFalse(forged.verify_signature())


class TestIntentValidator(unittest.TestCase):
    """Tests for IntentValidator class."""

    def setUp(self):
        self.key, self.trader = generate_keypair()
        self.validator = IntentValidator(base_stake=100)

    def _intent(self, amount_in=1000, stake=500, nonce=1, deadline=None):
        return make_signed_intent(
            self.key, self.trader, ActionType.BUY, amount_in, 1000,
            deadline=deadline, stake=stake, nonce=nonce,
        )

    def test_validate_valid_intent(self):
        result = self.validator.validate_intent(
            self._intent(), time.time(), network_load=0.1
        )
        self.assertTrue(result.valid, result.error_message)
        self.assertIsNone(result.error_message)

    def test_replay_prevention(self):
        intent = self._intent(nonce=1)
        self.assertTrue(self.validator.validate_intent(intent, time.time()).valid)
        self.validator.mark_intent_processed(intent)
        result = self.validator.validate_intent(intent, time.time())
        self.assertFalse(result.valid)
        self.assertIn("Duplicate nonce", result.error_message)

    def test_nonce_must_strictly_increase(self):
        """A lower nonce after a high nonce is rejected (no pruning window)."""
        self.validator.mark_intent_processed(self._intent(nonce=1_000_000))
        for nonce in (1, 500, 1_000_000):
            result = self.validator.validate_intent(
                self._intent(nonce=nonce), time.time()
            )
            self.assertFalse(result.valid, f"nonce {nonce} should be rejected")
        self.assertTrue(
            self.validator.validate_intent(
                self._intent(nonce=1_000_001), time.time()
            ).valid
        )

    def test_validate_and_mark_consumes_nonce(self):
        intent = self._intent(nonce=7)
        self.assertTrue(self.validator.validate_and_mark(intent, time.time()).valid)
        self.assertFalse(self.validator.validate_and_mark(intent, time.time()).valid)

    def test_insufficient_stake(self):
        result = self.validator.validate_intent(
            self._intent(stake=10), time.time(), network_load=0.5
        )
        self.assertFalse(result.valid)
        self.assertIn("Insufficient stake", result.error_message)
        self.assertIsNotNone(result.required_stake)

    def test_expired_deadline(self):
        intent = self._intent(deadline=1000)
        result = self.validator.validate_intent(intent, time.time())
        self.assertFalse(result.valid)
        self.assertIn("expired", result.error_message)

    def test_invalid_signature_rejected(self):
        intent = self._intent()
        intent.signature = "00" * 64
        result = self.validator.validate_intent(intent, time.time())
        self.assertFalse(result.valid)
        self.assertIn("signature", result.error_message.lower())

    def test_invalid_network_load(self):
        with self.assertRaises(ValueError):
            self.validator.calculate_required_stake(self.trader, 100, 1.5)

    def test_reputation_updates(self):
        initial = self.validator.get_reputation(self.trader)
        self.assertEqual(initial, 0.5)
        self.validator.update_reputation(self.trader, success=True)
        after_success = self.validator.get_reputation(self.trader)
        self.assertGreater(after_success, initial)
        self.validator.update_reputation(self.trader, success=False)
        self.assertLess(self.validator.get_reputation(self.trader), after_success)


class TestBatchAuction(unittest.TestCase):
    """Tests for BatchAuctionEngine class."""

    def setUp(self):
        self.engine = BatchAuctionEngine(batch_window_ms=200)
        self.buyer_key, self.buyer = generate_keypair()
        self.seller_key, self.seller = generate_keypair()

    def _buys(self, private_key, trader, amount_in, min_out, nonce=1):
        return make_signed_intent(
            private_key, trader, ActionType.BUY, amount_in, min_out, nonce=nonce
        )

    def _sells(self, private_key, trader, amount_in, min_out, nonce=1):
        return make_signed_intent(
            private_key, trader, ActionType.SELL, amount_in, min_out, nonce=nonce
        )

    def _force_batch(self, current_time=1000.0):
        return self.engine.collect_intents(current_time)

    def test_batch_creation_and_deterministic_slot(self):
        engine = BatchAuctionEngine(batch_window_ms=250)
        intent1 = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        intent2 = self._sells(self.seller_key, self.seller, 10**18, 1900 * 10**6, 2)
        engine.add_intent(intent1)
        engine.add_intent(intent2)

        # First call consumes the window; second same-slot call yields nothing.
        batch = engine.collect_intents(4.0)
        self.assertIsNotNone(batch)
        self.assertEqual(len(batch.intents), 2)
        self.assertEqual(batch.batch_id, 0)
        self.assertEqual(batch.creation_time, 4.0)  # slot boundary 16 * 0.25s

        engine.add_intent(intent1)
        self.assertIsNone(engine.collect_intents(4.1))
        self.assertIsNotNone(engine.collect_intents(4.25))

    def test_clearing_price_computation_conserves_value(self):
        # BUY: 2000 USDC for >= 1 ETH -> max price 2000
        buy = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        # SELL: 1 ETH for >= 1900 USDC -> min price 1900
        sell = self._sells(self.seller_key, self.seller, 10**18, 1900 * 10**6, 2)
        self.engine.add_intent(buy)
        self.engine.add_intent(sell)

        batch = self._force_batch()
        result = self.engine.compute_clearing_prices(batch)

        self.assertEqual(len(result.executions), 2)
        self.assertGreater(result.total_base_volume, 0)
        self.assertEqual(result.total_base_volume, 10**18)
        # Uniform price in [1900, 2000] USDC per ETH
        price = result.clearing_prices_fp[BASE]
        self.assertGreaterEqual(price, PRICE_1900_FP)
        self.assertLessEqual(price, PRICE_2000_FP)
        for ex in result.executions:
            self.assertEqual(ex.execution_price_fp, price)
        # Conservation: total quoted value is zero across all balances.
        self.assertEqual(
            sum(deltas.get("USDC", 0) for deltas in result.balance_changes.values()), 0
        )
        self.assertEqual(
            sum(deltas.get("ETH", 0) for deltas in result.balance_changes.values()), 0
        )

    def test_partial_fill_when_imbalanced(self):
        # Buy 1 ETH, sell 3 ETH -> only 1 ETH should trade.
        buy = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        sell_a = self._sells(self.seller_key, self.seller, 3 * 10**18, 4500 * 10**6, 2)
        self.engine.add_intent(buy)
        self.engine.add_intent(sell_a)

        result = self.engine.compute_clearing_prices(self._force_batch())
        self.assertEqual(result.total_base_volume, 10**18)
        base_deltas = [
            deltas.get("ETH", 0) for deltas in result.balance_changes.values()
        ]
        self.assertEqual(sum(base_deltas), 0)

    def test_clearing_is_order_independent(self):
        buy = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        sell = self._sells(self.seller_key, self.seller, 10**18, 1900 * 10**6, 2)

        self.engine.add_intent(buy)
        self.engine.add_intent(sell)
        result_a = self.engine.compute_clearing_prices(self._force_batch(1000.0))

        engine_b = BatchAuctionEngine(batch_window_ms=200)
        engine_b.add_intent(sell)
        engine_b.add_intent(buy)
        result_b = engine_b.compute_clearing_prices(engine_b.collect_intents(1000.0))

        self.assertEqual(result_a.clearing_prices_fp, result_b.clearing_prices_fp)
        self.assertEqual(
            sorted((e.trader, e.executed_amount, e.quote_amount)
                   for e in result_a.executions),
            sorted((e.trader, e.executed_amount, e.quote_amount)
                   for e in result_b.executions),
        )

    def test_midpoint_price_is_side_symmetric(self):
        # Buyer limit 2000, seller limit 1900 -> midpoint 1950, equal surplus.
        buy = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        sell = self._sells(self.seller_key, self.seller, 10**18, 1900 * 10**6, 2)
        self.engine.add_intent(buy)
        self.engine.add_intent(sell)
        result = self.engine.compute_clearing_prices(self._force_batch())
        self.assertEqual(result.clearing_prices_fp[("ETH", "USDC")], 1950 * 10**6)

    def test_no_crossing_orders(self):
        buy = self._buys(self.buyer_key, self.buyer, 1000 * 10**6, 10**18, 1)
        sell = self._sells(self.seller_key, self.seller, 10**18, 2000 * 10**6, 2)
        self.engine.add_intent(buy)
        self.engine.add_intent(sell)

        result = self.engine.compute_clearing_prices(self._force_batch())
        self.assertEqual(len(result.executions), 0)
        self.assertEqual(result.total_volume, 0)
        self.assertEqual(len(result.unmatched_intents), 2)

    def test_price_history_and_twap(self):
        buy = self._buys(self.buyer_key, self.buyer, 2000 * 10**6, 10**18, 1)
        sell = self._sells(self.seller_key, self.seller, 10**18, 1900 * 10**6, 2)
        self.engine.add_intent(buy)
        self.engine.add_intent(sell)
        result = self.engine.compute_clearing_prices(self._force_batch(1000.0))
        price = result.clearing_prices_fp[BASE]
        self.assertEqual(self.engine.get_last_price(BASE, 1001.0), price)
        self.assertEqual(self.engine.get_twap_price(BASE, 1001.0), price)
        self.assertIsNone(self.engine.get_last_price(BASE, 1001.0, window_seconds=0.5))


class TestSolverCompetition(unittest.TestCase):
    """Tests for SolverCompetition class."""

    def setUp(self):
        self.competition = SolverCompetition(min_solvers=2, challenge_window=300)
        self.batch = Batch(
            batch_id=0, intents=[], creation_time=1000.0, state_root=b'test_root'
        )
        self.auction = self.competition.request_solver_bids(self.batch)
        self.registration = {}
        for name in ("solver1", "solver2", "solver3"):
            key, address = generate_keypair()
            self.registration[name] = (key, address)
            self.competition.register_solver(address, 10000)

    def _bid(self, name, price_fp, action=ActionType.BUY, bond=10000, batch_id=0):
        key, address = self.registration[name]
        commitment = IntentCommitment(
            intent_id=1, executed_amount=10**18, execution_price_fp=price_fp,
            route='INTERNAL', action=action, asset_pair=BASE,
        )
        bid = SolverBid(
            solver=address,
            batch_id=batch_id,
            intent_commitments=[commitment],
            clearing_prices={BASE: price_fp},
            signature="",
            performance_bond=bond,
            timestamp=0.0,
        )
        bid.signature = sign(key, bid.signing_payload())
        return bid

    def _address(self, name):
        return self.registration[name][1]

    def test_bid_submission_and_validation(self):
        bid = self._bid("solver1", PRICE_2000_FP)
        self.assertTrue(self.competition.submit_bid(bid, now=1000.0))
        # Duplicate solver bid rejected
        self.assertFalse(self.competition.submit_bid(bid, now=1000.0))
        # Wrong batch rejected
        self.assertFalse(self.competition.submit_bid(
            self._bid("solver2", PRICE_2000_FP, batch_id=99), now=1000.0
        ))

    def test_bid_requires_valid_signature_and_bond(self):
        bid = self._bid("solver1", PRICE_2000_FP)
        bid.signature = "00" * 64
        self.assertFalse(self.competition.submit_bid(bid, now=1000.0))

        low_bond = self._bid("solver2", PRICE_2000_FP, bond=MIN_SOLVER_BOND - 1)
        self.assertFalse(self.competition.submit_bid(low_bond, now=1000.0))

        unregistered_key, unregistered = generate_keypair()
        commitment = IntentCommitment(1, 10**18, PRICE_2000_FP, 'INTERNAL',
                                      ActionType.BUY, BASE)
        bid = SolverBid(unregistered, 0, [commitment], {BASE: PRICE_2000_FP},
                        "", 10000)
        bid.signature = sign(unregistered_key, bid.signing_payload())
        self.assertFalse(self.competition.submit_bid(bid, now=1000.0))

    def test_winner_selection_requires_min_solvers(self):
        self.competition.submit_bid(self._bid("solver1", PRICE_2000_FP), now=1000.0)
        self.assertIsNone(self.competition.select_winning_bid(0, now=1100.0))
        self.competition.submit_bid(self._bid("solver2", PRICE_2000_FP), now=1000.0)
        winner = self.competition.select_winning_bid(0, now=1100.0)
        self.assertIsNotNone(winner)
        # Auction finalized: cannot select again
        self.assertIsNone(self.competition.select_winning_bid(0, now=1100.0))

    def test_better_price_wins(self):
        """A tighter (better for trader) BUY price scores higher."""
        self.competition.submit_bid(self._bid("solver1", PRICE_2000_FP), now=1000.0)
        self.competition.submit_bid(self._bid("solver2", PRICE_1900_FP),
                                    now=1000.0)
        winner = self.competition.select_winning_bid(
            0, now=1100.0, baseline_prices={BASE: PRICE_2000_FP}
        )
        self.assertIsNotNone(winner)
        self.assertEqual(winner.solver, self._address("solver2"))
        self.assertGreaterEqual(self.competition.price_improvement_history[-1], 0.0)
        self.assertLessEqual(self.competition.price_improvement_history[-1], 1.0)

    def test_worse_price_scores_zero_improvement(self):
        bid = self._bid("solver1", 3000 * 10**6, action=ActionType.BUY)
        score = self.competition._price_improvement_score(
            bid, {BASE: PRICE_2000_FP}
        )
        self.assertEqual(score, 0.0)

    def test_anti_monopoly_rotation(self):
        winners = []
        for batch_id in range(10):
            batch = Batch(batch_id=batch_id, intents=[], creation_time=1000.0,
                          state_root=b'test_root')
            self.competition.request_solver_bids(batch)
            for name in ("solver1", "solver2", "solver3"):
                self.competition.submit_bid(
                    self._bid(name, PRICE_2000_FP, batch_id=batch_id), now=1000.0
                )
            winner = self.competition.select_winning_bid(batch_id, now=1100.0)
            self.assertIsNotNone(winner)
            winners.append(winner.solver)
        self.assertGreater(len(set(winners)), 1)

    def test_identical_bids_are_not_a_cartel_penalty_but_are_flagged(self):
        bids = [self._bid(name, PRICE_2000_FP) for name in ("solver1", "solver2", "solver3")]
        # Different solvers/signatures -> distinct hashes -> no duplicate flag
        self.assertFalse(self.competition._detect_cartel_behavior(bids))

    def test_slash_solver(self):
        address = self._address("solver1")
        self.competition.slash_solver(address, 5000, "missed commitment")
        self.assertEqual(self.competition.solver_stakes[address], 5000)
        self.competition.slash_solver(address, 10**6, "over-slash")
        self.assertEqual(self.competition.solver_stakes[address], 0)


class TestStateManager(unittest.TestCase):
    """Tests for DeterministicStateManager class."""

    def setUp(self):
        self.manager = DeterministicStateManager(snapshot_interval=100)

    def test_apply_batch(self):
        delta = self.manager.apply_batch(
            batch_id=0,
            balance_changes={
                "0x123": {"ETH": 1000000000, "USDC": -2000000000},
                "0x456": {"ETH": -1000000000, "USDC": 2000000000},
            },
            intent_completions=[1, 2, 3],
            solver_stake_updates={"0xsolver1": 10000},
        )
        self.assertEqual(delta.batch_id, 0)
        self.assertIsNotNone(delta.new_state_root)
        self.assertEqual(self.manager.get_balance("0x123", "ETH"), 1000000000)
        self.assertEqual(self.manager.get_balance("0x456", "USDC"), 2000000000)
        self.assertEqual(self.manager.get_nonce("0x123"), 1)

    def test_duplicate_and_out_of_order_batches_rejected(self):
        self.manager.apply_batch(1, {"0x1": {"ETH": 10}}, [], {})
        with self.assertRaises(StateOrderError):
            self.manager.apply_batch(1, {"0x1": {"ETH": 10}}, [], {})
        with self.assertRaises(StateOrderError):
            self.manager.apply_batch(0, {"0x1": {"ETH": 10}}, [], {})

    def test_state_root_deterministic(self):
        balance_changes = {"0x123": {"ETH": 1000000000}}
        self.manager.apply_batch(0, balance_changes, [], {})
        root1 = self.manager.state_root

        other = DeterministicStateManager(snapshot_interval=100)
        other.apply_batch(0, balance_changes, [], {})
        self.assertEqual(root1, other.state_root)

        # Root must depend on content, not insertion order
        third = DeterministicStateManager(snapshot_interval=100)
        third.apply_batch(0, {"0x999": {"USDC": 1}, "0x123": {"ETH": 1000000000}}, [], {})
        fourth = DeterministicStateManager(snapshot_interval=100)
        fourth.apply_batch(0, {"0x123": {"ETH": 1000000000}, "0x999": {"USDC": 1}}, [], {})
        self.assertEqual(third.state_root, fourth.state_root)

    def test_delta_roundtrip(self):
        delta = self.manager.apply_batch(
            0, {"0x123": {"ETH": 5}}, [1, 2], {"solver": 10}, timestamp=42.5
        )
        restored = StateDelta.deserialize(delta.serialize())
        self.assertEqual(restored.batch_id, delta.batch_id)
        self.assertEqual(restored.timestamp, delta.timestamp)
        self.assertEqual(restored.balance_changes, delta.balance_changes)
        self.assertEqual(restored.intent_completions, delta.intent_completions)
        self.assertEqual(restored.solver_stake_updates, delta.solver_stake_updates)
        self.assertEqual(restored.new_state_root, delta.new_state_root)
        self.assertEqual(restored.nonce_updates, delta.nonce_updates)

    def test_state_reconstruction_from_event_log(self):
        for i in range(5):
            self.manager.apply_batch(
                i, {f"0x{i:03x}": {"ETH": 1000000000 * (i + 1)}}, [i], {}
            )
        original_root = self.manager.state_root
        original_balances = {
            addr: dict(assets) for addr, assets in self.manager.balances.items()
        }

        self.assertTrue(self.manager.reconstruct_state(4))
        self.assertEqual(self.manager.state_root, original_root)
        self.assertEqual(self.manager.compute_state_root(), original_root)
        self.assertEqual(self.manager.balances, original_balances)
        self.assertEqual(self.manager.nonces, {f"0x{i:03x}": 1 for i in range(5)})

        # Older height replay also verifies against its recorded root
        self.assertTrue(self.manager.reconstruct_state(2))
        self.assertEqual(self.manager.current_batch_id, 2)
        self.assertEqual(self.manager.get_balance("0x004", "ETH"), 0)

    def test_snapshot_roundtrip_and_fast_sync(self):
        manager = DeterministicStateManager(snapshot_interval=2)
        for i in range(5):
            manager.apply_batch(
                i, {f"0x{i:03x}": {"ETH": 100 * (i + 1)}}, [i], {"s": i}
            )
        snapshot = manager.snapshots[2]
        restored_snapshot = type(snapshot).deserialize(snapshot.serialize())
        original_root = manager.state_root
        self.assertTrue(manager.reconstruct_state(2))

        # A fresh node can sync from snapshot + deltas without genesis.
        fresh = DeterministicStateManager(snapshot_interval=2)
        fresh.snapshots[2] = restored_snapshot
        fresh.event_log = list(manager.event_log)
        fresh.current_batch_id = 4
        self.assertTrue(fresh.reconstruct_state(4))
        self.assertEqual(fresh.state_root, original_root)

    def test_tampered_snapshot_rejected(self):
        from apex_protocol.core.state.state_manager import CompressedSnapshot
        manager = DeterministicStateManager(snapshot_interval=1)
        manager.apply_batch(0, {"0x1": {"ETH": 10}}, [], {})
        snapshot = manager.snapshots[0]
        # Corrupt payload -> load must fail
        bad = CompressedSnapshot(
            height=snapshot.height,
            timestamp=snapshot.timestamp,
            state_root=snapshot.state_root,
            compressed_data=b"not-valid-zlib",
            merkle_proofs={},
        )
        with self.assertRaises(Exception):
            manager._load_snapshot(bad)
        # Valid payload with mismatched root -> load must fail
        wrong_root = CompressedSnapshot(
            height=snapshot.height,
            timestamp=snapshot.timestamp,
            state_root=b"\x00" * 32,
            compressed_data=snapshot.compressed_data,
            merkle_proofs={},
        )
        with self.assertRaises(StateOrderError):
            manager._load_snapshot(wrong_root)

    def test_verify_state_integrity(self):
        self.manager.apply_batch(0, {"0x1": {"ETH": 10}}, [], {})
        self.assertTrue(self.manager.verify_state_integrity(self.manager.state_root))
        self.assertFalse(self.manager.verify_state_integrity(b"0" * 32))

    def test_reconstruct_invalid_height(self):
        self.manager.apply_batch(0, {"0x1": {"ETH": 10}}, [], {})
        self.assertFalse(self.manager.reconstruct_state(99))
        self.assertFalse(self.manager.reconstruct_state(-1))


class TestCanonicalEncoding(unittest.TestCase):
    """Tests for canonical encoding guarantees."""

    def test_key_order_independent(self):
        self.assertEqual(
            canonical_bytes({"b": 1, "a": [2, {"z": 1, "y": 2}]}),
            canonical_bytes({"a": [2, {"y": 2, "z": 1}], "b": 1}),
        )


if __name__ == '__main__':
    unittest.main()
