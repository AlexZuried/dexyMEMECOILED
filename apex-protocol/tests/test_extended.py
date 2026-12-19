"""
APEX Protocol - Extended Tests

Covers the structural rewires: L1-anchored slots, threshold-encrypted intents,
VCG solver auctions, clearing validity proofs/receipts, netting, liquidation
backstop, watcher monitor, SDK, and deterministic simulation.
"""

import hashlib
import random
import time
import unittest

from apex_protocol.client.sdk import IntentBuilder, build_intent, verify_receipt_signature
from apex_protocol.core.batch.auction import Batch, BatchAuctionEngine
from apex_protocol.core.clearing.proof import (
    build_receipt,
    verify_receipt,
)
from apex_protocol.core.encoding import PRICE_SCALE, canonical_bytes
from apex_protocol.core.intent.envelope import seal_trading_intent, open_trading_intent
from apex_protocol.core.intent.intent import ActionType, IntentCommitment, TradingIntent
from apex_protocol.core.matching.netting import (
    netting_graph,
    netting_ratio,
    residual_exposure,
)
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.receipts import build_intent_receipts, verify_intent_receipt
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.network.encryption.threshold import (
    CommitteeMember,
    ThresholdCommittee,
    deal_slot_secret,
    make_committee,
    open_intent,
    seal_intent,
)
from apex_protocol.solver.competition.solver_competition import SolverCompetition
from apex_protocol.solver.competition.vcg import VCGCommitment, VCGAuction
from apex_protocol.solver.liquidation.engine import LiquidationEngine, dutch_floor_price_fp
from apex_protocol.utils.crypto import generate_keypair, sign
from apex_protocol.watcher.monitoring.monitor import WatcherMonitor

BASE = ("ETH", "USDC")
PRICE_2000_FP = 2000 * 10**6   # 2000 USDC (6dp) per 1 ETH (18dp)
PRICE_1900_FP = 1900 * 10**6
ONE_ETH = 10**18
TWO_THOUSAND_USDC = 2000 * 10**6


def make_intent(key, address, action, amount_in, min_out, nonce=1, deadline=10**9,
                stake=100, priority=False):
    intent = TradingIntent(
        trader=address, intent_id=nonce, action=action, asset_pair=BASE,
        amount_in=amount_in, min_amount_out=min_out, deadline=deadline,
        stake_deposit=stake, signature="", nonce=nonce, priority=priority,
    )
    intent.signature = sign(key, intent.signing_payload())
    return intent


class TestSlotContext(unittest.TestCase):
    def test_deterministic_slot_and_seed(self):
        ctx = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=100.0)
        ctx2 = SlotContext(l1_height=42, l1_hash="AB" * 32, l1_timestamp=99.0)
        self.assertEqual(ctx.slot_id, ctx2.slot_id)  # case-insensitive hash
        self.assertEqual(ctx.derive_committee_seed(epoch_size=5),
                         ctx2.derive_committee_seed(epoch_size=5))
        other = SlotContext(l1_height=43, l1_hash="ab" * 32, l1_timestamp=100.0)
        self.assertNotEqual(ctx.slot_id, other.slot_id)
        self.assertEqual(ctx.slot_time, 100.0)

    def test_validation(self):
        with self.assertRaises(ValueError):
            SlotContext(l1_height=-1, l1_hash="ab", l1_timestamp=0.0)
        with self.assertRaises(ValueError):
            SlotContext(l1_height=1, l1_hash="", l1_timestamp=0.0)
        ctx = SlotContext(1, "ab", 0.0)
        with self.assertRaises(ValueError):
            ctx.derive_committee_seed(epoch_size=0)


class TestThresholdEncryption(unittest.TestCase):
    def setUp(self):
        self.slot_id = 12345
        self.committee, self.members, self.slot_secret = deal_slot_secret(
            self.slot_id, 5, 3)

    def test_threshold_decrypt_and_commitment(self):
        key, address = generate_keypair()
        intent = make_intent(key, address, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH)
        payload = canonical_bytes(intent.to_dict())
        slot_secret = self.slot_secret
        sealed = seal_intent(payload, self.slot_id, slot_secret, nonce=b"n" * 16)

        # Opening with the correct secret works and matches the commitment
        self.assertEqual(open_intent(sealed, self.slot_id, slot_secret), payload)
        with self.assertRaises(ValueError):
            open_intent(sealed, self.slot_id + 1, slot_secret)

        # Committee requires threshold shares before decrypting
        released = [self.committee.release_share(m.address) for m in self.members[:2]]
        with self.assertRaises(PermissionError):
            self.committee.decrypt(sealed, released)
        released.append(self.committee.release_share(self.members[2].address))
        self.assertEqual(self.committee.decrypt(sealed, released), payload)

    def test_wrong_secret_fails_commitment(self):
        payload = b'{"hello":"world"}'
        sealed = seal_intent(payload, self.slot_id,
                             b"secret-one-00000000000000000000000", nonce=b"n" * 16)
        with self.assertRaises(ValueError):
            open_intent(sealed, self.slot_id, b"secret-two-00000000000000000000000")
        self.committee.release_all()
        with self.assertRaises(ValueError):
            self.committee.decrypt(sealed)

    def test_share_binding_and_unknown_member(self):
        self.assertIsNone(self.committee.release_share("unknown-member"))
        member = self.members[0]
        share = self.committee.release_share(member.address)
        self.assertEqual(share, (member.x, member.share))
        with self.assertRaises(PermissionError):
            self.committee.reconstruct_secret()

    def test_any_threshold_subset_reconstructs_same_secret(self):
        from apex_protocol.network.encryption.threshold import _lagrange_at_zero
        for subset in (self.members[:3], self.members[1:4], self.members[2:]):
            self.assertEqual(
                _lagrange_at_zero([(m.x, m.share) for m in subset]).to_bytes(32, "big"),
                self.slot_secret,
            )

    def test_insufficient_shares_cannot_guess_secret(self):
        from apex_protocol.network.encryption.threshold import _lagrange_at_zero
        m = self.members
        partial = _lagrange_at_zero([(m[0].x, m[0].share), (m[1].x, m[1].share)])
        self.assertNotEqual(partial.to_bytes(32, "big"), self.slot_secret)

    def test_envelope_roundtrip(self):
        key, address = generate_keypair()
        intent = make_intent(key, address, ActionType.SELL, ONE_ETH, PRICE_1900_FP * ONE_ETH // PRICE_SCALE)
        secret = hashlib.sha256(b"slot-secret").digest()
        envelope = seal_trading_intent(intent, self.slot_id, secret)
        self.assertEqual(envelope.commitment(), envelope.envelope.commitment)
        restored = open_trading_intent(envelope, self.slot_id, secret)
        self.assertEqual(restored.hash(), intent.hash())
        self.assertEqual(restored.signature, intent.signature)


class TestVCG(unittest.TestCase):
    def setUp(self):
        self.auction = VCGAuction(batch_id=7, min_solvers=2)
        self.keys = {}
        for name in ("solverA", "solverB", "solverC"):
            key, address = generate_keypair()
            self.keys[name] = (key, address)

    def _bid(self, name, surplus, fee, bond=10000, batch_id=7):
        key, address = self.keys[name]
        bid = VCGCommitment(
            solver=address, batch_id=batch_id, claimed_surplus_fp=surplus,
            fee_fp=fee, bond=bond, signature="", timestamp=0.0,
        )
        object.__setattr__(bid, "signature", sign(key, bid.signing_payload()))
        return bid

    def test_truthful_auction_worked_example(self):
        """Matches the worked example in docs/ECONOMICS.md."""
        bid_a = self._bid("solverA", surplus=100, fee=10)  # net 90
        bid_b = self._bid("solverB", surplus=100, fee=15)  # net 85
        self.assertIsNone(self.auction.submit(bid_a))
        self.assertIsNone(self.auction.submit(bid_b))
        outcome = self.auction.clear()
        self.assertIsNotNone(outcome.winner)
        self.assertEqual(outcome.winner.solver, self.keys["solverA"][1])
        self.assertEqual(outcome.clearing_net_surplus_fp, 85)
        self.assertEqual(outcome.winner_profit_fp, 5)

    def test_validation_and_min_solvers(self):
        import dataclasses
        bad_sig = dataclasses.replace(self._bid("solverA", 100, 10), signature="00" * 64)
        self.assertEqual(self.auction.submit(bad_sig), "invalid signature")
        self.assertIsNone(self.auction.submit(self._bid("solverA", 100, 10)))
        # Wrong batch rejected
        wrong = self._bid("solverB", 100, 10, batch_id=8)
        self.assertEqual(self.auction.submit(wrong), "wrong batch")
        # Duplicate solver rejected
        self.assertEqual(self.auction.submit(self._bid("solverA", 100, 10)),
                         "duplicate solver")
        # One bid only -> no clear
        outcome = self.auction.clear()
        self.assertIsNone(outcome.winner)
        self.assertIn("need 2 bids", outcome.reason)
        # Finalized auction rejects new bids
        self.assertEqual(self.auction.submit(self._bid("solverC", 50, 1)),
                         "auction finalized")

    def test_integration_with_solver_competition(self):
        comp = SolverCompetition(min_solvers=2)
        for name in ("solverA", "solverB"):
            _, address = self.keys[name]
            comp.register_solver(address, 10000)
        comp.open_vcg_auction(7)
        self.assertIsNone(comp.submit_vcg_bid(self._bid("solverA", 100, 10)))
        self.assertIsNone(comp.submit_vcg_bid(self._bid("solverB", 100, 15)))
        outcome = comp.clear_vcg_auction(7)
        self.assertEqual(outcome.winner.solver, self.keys["solverA"][1])

    def test_epoch_surplus_and_anomaly(self):
        comp = SolverCompetition(min_solvers=2)
        comp.record_epoch_surplus("solverA", 1000)
        comp.record_epoch_surplus("solverB", 10)
        self.assertTrue(any("solverA" in a for a in comp.surplus_anomaly_alerts))
        self.assertFalse(comp.within_epoch_cap("solverA", 500))
        self.assertTrue(comp.within_epoch_cap("solverB", 500))
        comp.advance_epoch()
        self.assertTrue(comp.within_epoch_cap("solverA", 500))


class TestClearingProofAndReceipts(unittest.TestCase):
    def setUp(self):
        self.engine = BatchAuctionEngine(batch_window_ms=200)
        self.buy_key, self.buyer = generate_keypair()
        self.sell_key, self.seller = generate_keypair()
        self.buy = make_intent(self.buy_key, self.buyer, ActionType.BUY,
                               TWO_THOUSAND_USDC, ONE_ETH, nonce=1)
        self.sell = make_intent(self.sell_key, self.seller, ActionType.SELL,
                                ONE_ETH, PRICE_1900_FP, nonce=2)
        self.engine.add_intent(self.buy)
        self.engine.add_intent(self.sell)
        self.batch = self.engine.collect_intents(1000.0)
        self.result = self.engine.compute_clearing_prices(self.batch)
        self.intents = {self.buy.intent_id: self.buy, self.sell.intent_id: self.sell}

    def test_receipt_verifies_and_detects_tampering(self):
        state = DeterministicStateManager(snapshot_interval=100)
        delta = state.apply_batch(0, self.result.balance_changes,
                                  [e.intent_id for e in self.result.executions], {})
        receipt = build_receipt(self.result, state_root=delta.new_state_root,
                                solver="0xsolver")
        outcome = verify_receipt(receipt, self.result, self.intents,
                                 expected_state_root=delta.new_state_root)
        self.assertTrue(outcome.valid, outcome.errors)

        # Tamper clearing price -> receipt mismatch errors
        tampered_price = self.result.clearing_prices_fp[BASE] + PRICE_SCALE
        bad = type(receipt)(
            batch_id=receipt.batch_id,
            clearing_prices_fp={BASE: tampered_price},
            total_base_volume=receipt.total_base_volume,
            total_quote_volume=receipt.total_quote_volume,
            state_root=b"\x00" * 32,
            clearing_hash=receipt.clearing_hash,
            solver=receipt.solver,
        )
        bad_outcome = verify_receipt(bad, self.result, self.intents,
                                     expected_state_root=delta.new_state_root)
        self.assertFalse(bad_outcome.valid)
        self.assertTrue(any("state root" in e for e in bad_outcome.errors))
        self.assertTrue(any("non-uniform price" in e or "clearing price" in e
                            for e in bad_outcome.errors))

    def test_intent_receipts_and_signature(self):
        state = DeterministicStateManager(snapshot_interval=100)
        delta = state.apply_batch(0, self.result.balance_changes, [], {})
        receipt = build_receipt(self.result, delta.new_state_root)
        receipts = build_intent_receipts(
            self.result.executions, 0, "0xsolver",
            delta.new_state_root, receipt.clearing_hash,
        )
        self.assertEqual(set(receipts), {1, 2})
        for intent_id, r in receipts.items():
            self.assertTrue(verify_intent_receipt(r, receipt, self.result))
            restored = type(r).from_dict(r.to_dict())
            self.assertEqual(restored.digest(), r.digest())
        solver_key, solver = generate_keypair()
        sig = sign(solver_key, receipts[1].digest())
        self.assertTrue(verify_receipt_signature(solver, receipts[1], sig))

    def test_settlement_obligations_and_gross_volume(self):
        from apex_protocol.core.matching.netting import (
            gross_volume, settlement_obligations,
        )
        obligations = settlement_obligations(self.result.executions)
        self.assertEqual(residual_exposure(obligations), {})
        self.assertEqual(gross_volume(self.result.executions), ONE_ETH)
        # obligations net across pairs: each participant appears once
        for assets in obligations.values():
            self.assertTrue(all(v != 0 for v in assets.values()))

    def test_netting_graph(self):
        netting = netting_graph(self.result.executions)
        self.assertEqual(residual_exposure(netting), {})
        self.assertEqual(netting_ratio(self.result.executions), 1.0)
        for asset in ("ETH", "USDC"):
            self.assertEqual(sum(assets.get(asset, 0) for assets in netting.values()), 0)

    def test_watcher_monitor_alerts(self):
        monitor = WatcherMonitor()
        state_root = hashlib.sha256(b"root").digest()
        receipt = build_receipt(self.result, state_root)
        alerts = monitor.inspect(receipt, self.result, self.intents,
                                 expected_state_root=state_root)
        self.assertEqual(alerts, [])
        alerts = monitor.inspect(receipt, self.result, self.intents,
                                 expected_state_root=b"\x00" * 32)
        self.assertTrue(alerts)
        self.assertEqual(alerts[0].kind, "clearing-invalid")
        self.assertIsNotNone(monitor.inspect_state_root(0, b"\x00" * 32, state_root))


class TestLiquidation(unittest.TestCase):
    def test_dutch_floor_decay_and_clamp(self):
        start = 2000 * 10**6
        self.assertEqual(dutch_floor_price_fp(start, 0, 50), start)
        self.assertLess(dutch_floor_price_fp(start, 10, 50), start)
        self.assertEqual(dutch_floor_price_fp(start, 10_000, 50, min_price_fp=7), 7)
        with self.assertRaises(ValueError):
            dutch_floor_price_fp(0, 1)

    def test_backstop_intent_is_ordinary_priority_intent(self):
        engine = LiquidationEngine(backstop_slots=5, decay_bps_per_slot=50)
        key, address = generate_keypair()
        self.assertIsNone(engine.backstop_intent(
            address, BASE, 2000 * 10**6, elapsed_slots=4,
            amount_in=ONE_ETH, deadline=10**9, nonce=1, signature="sig",
        ))
        intent = engine.backstop_intent(
            address, BASE, 2000 * 10**6, elapsed_slots=10,
            amount_in=ONE_ETH, deadline=10**9, nonce=1, signature="sig",
        )
        self.assertIsNotNone(intent)
        self.assertEqual(intent.action, ActionType.LIQUIDATE)
        self.assertTrue(intent.priority)
        self.assertGreater(intent.min_amount_out, 0)

    def test_liquidation_intent_clears_in_normal_batch(self):
        engine = BatchAuctionEngine(batch_window_ms=200)
        key, address = generate_keypair()
        buyer_key, buyer = generate_keypair()
        liq_key, liq_addr = generate_keypair()
        buy = make_intent(buyer_key, buyer, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=1)
        liq = make_intent(liq_key, liq_addr, ActionType.LIQUIDATE, ONE_ETH,
                          PRICE_1900_FP, nonce=2, priority=True)
        engine.add_intent(buy)
        engine.add_intent(liq)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        self.assertEqual(len(result.executions), 2)


class TestSDKAndDeterminism(unittest.TestCase):
    def test_intent_builder_and_verify(self):
        key, _ = generate_keypair()
        builder = IntentBuilder(key)
        intent = builder.buy(BASE, TWO_THOUSAND_USDC, ONE_ETH, deadline=10**9, nonce=3)
        self.assertTrue(intent.verify_signature())
        intent2 = build_intent(key, ActionType.SELL, BASE, ONE_ETH,
                               PRICE_1900_FP, deadline=10**9, nonce=4)
        self.assertTrue(intent2.verify_signature())

    def test_clearing_independent_of_gossip_order_and_partitions(self):
        """Same intent set delivered in shuffled order clears identically."""
        key_a, addr_a = generate_keypair()
        key_b, addr_b = generate_keypair()
        key_c, addr_c = generate_keypair()
        intents = [
            make_intent(key_a, addr_a, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=1),
            make_intent(key_a, addr_a, ActionType.BUY, 1500 * 10**6,
                        ONE_ETH * 3 // 4, nonce=2),
            make_intent(key_b, addr_b, ActionType.SELL, ONE_ETH, PRICE_1900_FP, nonce=1),
            make_intent(key_c, addr_c, ActionType.SELL, ONE_ETH,
                        PRICE_1950_FP := 1950 * 10**6, nonce=1),
        ]
        outcomes = []
        rng = random.Random(7)
        for _ in range(5):
            shuffled = list(intents)
            rng.shuffle(shuffled)
            engine = BatchAuctionEngine(batch_window_ms=200)
            for intent in shuffled:
                engine.add_intent(intent)
            result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
            outcomes.append((
                result.clearing_prices_fp,
                sorted((e.intent_id, e.trader, e.executed_amount, e.quote_amount)
                       for e in result.executions),
                result.total_base_volume,
                result.total_quote_volume,
            ))
        for outcome in outcomes[1:]:
            self.assertEqual(outcome, outcomes[0])


if __name__ == '__main__':
    unittest.main()


class TestHardeningLimits(unittest.TestCase):
    """Tests for the limit fixes added in the hardening pass."""

    def test_seal_requires_nonce_and_rejects_reuse_in_pool(self):
        from apex_protocol.core.intent.envelope import SlotEnvelopePool, seal_trading_intent
        from apex_protocol.network.encryption.threshold import seal_intent
        key, address = generate_keypair()
        intent = make_intent(key, address, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH)
        secret = hashlib.sha256(b"slot-secret").digest()

        with self.assertRaises(TypeError):
            seal_intent(canonical_bytes(intent.to_dict()), 1, secret)  # nonce now required

        env_a = seal_trading_intent(intent, 1, secret)
        self.assertGreaterEqual(len(env_a.envelope.nonce), 16)
        env_b = seal_trading_intent(intent, 1, secret)
        self.assertNotEqual(env_a.envelope.nonce, env_b.envelope.nonce)

        other_intent = make_intent(key, address, ActionType.SELL, ONE_ETH,
                                   PRICE_1900_FP, nonce=2)
        env_c = seal_trading_intent(other_intent, 1, secret)
        env_d = seal_trading_intent(make_intent(key, address, ActionType.BUY,
                                                TWO_THOUSAND_USDC, ONE_ETH, nonce=3),
                                    1, secret)

        pool = SlotEnvelopePool(slot_id=1, max_envelopes=2)
        self.assertIsNone(pool.add(env_a))
        self.assertEqual(pool.add(env_a), "nonce reuse")
        self.assertEqual(pool.add(env_b), "duplicate intent")
        self.assertIsNone(pool.add(env_c))
        self.assertEqual(pool.add(env_d), "slot envelope cap reached")

    def test_same_nonce_different_plaintext_has_different_keystream(self):
        """Synthetic-IV binding: nonce reuse alone does not leak XOR plaintext."""
        from apex_protocol.network.encryption.threshold import seal_intent
        secret = hashlib.sha256(b"slot-secret").digest()
        nonce = b"r" * 16
        a = seal_intent(b"alpha-plaintext", 1, secret, nonce=nonce)
        b = seal_intent(b"bravo-plaintext", 1, secret, nonce=nonce)
        xor_cipher = bytes(x ^ y for x, y in zip(a.ciphertext, b.ciphertext))
        xor_plain = bytes(
            x ^ y for x, y in zip(b"alpha-plaintext", b"bravo-plaintext")
        )
        self.assertNotEqual(xor_cipher, xor_plain)

    def test_receipt_rejects_non_optimal_price_and_incomplete_cross(self):
        import dataclasses
        from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
        from apex_protocol.core.batch.auction import ClearingResult, Execution
        from apex_protocol.core.state.state_manager import DeterministicStateManager

        engine = BatchAuctionEngine(batch_window_ms=200)
        buy_key, buyer = generate_keypair()
        sell_key, seller = generate_keypair()
        buy = make_intent(buy_key, buyer, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=1)
        sell = make_intent(sell_key, seller, ActionType.SELL, ONE_ETH,
                           PRICE_1900_FP, nonce=2)
        engine.add_intent(buy)
        engine.add_intent(sell)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        intents = {1: buy, 2: sell}

        state = DeterministicStateManager()
        delta = state.apply_batch(0, result.balance_changes, [1, 2], {})
        good_receipt = build_receipt(result, delta.new_state_root)
        self.assertTrue(verify_receipt(good_receipt, result, intents,
                                       delta.new_state_root).valid)

        # Non-optimal price (buyer limit instead of optimum) must fail.
        bad_price = 2000 * 10**6
        fixed_execs = [
            dataclasses.replace(e, execution_price_fp=bad_price,
                                quote_amount=bad_price)
            for e in result.executions
        ]
        bad_result = dataclasses.replace(
            result, executions=fixed_execs,
            clearing_prices_fp={BASE: bad_price},
        )
        bad_result = dataclasses.replace(
            bad_result,
            state_delta=engine._compute_state_delta(result.batch_id, fixed_execs),
            balance_changes=engine._compute_balance_changes(fixed_execs),
        )
        bad_receipt = build_receipt(bad_result, delta.new_state_root)
        outcome = verify_receipt(bad_receipt, bad_result, intents, delta.new_state_root)
        self.assertFalse(outcome.valid)
        self.assertTrue(any("volume-maximizing" in e for e in outcome.errors))

        # Crossing book with zero executions must fail.
        empty_result = dataclasses.replace(
            result, executions=[], clearing_prices_fp={},
            state_delta=engine._compute_state_delta(result.batch_id, []),
            balance_changes={},
        )
        empty_receipt = build_receipt(empty_result, delta.new_state_root)
        outcome = verify_receipt(empty_receipt, empty_result, intents,
                                 delta.new_state_root)
        self.assertFalse(outcome.valid)
        self.assertTrue(any("crossing book" in e for e in outcome.errors))

    def test_receipt_verifier_fails_closed_on_missing_intents_and_totals(self):
        """A missing intent, or a forged volume total, must never verify."""
        import dataclasses
        from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
        from apex_protocol.core.state.state_manager import DeterministicStateManager

        engine = BatchAuctionEngine(batch_window_ms=200)
        buy_key, buyer = generate_keypair()
        sell_key, seller = generate_keypair()
        buy = make_intent(buy_key, buyer, ActionType.BUY, TWO_THOUSAND_USDC,
                          ONE_ETH, nonce=1)
        sell = make_intent(sell_key, seller, ActionType.SELL, ONE_ETH,
                           PRICE_1900_FP, nonce=2)
        engine.add_intent(buy)
        engine.add_intent(sell)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        intents = {1: buy, 2: sell}

        state = DeterministicStateManager()
        delta = state.apply_batch(0, result.balance_changes, [1, 2], {})
        receipt = build_receipt(result, delta.new_state_root)
        self.assertTrue(verify_receipt(receipt, result, intents,
                                       delta.new_state_root).valid)

        # An empty intent map skips every limit check if the verifier treats a
        # missing intent as "nothing to check". It must fail closed instead.
        outcome = verify_receipt(receipt, result, {}, delta.new_state_root)
        self.assertFalse(outcome.valid, "empty intent map must not verify")
        self.assertTrue(any("unknown intent" in e for e in outcome.errors))

        # A partial map (one intent withheld) must also fail closed.
        outcome = verify_receipt(receipt, result, {1: buy}, delta.new_state_root)
        self.assertFalse(outcome.valid)
        self.assertTrue(any("unknown intent" in e for e in outcome.errors))

        # A receipt that lies about its volume totals must be rejected even
        # though prices, executions, and the state root are all correct.
        lied = dataclasses.replace(receipt, total_base_volume=receipt.total_base_volume + 1)
        outcome = verify_receipt(lied, result, intents, delta.new_state_root)
        self.assertFalse(outcome.valid, "tampered base total must be rejected")
        self.assertTrue(any("base volume" in e for e in outcome.errors))
        lied = dataclasses.replace(receipt, total_quote_volume=receipt.total_quote_volume + 1)
        outcome = verify_receipt(lied, result, intents, delta.new_state_root)
        self.assertFalse(outcome.valid, "tampered quote total must be rejected")
        self.assertTrue(any("quote volume" in e for e in outcome.errors))

        # Forging the result's totals and rebuilding the receipt to match is
        # caught by comparing the totals against the executions themselves.
        forged_result = dataclasses.replace(
            result, total_base_volume=result.total_base_volume + 1
        )
        forged_receipt = build_receipt(forged_result, delta.new_state_root)
        outcome = verify_receipt(forged_receipt, forged_result, intents,
                                 delta.new_state_root)
        self.assertFalse(outcome.valid)
        self.assertTrue(any("!= executions" in e for e in outcome.errors))

    def test_expired_intents_never_clear(self):
        engine = BatchAuctionEngine(batch_window_ms=200)
        key, addr = generate_keypair()
        expired = make_intent(key, addr, ActionType.BUY, TWO_THOUSAND_USDC,
                              ONE_ETH, nonce=1, deadline=1)
        engine.add_intent(expired)
        self.assertIsNone(engine.collect_intents(1000.0))
        self.assertEqual(engine.rejected_intents, [(1, "deadline expired")])

    def test_validator_gate_consumes_nonces(self):
        from apex_protocol.core.intent.intent import IntentValidator
        validator = IntentValidator(base_stake=10)
        engine = BatchAuctionEngine(batch_window_ms=200, validator=validator)
        buy_key, buyer = generate_keypair()
        sell_key, seller = generate_keypair()
        buy = make_intent(buy_key, buyer, ActionType.BUY, TWO_THOUSAND_USDC,
                          ONE_ETH, nonce=1, stake=100)
        sell = make_intent(sell_key, seller, ActionType.SELL, ONE_ETH,
                           PRICE_1900_FP, nonce=2, stake=100)
        engine.add_intent(buy)
        engine.add_intent(sell)
        batch = engine.collect_intents(1000.0)
        self.assertIsNotNone(batch)
        # Replaying the same nonce is rejected at the next slot boundary
        engine2 = BatchAuctionEngine(batch_window_ms=200, validator=validator)
        replayed = make_intent(buy_key, buyer, ActionType.BUY, TWO_THOUSAND_USDC,
                               ONE_ETH, nonce=1, stake=100)
        engine2.add_intent(replayed)
        self.assertIsNone(engine2.collect_intents(1000.0))
        self.assertTrue(any("Duplicate nonce" in reason
                            for _, reason in engine2.rejected_intents))

    def test_priority_liquidation_gets_precedence_at_same_limit(self):
        engine = BatchAuctionEngine(batch_window_ms=200)
        buy_key, buyer = generate_keypair()
        ordinary_key, ordinary = generate_keypair()
        liq_key, liq = generate_keypair()
        # Buyer only wants half; two sellers at the same limit compete.
        buy = make_intent(buy_key, buyer, ActionType.BUY, 1000 * 10**6,
                          ONE_ETH // 2, nonce=1)
        ordinary_sell = make_intent(ordinary_key, ordinary, ActionType.SELL,
                                    ONE_ETH, PRICE_1900_FP, nonce=2)
        liq_sell = make_intent(liq_key, liq, ActionType.LIQUIDATE,
                               ONE_ETH, PRICE_1900_FP, nonce=3, priority=True)
        engine.add_intent(buy)
        engine.add_intent(ordinary_sell)
        engine.add_intent(liq_sell)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        filled_ids = {e.intent_id for e in result.executions
                      if e.action != ActionType.BUY}
        self.assertIn(liq_sell.intent_id, filled_ids)
        self.assertNotIn(ordinary_sell.intent_id, filled_ids)

    def test_solvency_enforcement_and_bounded_history(self):
        from apex_protocol.core.state.state_manager import StateOrderError
        strict = DeterministicStateManager(require_solvency=True,
                                           completed_intents_limit=2)
        with self.assertRaises(ValueError):
            strict.apply_batch(0, {"0xdead": {"ETH": -10**18}}, [], {})
        strict.apply_batch(0, {"0xdead": {"ETH": 10**18}}, [1, 2, 3], {})
        self.assertEqual(len(strict.completed_intents), 2)
        # completed intents are stored as string keys so replay/serialization
        # cannot coerce them
        self.assertIn("3", strict.completed_intents)

    def test_event_log_pruning_keeps_reconstruction_working(self):
        # 23 batches with snapshots every 2 -> 12 snapshots, only last 10 kept
        # so the earliest retained snapshot is height 4.
        state = DeterministicStateManager(snapshot_interval=2)
        for i in range(23):
            state.apply_batch(i, {f"0x{i}": {"ETH": 10 * (i + 1)}}, [i], {})
        expected_root = state.state_root
        earliest_snapshot = min(state.snapshots.keys())
        self.assertEqual(earliest_snapshot, 4)
        removed = state.prune_event_log()
        self.assertGreater(removed, 0)
        self.assertTrue(all(bid >= earliest_snapshot for bid, _ in state.event_log))
        # Still reconstructible to the latest height from the retained snapshot
        self.assertTrue(state.reconstruct_state(22))
        self.assertEqual(state.state_root, expected_root)
        # ...and to an intermediate height using snapshot 20 + delta 21
        self.assertTrue(state.reconstruct_state(21))
        self.assertEqual(state.current_batch_id, 21)
        # Pruning with no snapshots is a no-op
        fresh = DeterministicStateManager(snapshot_interval=100)
        fresh.apply_batch(0, {"0x1": {"ETH": 1}}, [], {})
        self.assertEqual(fresh.prune_event_log(), 0)

    def test_state_merkle_proofs_and_batch_state_root_provider(self):
        from apex_protocol.core.state.state_manager import (
            build_state_tree, verify_state_proof,
        )
        state = DeterministicStateManager()
        state.apply_batch(1, {"0x1": {"ETH": 10, "USDC": 5}, "0x2": {"ETH": 2}},
                          [1], {})
        state.apply_batch(2, {"0x3": {"ETH": 7}}, [2], {})
        root = build_state_tree(state).root
        proofs = state._generate_merkle_proofs()
        self.assertTrue(proofs)
        for key, proof in proofs.items():
            self.assertTrue(verify_state_proof(state, key, proof, root))
        # tampered proof fails
        key, proof = next(iter(proofs.items()))
        bad = bytes([proof[0] ^ 1]) + proof[1:]
        self.assertFalse(verify_state_proof(state, key, bad, root))

        # Batch caries the provider's real state root
        engine = BatchAuctionEngine(
            batch_window_ms=200,
            state_root_provider=lambda: state.state_root,
        )
        key_pair, addr = generate_keypair()
        engine.add_intent(make_intent(key_pair, addr, ActionType.BUY,
                                      TWO_THOUSAND_USDC, ONE_ETH, nonce=1))
        engine.add_intent(make_intent(key_pair, addr, ActionType.SELL, ONE_ETH,
                                      PRICE_1900_FP, nonce=2))
        batch = engine.collect_intents(1000.0)
        self.assertEqual(batch.state_root, state.state_root)

    def test_min_price_floor_blocks_dust_clearing(self):
        engine = BatchAuctionEngine(batch_window_ms=200,
                                    min_price_fp=1000 * 10**6)
        key, addr = generate_keypair()
        # BUY limit = 1*1e18/1e18 = 1 fp; SELL limit = ceil(1*1e18/1e18) = 1 fp
        buy = make_intent(key, addr, ActionType.BUY, 1, 10**18, nonce=1)
        sell = make_intent(key, addr, ActionType.SELL, 10**18, 1, nonce=2)
        engine.add_intent(buy)
        engine.add_intent(sell)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        self.assertEqual(result.executions, [])
        self.assertEqual(len(result.unmatched_intents), 2)

    def test_slash_is_idempotent_with_evidence_id(self):
        comp = SolverCompetition(min_solvers=2)
        comp.register_solver("solver", 1000)
        self.assertEqual(comp.slash_solver("solver", 400, "miss", evidence_id="alert-1"), 400)
        self.assertEqual(comp.slash_solver("solver", 400, "miss", evidence_id="alert-1"), 0)
        self.assertEqual(comp.solver_stakes["solver"], 600)
        self.assertEqual(comp.slash_solver("solver", 400, "miss", evidence_id="alert-2"), 400)
        self.assertEqual(comp.solver_stakes["solver"], 200)

    def test_intent_cap_bounds_pending_pool(self):
        engine = BatchAuctionEngine(batch_window_ms=200, max_intents_per_batch=2)
        key, addr = generate_keypair()
        intents = [make_intent(key, addr, ActionType.BUY, TWO_THOUSAND_USDC,
                               ONE_ETH, nonce=i) for i in (1, 2, 3)]
        self.assertTrue(engine.add_intent(intents[0]))
        self.assertTrue(engine.add_intent(intents[1]))
        self.assertFalse(engine.add_intent(intents[2]))
        batch = engine.collect_intents(1000.0)
        self.assertEqual(len(batch.intents), 2)

    def test_netting_ratio_with_external_residual(self):
        from apex_protocol.core.matching.netting import netting_ratio
        engine = BatchAuctionEngine(batch_window_ms=200)
        buy_key, buyer = generate_keypair()
        sell_key, seller = generate_keypair()
        engine.add_intent(make_intent(buy_key, buyer, ActionType.BUY,
                                      TWO_THOUSAND_USDC, ONE_ETH, nonce=1))
        engine.add_intent(make_intent(sell_key, seller, ActionType.SELL,
                                      ONE_ETH, PRICE_1900_FP, nonce=2))
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        self.assertEqual(netting_ratio(result.executions), 1.0)
        self.assertAlmostEqual(
            netting_ratio(result.executions, external_volume=10**18 // 2),
            2 / 3,
        )
        self.assertEqual(netting_ratio([]), 0.0)
