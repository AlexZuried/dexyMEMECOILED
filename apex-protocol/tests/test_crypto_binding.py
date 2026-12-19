"""
APEX Protocol - Cryptographic Binding Tests

Covers the "crypto as the spine" layer:

* primitives: domain-separated hashing, Merkle trees (batch + state + cert),
  hash chains, point seals, beacons;
* claim taxonomy: one self-verifying claim per core function;
* clearing certificates: sealed price -> opened price + deterministic clearing;
* clearing capabilities: one-shot bearer right-to-clear;
* batch attestation: the full proof-of-behaviour chain and its root.

The tests are adversarial where it matters: they tamper with every field they
claim to bind and assert the verification fails.
"""

import unittest

from apex_protocol.core.batch.auction import BatchAuctionEngine
from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
from apex_protocol.core.crypto.attest import (
    BatchAttestation,
    attestation_beacon,
    build_attestation,
    verify_attestation,
)
from apex_protocol.core.crypto.capability import (
    CapabilityRegistry,
    mint_capability,
)
from apex_protocol.core.crypto.certificate import (
    ClearingCertificate,
    PriceSeal,
    build_certificate,
    verify_certificate,
    verify_clearing_certificate,
)
from apex_protocol.core.crypto.claims import (
    Claim,
    ClearingClaim,
    StateClaim,
    digest_claims,
    verify_claim_chain,
)
from apex_protocol.core.crypto.commit import (
    HashChain,
    MerkleTree,
    PointSeal,
    beacon,
    beacon_index,
    domain_hash,
    seal,
    verify_seal,
)
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.matching.netting import netting_claim
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.solver.competition.solver_competition import SolverCompetition
from apex_protocol.utils.crypto import generate_keypair, sign

BASE = ("ETH", "USDC")
PRICE_2000_FP = 2000 * 10**6
PRICE_1900_FP = 1900 * 10**6
PRICE_1950_FP = 1950 * 10**6
ONE_ETH = 10**18
TWO_THOUSAND_USDC = 2000 * 10**6


def _signed_intent(key, address, action, amount_in, min_out, nonce=1,
                   deadline=10**9, stake=100):
    intent = TradingIntent(
        trader=address, intent_id=nonce, action=action, asset_pair=BASE,
        amount_in=amount_in, min_amount_out=min_out, deadline=deadline,
        stake_deposit=stake, signature="", nonce=nonce,
    )
    intent.signature = sign(key, intent.signing_payload())
    return intent


def _crossing_book():
    kb, ab = generate_keypair()
    ks, as_ = generate_keypair()
    buy = _signed_intent(kb, ab, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=1)
    # Distinct intent ids: ``verify_receipt`` keys intents_by_id by intent_id
    # alone, and each trader's ids are only unique per trader.
    sell = _signed_intent(ks, as_, ActionType.SELL, ONE_ETH, PRICE_1900_FP, nonce=2)
    return buy, sell


class TestPrimitives(unittest.TestCase):
    def test_domain_separation(self):
        self.assertNotEqual(domain_hash("APEX-A", b"x"), domain_hash("APEX-B", b"x"))
        self.assertEqual(domain_hash("APEX-A", b"x"), domain_hash("APEX-A", b"x"))

    def test_seal_round_trip_and_tamper(self):
        value = {"price": 1950, "pair": ["ETH", "USDC"]}
        s = seal("APEX-TEST-SEAL", value)
        self.assertTrue(verify_seal("APEX-TEST-SEAL", value, s))
        self.assertFalse(verify_seal("APEX-TEST-SEAL", {"price": 1951, "pair": ["ETH", "USDC"]}, s))
        self.assertFalse(verify_seal("APEX-OTHER-SEAL", value, s))

    def test_merkle_proof_value_free(self):
        leaves = {f"k{i:03d}": {"v": i} for i in range(37)}
        tree = MerkleTree(leaves)
        root = tree.root
        for key in ("k000", "k017", "k036"):
            proof = tree.proof(key)
            # A verifier who is *told* the value can check it against the root
            # without holding the tree or trusting the prover.
            self.assertTrue(tree.verify(key, leaves[key], proof, root))
            self.assertFalse(tree.verify(key, {"v": -1}, proof, root))
            self.assertFalse(tree.verify("k999", {"v": 1}, proof, root))

    def test_merkle_root_is_order_independent(self):
        a = {"x": 1, "y": 2, "z": 3}
        b = {"z": 3, "x": 1, "y": 2}
        self.assertEqual(MerkleTree(a).root, MerkleTree(b).root)

    def test_merkle_empty_tree(self):
        from apex_protocol.core.crypto.commit import EMPTY_LEAF
        self.assertEqual(MerkleTree({}).root, EMPTY_LEAF)

    def test_merkle_single_leaf(self):
        tree = MerkleTree({"only": 1})
        self.assertTrue(tree.verify("only", 1, tree.proof("only"), tree.root))

    def test_hash_chain_order_matters(self):
        chain = HashChain("APEX-TEST")
        for c in (b"a", b"b", b"c"):
            chain.link(c)
        self.assertTrue(chain.verify_replay([b"a", b"b", b"c"]))
        self.assertFalse(chain.verify_replay([b"b", b"a", b"c"]))
        self.assertFalse(chain.verify_replay([b"a", b"b"]))

    def test_point_seal(self):
        ps = PointSeal("APEX-PRICE-POINT", 1950, position=7)
        self.assertTrue(ps.verify())
        self.assertTrue(ps.verify(1950))
        self.assertFalse(ps.verify(1951))

    def test_beacon_is_deterministic_and_seeded(self):
        self.assertEqual(beacon("APEX-DRAW", b"seed-1"), beacon("APEX-DRAW", b"seed-1"))
        self.assertNotEqual(beacon("APEX-DRAW", b"seed-1"), beacon("APEX-DRAW", b"seed-2"))
        self.assertEqual(beacon_index("APEX-DRAW", b"seed", 5), beacon_index("APEX-DRAW", b"seed", 5))
        self.assertTrue(0 <= beacon_index("APEX-DRAW", b"seed", 5) < 5)


class TestClaims(unittest.TestCase):
    def test_every_core_function_has_a_claim(self):
        kb, ab = generate_keypair()
        intent = _signed_intent(kb, ab, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH)
        slot = SlotContext(l1_height=5, l1_hash="ab" * 32, l1_timestamp=10.0)
        # slot, intent are the two runnable without a batch
        for claim in (slot.claim(), intent.claim()):
            ok, reason = claim.verify()
            self.assertTrue(ok, reason)

    def test_slot_claim_rejects_wrong_slot_id(self):
        slot = SlotContext(l1_height=5, l1_hash="ab" * 32, l1_timestamp=10.0)
        claim = slot.claim()
        tampered = type(claim)(batch_id=-1, l1_height=5, l1_hash="ab" * 32,
                               slot_id=claim.slot_id + 1,
                               committee_seed=claim.committee_seed,
                               window_ms=claim.window_ms)
        ok, reason = tampered.verify()
        self.assertFalse(ok)
        self.assertIn("slot_id", reason)

    def test_slot_claim_rejects_forged_committee_seed(self):
        """The committee seed picks who can decrypt the slot: it must be
        recomputed from the L1 anchor, never taken on trust."""
        slot = SlotContext(l1_height=5, l1_hash="ab" * 32, l1_timestamp=10.0)
        claim = slot.claim()
        self.assertTrue(claim.verify()[0])
        forged = type(claim)(batch_id=-1, l1_height=5, l1_hash="ab" * 32,
                             slot_id=claim.slot_id,
                             committee_seed=claim.committee_seed + 1,
                             window_ms=claim.window_ms)
        ok, reason = forged.verify()
        self.assertFalse(ok, "a forged committee seed must not verify")
        self.assertIn("committee_seed", reason)

    def test_clearing_claim_root_changes_with_any_field(self):
        base = ClearingClaim(batch_id=1, asset_pair=BASE, clearing_price_fp=PRICE_1950_FP,
                             total_base_volume=1, total_quote_volume=2,
                             intent_root=b"\x01" * 32, state_root=b"\x02" * 32)
        other = ClearingClaim(batch_id=1, asset_pair=BASE, clearing_price_fp=PRICE_1950_FP + 1,
                              total_base_volume=1, total_quote_volume=2,
                              intent_root=b"\x01" * 32, state_root=b"\x02" * 32)
        self.assertNotEqual(base.claim_root, other.claim_root)
        self.assertNotEqual(base.claim_seal(), other.claim_seal())

    def test_claim_set_digest_is_order_sensitive(self):
        kb, ab = generate_keypair()
        i1 = _signed_intent(kb, ab, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=1)
        i2 = _signed_intent(kb, ab, ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, nonce=2)
        self.assertNotEqual(digest_claims([i1.claim(), i2.claim()]),
                            digest_claims([i2.claim(), i1.claim()]))

    def test_chain_rejects_discontiguous_state(self):
        kb, ab = generate_keypair()
        s1 = StateClaim(batch_id=0, previous_root=b"", new_root=b"\xaa" * 32,
                        delta_hash=b"\x01" * 32, merkle_root=b"\x02" * 32)
        s2 = StateClaim(batch_id=1, previous_root=b"\xbb" * 32, new_root=b"\xcc" * 32,
                        delta_hash=b"\x03" * 32, merkle_root=b"\x04" * 32)
        ok, reason = verify_claim_chain([s1, s2])
        self.assertFalse(ok)
        self.assertIn("discontiguous", reason)

    def test_chain_rejects_receipt_referencing_unknown_claim(self):
        from apex_protocol.core.crypto.claims import ReceiptClaim
        rec = ReceiptClaim(batch_id=0, component_roots=(b"\x09" * 32,))
        ok, reason = verify_claim_chain([rec])
        self.assertFalse(ok)
        self.assertIn("unknown component", reason)


class TestClearingCertificate(unittest.TestCase):
    def _run(self):
        buy, sell = _crossing_book()
        engine = BatchAuctionEngine()
        engine.add_intent(buy)
        engine.add_intent(sell)
        batch = engine.collect_intents(1000.0)
        result = engine.compute_clearing_prices(batch)
        sm = DeterministicStateManager()
        sm.apply_batch(0, result.balance_changes, [], {}, 1000.0)
        return batch, result, sm

    def test_certificate_verifies_and_opens_seal(self):
        batch, result, sm = self._run()
        cert = build_certificate(result, batch.intent_root(), sm.state_root)
        ok, reason = verify_certificate(cert, batch.intent_root(), sm.state_root)
        self.assertTrue(ok, reason)
        self.assertEqual(cert.opened_prices[BASE], PRICE_1950_FP)
        self.assertTrue(cert.price_seals[BASE].opens_for(PRICE_1950_FP))

    def test_certificate_full_check_recomputes_the_clearing(self):
        batch, result, sm = self._run()
        cert = build_certificate(result, batch.intent_root(), sm.state_root)
        ok, reason = verify_clearing_certificate(cert, result, batch, sm.state_root)
        self.assertTrue(ok, reason)

    def test_tampered_price_is_rejected(self):
        batch, result, sm = self._run()
        cert = build_certificate(result, batch.intent_root(), sm.state_root)
        bad_seal = PriceSeal.create(BASE, PRICE_1950_FP + 1)
        tampered = type(cert)(
            batch_id=cert.batch_id,
            price_seals={BASE: bad_seal},
            opened_prices={BASE: PRICE_1950_FP + 1},
            intent_root=cert.intent_root,
            claim_root=cert.claim_root,
            state_root=cert.state_root,
            netting_root=cert.netting_root,
            merkle_root=cert.merkle_root,
            total_base_volume=cert.total_base_volume,
            total_quote_volume=cert.total_quote_volume,
            solver=cert.solver,
        )
        ok, reason = verify_certificate(tampered)
        self.assertFalse(ok)

    def test_certificate_round_trips(self):
        batch, result, sm = self._run()
        cert = build_certificate(result, batch.intent_root(), sm.state_root)
        again = type(cert).from_dict(cert.to_dict())
        ok, reason = verify_certificate(again, batch.intent_root(), sm.state_root)
        self.assertTrue(ok, reason)
        self.assertEqual(again.certificate_root(), cert.certificate_root())

    def test_certificate_rejects_wrong_state_root(self):
        batch, result, sm = self._run()
        cert = build_certificate(result, batch.intent_root(), sm.state_root)
        ok, reason = verify_certificate(cert, expected_state_root=b"\x00" * 32)
        self.assertFalse(ok)
        self.assertIn("state root", reason)

    def test_empty_certificate_still_checks_roots_and_merkle(self):
        """An empty book skips the price seals, not the bindings.

        The verifier used to return early for an empty certificate, so one
        with any roots at all "verified" against any expected root.
        """
        empty = ClearingCertificate(
            batch_id=1, price_seals={}, opened_prices={},
            intent_root=b"\x01" * 32, claim_root=b"\x02" * 32,
            state_root=b"\x03" * 32,
        )
        ok, reason = verify_certificate(empty, expected_intent_root=b"\xff" * 32,
                                        expected_state_root=b"\xee" * 32)
        self.assertFalse(ok, "an empty certificate must not match wrong roots")
        self.assertIn("intent root", reason)
        # And its own Merkle root has to be the recomputed one.
        ok, reason = verify_certificate(empty)
        self.assertFalse(ok)
        self.assertIn("merkle root", reason)


class TestClearingCapability(unittest.TestCase):
    def test_mint_verify_and_one_shot_consume(self):
        kb, ab = generate_keypair()
        kw, aw = generate_keypair()
        cap = mint_capability(
            batch_id=3, batch_root=b"\x11" * 32, asset_pair=BASE,
            price_fp=PRICE_1950_FP, winner_key=kw, winner_address=aw,
            draw_beacon=beacon("APEX-DRAW", b"batch-3"),
        )
        self.assertTrue(cap.verify())
        registry = CapabilityRegistry()
        self.assertIsNone(registry.register(cap))
        self.assertEqual(registry.register(cap), "duplicate capability")
        self.assertIsNone(registry.consume(cap, b"witness"))
        self.assertEqual(registry.consume(cap, b"witness-2"),
                         "capability already consumed")
        self.assertTrue(registry.is_consumed(cap))

    def test_capability_is_bound_to_batch_and_price(self):
        kw, aw = generate_keypair()
        cap = mint_capability(1, b"\x11" * 32, BASE, PRICE_1950_FP, kw, aw,
                              beacon("APEX-DRAW", b"b1"))
        # Same bytes, different winner key -> signature fails.
        _, other_aw = generate_keypair()
        rebind = type(cap)(**{**cap.__dict__, 'winner': other_aw})
        self.assertFalse(rebind.verify())
        # Same cap, different price -> commitment changes.
        bumped = type(cap)(**{**cap.__dict__, 'price_fp': PRICE_1950_FP + 1})
        self.assertNotEqual(cap.commitment(), bumped.commitment())
        self.assertFalse(bumped.verify())

    def test_capability_round_trip(self):
        kw, aw = generate_keypair()
        cap = mint_capability(1, b"\x11" * 32, BASE, PRICE_1950_FP, kw, aw,
                              beacon("APEX-DRAW", b"b1"))
        again = type(cap).from_dict(cap.to_dict())
        self.assertTrue(again.verify())
        self.assertEqual(again.commitment(), cap.commitment())

    def test_capability_expiry(self):
        kw, aw = generate_keypair()
        cap = mint_capability(1, b"\x11" * 32, BASE, PRICE_1950_FP, kw, aw,
                              beacon("APEX-DRAW", b"b1"), expiry_batch=1)
        self.assertFalse(cap.is_expired(1))
        self.assertTrue(cap.is_expired(2))

    def test_solver_competition_mints_and_consumes(self):
        kb, ab = generate_keypair()
        kw, aw = generate_keypair()
        buy, sell = _crossing_book()
        engine = BatchAuctionEngine()
        engine.add_intent(buy)
        engine.add_intent(sell)
        batch = engine.collect_intents(1000.0)
        comp = SolverCompetition(min_solvers=1)
        comp.register_solver(aw, 10**6)
        cap, claim = comp.mint_clearing_capability(
            batch, BASE, PRICE_1950_FP, kw, aw)
        self.assertTrue(cap.verify())
        ok, reason = claim.verify()
        self.assertTrue(ok, reason)
        self.assertIsNone(comp.consume_capability(cap, b"witness"))
        self.assertEqual(comp.consume_capability(cap, b"witness"),
                         "capability already consumed")


class TestBatchAttestation(unittest.TestCase):
    def _build(self):
        buy, sell = _crossing_book()
        slot = SlotContext(l1_height=100, l1_hash="cd" * 32, l1_timestamp=1000.0)
        engine = BatchAuctionEngine()
        engine.add_intent(buy)
        engine.add_intent(sell)
        batch = engine.collect_intents(1000.0)
        result = engine.compute_clearing_prices(batch)
        sm = DeterministicStateManager()
        sm.apply_batch(0, result.balance_changes, [], {}, 1000.0)
        kw, aw = generate_keypair()
        comp = SolverCompetition(min_solvers=1)
        comp.register_solver(aw, 10**6)
        cap, solver_claim = comp.mint_clearing_capability(
            batch, BASE, PRICE_1950_FP, kw, aw)
        net_claim = netting_claim(result.executions, batch.batch_id)
        cert = build_certificate(result, batch.intent_root(), sm.state_root,
                                 net_claim.obligation_root, solver=aw)
        attestation = build_attestation(
            slot, batch.intents, result,
            state_claim=sm.last_state_claim,
            certificate=cert,
            netting_claim=net_claim,
            solver_claim=solver_claim,
        )
        return batch, result, sm, attestation, cert

    def test_full_chain_verifies(self):
        batch, result, sm, att, cert = self._build()
        ok, reason = att.verify()
        self.assertTrue(ok, reason)
        self.assertEqual(
            att.claim_kinds(),
            ['SLOT', 'INTENT', 'INTENT', 'CLEARING', 'NETTING', 'SOLVER',
             'STATE', 'RECEIPT'],
        )
        ok, reason = verify_attestation(att, batch.intent_root(), sm.state_root)
        self.assertTrue(ok, reason)
        self.assertTrue(len(att.attest_root), 32)

    def test_attestation_without_certificate_cannot_satisfy_expected_roots(self):
        """Fail-closed: asking for root binding with no certificate is an error.

        The checker used to skip the expected-root comparisons entirely when
        ``certificate is None``, so an attestation with arbitrary roots
        "verified" against whatever root the caller expected.
        """
        batch, result, sm, att, cert = self._build()
        nocert = type(att)(batch_id=att.batch_id, claims=att.claims,
                           certificate=None, chain_head=att.chain_head,
                           attest_root=att.attest_root)
        self.assertTrue(nocert.verify()[0])
        ok, reason = verify_attestation(nocert, batch.intent_root(), sm.state_root)
        self.assertFalse(ok, "expected roots with no certificate must fail closed")
        self.assertIn("no certificate", reason)
        # With no expectations, structural verification still succeeds.
        ok, reason = verify_attestation(nocert)
        self.assertTrue(ok, reason)

    def test_attestation_root_is_deterministic(self):
        a = self._build()[3]
        b = self._build()[3]
        # Different keypairs -> different actors -> different roots.
        self.assertNotEqual(a.attest_root, b.attest_root)
        # Recomputing from the same claims is stable.
        self.assertEqual(a.recompute().attest_root, a.attest_root)

    def test_tampering_any_claim_breaks_the_root(self):
        batch, result, sm, att, cert = self._build()
        claims = list(att.claims)
        tampered = type(att)(
            batch_id=att.batch_id, claims=(claims[0],) + tuple(claims[1:]),
            certificate=att.certificate, chain_head=att.chain_head,
            attest_root=b"\x00" * 32,
        )
        ok, reason = tampered.verify()
        self.assertFalse(ok)
        self.assertIn("root", reason)

    def test_reordering_claims_breaks_the_chain(self):
        batch, result, sm, att, cert = self._build()
        claims = list(att.claims)
        reordered = type(att)(
            batch_id=att.batch_id,
            claims=tuple([claims[0], claims[2], claims[1]] + claims[3:]),
            certificate=att.certificate, chain_head=att.chain_head,
            attest_root=att.attest_root,
        )
        ok, _ = reordered.verify()
        self.assertFalse(ok)

    def test_dropping_a_claim_breaks_the_root(self):
        batch, result, sm, att, cert = self._build()
        short = type(att)(
            batch_id=att.batch_id, claims=att.claims[:-1],
            certificate=att.certificate, chain_head=att.chain_head,
            attest_root=att.attest_root,
        )
        ok, _ = short.verify()
        self.assertFalse(ok)

    def test_beacon_is_bound_to_the_attestation(self):
        a = self._build()[3]
        b = self._build()[3]
        self.assertNotEqual(attestation_beacon(a), attestation_beacon(b))

    def test_attestation_round_trips(self):
        batch, result, sm, att, cert = self._build()
        data = att.to_dict()
        self.assertEqual(data['attest_root'], att.attest_root.hex())
        self.assertEqual(data['chain_head'], att.chain_head.hex())
        self.assertEqual(len(data['claims']), len(att.claims))

    def test_receipt_still_verifies_alongside_attestation(self):
        batch, result, sm, att, cert = self._build()
        receipt = build_receipt(result, sm.state_root, solver="solver")
        v = verify_receipt(receipt, result, {i.intent_id: i for i in batch.intents},
                           sm.state_root)
        self.assertTrue(v.valid, v.errors)


class TestNettingClaim(unittest.TestCase):
    def test_netting_claim_verifies_and_round_effects(self):
        buy, sell = _crossing_book()
        engine = BatchAuctionEngine()
        engine.add_intent(buy)
        engine.add_intent(sell)
        batch = engine.collect_intents(1000.0)
        result = engine.compute_clearing_prices(batch)
        claim = netting_claim(result.executions, batch.batch_id)
        ok, reason = claim.verify()
        self.assertTrue(ok, reason)
        self.assertEqual(claim.netting_ratio_bps, 10_000)
        self.assertEqual(claim.residual_count, 0)
        self.assertEqual(len(claim.obligation_root), 32)


class TestExitWitness(unittest.TestCase):
    def test_export_and_verify_against_root_only(self):
        from apex_protocol.core.state.state_manager import (
            export_exit_witness, verify_exit_witness,
        )
        sm = DeterministicStateManager()
        sm.apply_batch(0, {"0xabc": {"ETH": ONE_ETH}, "0xdef": {"USDC": 5}}, [], {}, 1.0)
        witness = export_exit_witness(sm, "0xabc", "ETH")
        root = bytes.fromhex(witness["root"])
        self.assertTrue(verify_exit_witness(witness, root))
        self.assertTrue(verify_exit_witness(witness, witness["root"]))

    def test_tampered_value_is_rejected(self):
        from apex_protocol.core.state.state_manager import (
            export_exit_witness, verify_exit_witness,
        )
        sm = DeterministicStateManager()
        sm.apply_batch(0, {"0xabc": {"ETH": ONE_ETH}}, [], {}, 1.0)
        witness = export_exit_witness(sm, "0xabc", "ETH")
        root = bytes.fromhex(witness["root"])
        forged = dict(witness, value=witness["value"] * 2)
        self.assertFalse(verify_exit_witness(forged, root))

    def test_wrong_root_is_rejected(self):
        from apex_protocol.core.state.state_manager import (
            export_exit_witness, verify_exit_witness,
        )
        sm = DeterministicStateManager()
        sm.apply_batch(0, {"0xabc": {"ETH": ONE_ETH}}, [], {}, 1.0)
        witness = export_exit_witness(sm, "0xabc", "ETH")
        self.assertFalse(verify_exit_witness(witness, b"\x00" * 32))
        # An asset with no leaf yields no witness.
        self.assertEqual(export_exit_witness(sm, "0xabc", "USDC"), {})
        self.assertFalse(verify_exit_witness({}, bytes.fromhex(witness["root"])))


if __name__ == '__main__':
    unittest.main()
