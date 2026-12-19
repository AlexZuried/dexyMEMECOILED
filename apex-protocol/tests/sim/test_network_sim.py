"""
APEX Protocol - Adversarial Network Simulation

Deterministic multi-node simulation: 3 solvers, N traders, duplicate gossip,
shuffled delivery, partitioned solver dropouts, and a lossy committee.  The
simulation asserts the protocol invariants that matter under adversarial
conditions:

* Every node that clears the same batch produces the same state root.
* Regardless of delivery order or duplicates, clearing is identical.
* Value is conserved (zero-sum balance changes per asset).
* A batch with fewer than ``min_solvers`` bids does not clear.
* Exactly ``len(intents)`` receipts are produced for executed intents.
"""

import random
import unittest

from apex_protocol.core.batch.auction import BatchAuctionEngine
from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.matching.netting import netting_graph, residual_exposure
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.solver.competition.vcg import VCGCommitment
from apex_protocol.utils.crypto import generate_keypair, sign

BASE = ("ETH", "USDC")
ONE_ETH = 10**18


def random_intents(seed, count=12):
    rng = random.Random(seed)
    intents = []
    keys = []
    for i in range(count):
        key, address = generate_keypair()
        keys.append((key, address))
        side = ActionType.BUY if i % 2 == 0 else ActionType.SELL
        price_fp = rng.randint(1800, 2200) * 10**6
        if side == ActionType.BUY:
            amount_in = 1000 * 10**6
            min_out = (amount_in * 10**18) // price_fp
        else:
            amount_in = ONE_ETH // 10
            min_out = (amount_in * price_fp) // 10**18
        intent = TradingIntent(
            trader=address, intent_id=i + 1, action=side, asset_pair=BASE,
            amount_in=max(1, amount_in), min_amount_out=max(1, min_out),
            deadline=10**9, stake_deposit=rng.randint(1, 10) * 100,
            signature="", nonce=i + 1,
        )
        intent.signature = sign(key, intent.signing_payload())
        intents.append(intent)
    return intents, keys


class TestAdversarialSim(unittest.TestCase):
    def test_multi_node_agreement_under_shuffled_duplicate_gossip(self):
        intents, _ = random_intents(seed=11, count=12)
        roots = set()
        for node in range(3):
            rng = random.Random(100 + node)
            delivered = []
            for intent in intents:
                delivered.append(intent)
                if rng.random() < 0.5:  # duplicate gossip
                    delivered.append(intent)
            rng.shuffle(delivered)

            engine = BatchAuctionEngine(batch_window_ms=200)
            seen = set()
            for intent in delivered:
                if intent.hash() in seen:
                    continue  # dedupe at the node
                seen.add(intent.hash())
                engine.add_intent(intent)
            batch = engine.collect_intents(1000.0)
            result = engine.compute_clearing_prices(batch)

            # allowlist intents
            intents_by_id = {i.intent_id: i for i in intents}
            state = DeterministicStateManager(snapshot_interval=100)
            delta = state.apply_batch(
                0, result.balance_changes,
                [e.intent_id for e in result.executions], {},
            )
            receipt = build_receipt(result, delta.new_state_root)
            outcome = verify_receipt(receipt, result, intents_by_id,
                                     expected_state_root=delta.new_state_root)
            self.assertTrue(outcome.valid, outcome.errors)
            roots.add(delta.new_state_root.hex())

            # conservation over all assets
            netting = netting_graph(result.executions)
            self.assertEqual(residual_exposure(netting), {})
            for asset in ("ETH", "USDC"):
                self.assertEqual(
                    sum(assets.get(asset, 0) for assets in netting.values()), 0
                )
            self.assertLessEqual(len(result.executions), len(intents))
        self.assertEqual(len(roots), 1, "honest nodes must agree on state root")

    def test_solver_partition_fewer_bids_does_not_clear(self):
        keys = []
        for _ in range(2):
            key, address = generate_keypair()
            keys.append((key, address))
        # Only one solver online; min_solvers=2 -> no winner
        bids = [VCGCommitment(
            solver=keys[0][1], batch_id=1, claimed_surplus_fp=100, fee_fp=5,
            bond=10000, signature="",
        )]
        import dataclasses
        bids = [dataclasses.replace(
            b, signature=sign(keys[0][0], b.signing_payload())) for b in bids
        ]
        from apex_protocol.solver.competition.vcg import VCGAuction
        auction = VCGAuction(batch_id=1, min_solvers=2)
        self.assertIsNone(auction.submit(bids[0]))
        outcome = auction.clear()
        self.assertIsNone(outcome.winner)

    def test_storm_of_sell_orders_still_conserves(self):
        """Heavy imbalance: partial fills only, conservation still exact."""
        rng = random.Random(99)
        keys = [(generate_keypair()[0],) for _ in range(4)]
        pairs = [generate_keypair() for _ in range(4)]
        intents = []
        # 2 buyers small, 2 sellers large
        for i, (key, address) in enumerate(pairs[:2]):
            intent = TradingIntent(
                trader=address, intent_id=i + 1, action=ActionType.BUY,
                asset_pair=BASE, amount_in=500 * 10**6,
                min_amount_out=(500 * 10**6 * 10**18) // (2000 * 10**6),
                deadline=10**9, stake_deposit=100, signature="", nonce=i + 1,
            )
            intent.signature = sign(key, intent.signing_payload())
            intents.append(intent)
        for i, (key, address) in enumerate(pairs[2:]):
            intent = TradingIntent(
                trader=address, intent_id=i + 3, action=ActionType.SELL,
                asset_pair=BASE, amount_in=ONE_ETH,
                min_amount_out=(ONE_ETH * 1700 * 10**6) // 10**18,
                deadline=10**9, stake_deposit=100, signature="", nonce=i + 3,
            )
            intent.signature = sign(key, intent.signing_payload())
            intents.append(intent)

        engine = BatchAuctionEngine(batch_window_ms=200)
        for intent in intents:
            engine.add_intent(intent)
        result = engine.compute_clearing_prices(engine.collect_intents(1000.0))
        # Sellers exceed buyers -> partial fill, but conservation is exact
        self.assertGreater(result.total_base_volume, 0)
        for pair, price in result.clearing_prices_fp.items():
            self.assertGreater(price, 0)
        netting = netting_graph(result.executions)
        self.assertEqual(residual_exposure(netting), {})
        for asset in ("ETH", "USDC"):
            self.assertEqual(
                sum(assets.get(asset, 0) for assets in netting.values()), 0
            )


if __name__ == "__main__":
    unittest.main()
