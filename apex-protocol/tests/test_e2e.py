"""
End-to-end: intents -> admission -> batches -> solver auction -> settlement ->
independent watcher -> ledger -> replay on a fresh node.
"""

import random
import time
import unittest

from core.batch.auction import BatchAuctionEngine
from core.batch.fees import RELAYER_POOL, DEFAULT_FEES
from core.batch.settlement import executions_from_commitments, trader_surplus
from core.intent.intent import IntentValidator
from core.state.state_manager import DeterministicStateManager
from solver.competition.solver_competition import SolverCompetition
from solver.engine.engine import SolverEngine
from tests.helpers import buy, key, sell
from watcher.challenge.challenge import Watcher

ETH = 10 ** 18
USDC = 10 ** 6


class TestEndToEnd(unittest.TestCase):

    def setUp(self):
        self.rng = random.Random(2024)
        self.traders = [key(f"trader{i}") for i in range(6)]
        self.solvers = [SolverEngine(key(f"solver{i}")) for i in range(3)]
        self.improvements = {self.solvers[0].address: 0,
                             self.solvers[1].address: 3,
                             self.solvers[2].address: 8}

        # genesis ledger: everyone is funded in both assets, solvers hold USDC to subsidize with
        genesis = {t.address: {"ETH": 20 * ETH, "USDC": 50_000 * USDC} for t in self.traders}
        for s in self.solvers:
            genesis[s.address] = {"USDC": 1_000 * USDC, "ETH": 5 * ETH}
        self.leader = DeterministicStateManager(snapshot_interval=3)
        self.leader.apply_batch(0, genesis, [], {})
        self.genesis_totals = self._totals(self.leader)

        self.watcher = Watcher(DeterministicStateManager(snapshot_interval=3))
        self.watcher.state.apply_batch(0, genesis, [], {})

        self.engine = BatchAuctionEngine(batch_window_ms=200,
                                         state_root_provider=lambda: self.leader.state_root)
        self.engine.current_batch_id = 1  # batch 0 was the genesis funding
        self.validator = IntentValidator(base_stake=100)
        self.competition = SolverCompetition(min_solvers=3, rotation_tolerance_bps=0)
        for s in self.solvers:
            self.competition.register_solver(s.address, 100_000)
        self.relayer_expected = 0
        self.now = 1_000.0

    @staticmethod
    def _totals(state):
        totals = {}
        for assets in state.balances.values():
            for asset, amount in assets.items():
                totals[asset] = totals.get(asset, 0) + amount
        return totals

    def _admit(self, intents):
        for intent in intents:
            verdict = self.validator.validate_intent(intent, time.time(), 1000)
            self.assertTrue(verdict.valid, verdict.error_message)
            self.validator.mark_intent_processed(intent)
            self.assertTrue(self.engine.add_intent(intent))

    def _round(self, intents):
        """Run one full batch. Returns (batch, winning settlement, baseline surplus)."""
        self._admit(intents)
        self.now += 1.0
        batch = self.engine.collect_intents(self.now)
        self.assertIsNotNone(batch)
        self.assertEqual(batch.state_root, self.leader.state_root)
        result = self.engine.compute_clearing_prices(batch)

        auction = self.competition.request_solver_bids(batch)
        for solver in self.solvers:
            bid = solver.build_bid(batch, 10_000, self.improvements[solver.address])
            self.assertTrue(self.competition.submit_bid(bid, now=batch.creation_time), auction.rejections)
        winning_bid = self.competition.select_winning_bid(batch.batch_id)
        winner = next(s for s in self.solvers if s.address == winning_bid.solver)
        settlement = winner.build_settlement(batch, winning_bid, self.leader)

        # an independent watcher re-executes before the ledger moves
        self.assertEqual(self.watcher.accept(batch, settlement), [])
        self.leader.apply_batch(batch.batch_id, settlement.balance_changes,
                                list(settlement.intent_completions), {})
        self.assertEqual(self.leader.state_root, settlement.claimed_state_root)
        self.assertEqual(self.leader.state_root, self.watcher.state.state_root)

        executions = executions_from_commitments(batch, settlement.commitments)
        fees = sum(e.fee for e in executions)
        self.relayer_expected += DEFAULT_FEES.split(fees)[1]
        self.engine.requeue_unmatched(batch, result, self.now)
        return batch, settlement, auction, result

    def test_full_pipeline_over_many_batches(self):
        total_surplus_gain = 0
        for _ in range(6):
            intents = []
            for n, trader in enumerate(self.traders):
                nonce = self.rng.randint(10 ** 6, 10 ** 9)
                qty = self.rng.randint(1, 3) * ETH
                if n % 2 == 0:
                    intents.append(buy(trader, nonce, qty, qty // ETH * self.rng.randint(1950, 2150) * USDC))
                else:
                    intents.append(sell(trader, nonce, qty, qty // ETH * self.rng.randint(1850, 2050) * USDC))
            batch, settlement, auction, result = self._round(intents)
            gain = trader_surplus(batch, settlement.commitments) - auction.baseline_surplus
            self.assertGreaterEqual(gain, 0)
            total_surplus_gain += gain
            if result.executions:
                self.assertEqual(settlement.solver, self.solvers[2].address)  # best improvement wins
        self.assertGreater(total_surplus_gain, 0)

        # conservation: nothing was minted or burned by trading
        self.assertEqual(self._totals(self.leader), self.genesis_totals)
        self.assertEqual(self.leader.get_balance(RELAYER_POOL, "USDC"), self.relayer_expected)
        self.assertGreater(self.relayer_expected, 0)

        # a brand-new node rebuilds the identical state from the event log alone
        newcomer = DeterministicStateManager(snapshot_interval=3)
        newcomer.event_log = list(self.leader.event_log)
        newcomer.snapshots = dict(self.leader.snapshots)
        last = self.leader.current_batch_id
        self.assertTrue(newcomer.reconstruct_state(last))
        self.assertEqual(newcomer.state_root, self.leader.state_root)
        self.assertEqual(newcomer.balances, self.leader.balances)
        self.assertEqual(newcomer.completed_intents, self.leader.completed_intents)

        # ... and from nothing but the log (no snapshots)
        from_genesis = DeterministicStateManager(snapshot_interval=3)
        from_genesis.event_log = list(self.leader.event_log)
        self.assertTrue(from_genesis.reconstruct_state(last))
        self.assertEqual(from_genesis.state_root, self.leader.state_root)

    def test_unmatched_intent_waits_then_trades(self):
        dave, erin = self.traders[0], self.traders[1]
        first_buy = buy(dave, 1, ETH, 1500 * USDC)
        _, _, _, result = self._round([first_buy])
        self.assertEqual(result.executions, [])
        self.assertEqual(len(self.engine.pending_intents), 1)  # still waiting

        batch, settlement, _, result = self._round([sell(erin, 1, ETH, 1400 * USDC)])
        self.assertEqual(len(result.executions), 2)
        self.assertEqual(self.leader.get_balance(dave.address, "ETH"), 21 * ETH)
        self.assertTrue(self.leader.is_completed(first_buy.hash_hex))
        self.assertEqual(len(self.engine.pending_intents), 0)

    def test_completed_intent_cannot_be_settled_again(self):
        trader_a, trader_b = self.traders[0], self.traders[1]
        intents = [buy(trader_a, 1, ETH, 2100 * USDC), sell(trader_b, 1, ETH, 1900 * USDC)]
        batch, settlement, _, _ = self._round(intents)
        with self.assertRaises(ValueError):
            self.leader.apply_batch(batch.batch_id + 1, settlement.balance_changes,
                                    list(settlement.intent_completions), {})


if __name__ == '__main__':
    unittest.main()
