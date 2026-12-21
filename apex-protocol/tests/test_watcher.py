"""Tests for settlement verification and the challenge game."""

import unittest
from dataclasses import replace

from core.batch.auction import Batch
from core.batch.settlement import build_settlement
from core.intent.intent import ActionType
from core.state.state_manager import DeterministicStateManager
from solver.competition.solver_competition import SolverCompetition
from solver.engine.engine import SolverEngine
from tests.helpers import buy, key, sell
from watcher.challenge.challenge import (
    ChallengeManager,
    SettlementStatus,
    ViolationType,
    Watcher,
    verify_settlement,
)

ETH = 10 ** 18
USDC = 10 ** 6


class WatcherTestCase(unittest.TestCase):
    """A funded ledger, one crossing batch, and one honest solver."""

    def setUp(self):
        self.alice, self.bob = key("alice"), key("bob")
        self.solver = SolverEngine(key("solver"))
        self.state = DeterministicStateManager(snapshot_interval=1000)
        self.state.apply_batch(0, {
            self.alice.address: {"USDC": 10_000 * USDC},
            self.bob.address: {"ETH": 5 * ETH},
            self.solver.address: {"USDC": 100 * USDC},
        }, [], {})
        self.batch = Batch(1, [buy(self.alice, 1, ETH, 2100 * USDC),
                               sell(self.bob, 1, ETH, 1900 * USDC)], 1000, self.state.state_root)
        self.bid = self.solver.build_bid(self.batch, 10_000)
        self.honest = self.solver.build_settlement(self.batch, self.bid, self.state)

    def is_sell(self, commitment):
        return self.batch.intent_by_hash()[commitment.intent_hash].action == ActionType.SELL

    def types(self, settlement, state=None):
        violations = verify_settlement(self.batch, settlement, state or self.state)
        return [v.type for v in violations]


class TestVerifySettlement(WatcherTestCase):

    def test_honest_settlement_is_valid(self):
        self.assertEqual(self.types(self.honest), [])

    def test_watcher_accepts_and_applies_honest_settlement(self):
        watcher = Watcher(self.state)
        self.assertEqual(watcher.accept(self.batch, self.honest), [])
        self.assertEqual(self.state.state_root, self.honest.claimed_state_root)
        self.assertEqual(self.state.get_balance(self.alice.address, "ETH"), ETH)
        self.assertTrue(self.state.is_completed(self.batch.intents[0].hash_hex))

    def test_watcher_does_not_apply_fraud(self):
        forged = self._skim(self.honest)
        before = self.state.state_root
        self.assertTrue(Watcher(self.state).accept(self.batch, forged))
        self.assertEqual(self.state.state_root, before)

    def _skim(self, settlement, amount=5 * USDC):
        """Solver quietly takes ``amount`` USDC from the buyer."""
        changes = {a: dict(d) for a, d in settlement.balance_changes.items()}
        changes[self.alice.address]["USDC"] -= amount
        changes[self.solver.address]["USDC"] += amount
        return replace(settlement, balance_changes=changes)

    def test_skimming_is_detected(self):
        forged = self._skim(self.honest)
        self.assertIn(ViolationType.BALANCE_MISMATCH, self.types(forged))

    def test_paying_the_wrong_party_is_detected(self):
        changes = {a: dict(d) for a, d in self.honest.balance_changes.items()}
        stolen = changes[self.bob.address]["USDC"]
        changes[self.bob.address]["USDC"] = 0
        changes[self.solver.address]["USDC"] += stolen
        self.assertIn(ViolationType.BALANCE_MISMATCH,
                      self.types(replace(self.honest, balance_changes=changes)))

    def test_wrong_state_root_claim_is_detected(self):
        forged = replace(self.honest, claimed_state_root=b"\x07" * 32)
        self.assertEqual(self.types(forged), [ViolationType.STATE_ROOT_MISMATCH])

    def test_unclaimed_root_is_allowed(self):
        self.assertEqual(self.types(replace(self.honest, claimed_state_root=None)), [])

    def test_wrong_completions_detected(self):
        forged = replace(self.honest, intent_completions=self.honest.intent_completions[:1])
        self.assertIn(ViolationType.COMPLETION_MISMATCH, self.types(forged))

    def test_illegal_fill_detected(self):
        commitments = [replace(c, quote_amount=c.quote_amount - 300 * USDC)
                       if self.is_sell(c) else c for c in self.honest.commitments]
        forged = replace(self.honest, commitments=tuple(commitments))
        self.assertEqual(self.types(forged), [ViolationType.ILLEGAL_COMMITMENT])

    def test_below_baseline_detected(self):
        only_buyer = tuple(c for c in self.honest.commitments if not self.is_sell(c))  # seller is left unfilled: less surplus than baseline
        forged = build_settlement(self.batch, self.solver.address, only_buyer)
        found = self.types(forged)
        self.assertIn(ViolationType.BELOW_BASELINE, found)
        self.assertIn(ViolationType.INSOLVENT, found)  # and the solver has no ETH to take the other side

    def test_insolvent_solver_detected(self):
        poor = SolverEngine(key("poor-solver"))  # holds nothing, subsidizes 50 bps
        commitments = poor.improved_commitments(self.batch, 50)
        settlement = replace(
            build_settlement(self.batch, poor.address, commitments),
            claimed_state_root=None)
        self.assertEqual(self.types(settlement), [ViolationType.INSOLVENT])
        rich = replace(settlement, solver=self.solver.address)
        rich = build_settlement(self.batch, self.solver.address,
                                self.solver.improved_commitments(self.batch, 50), state=self.state)
        self.assertEqual(self.types(rich), [])  # funded solver can subsidize

    def test_wrong_batch_or_stale_state_detected(self):
        self.assertEqual(self.types(replace(self.honest, batch_id=9)), [ViolationType.WRONG_BATCH])
        moved_on = DeterministicStateManager(1000)
        moved_on.apply_batch(0, {"someone": {"ETH": 1}}, [], {})
        self.assertEqual(self.types(self.honest, state=moved_on), [ViolationType.WRONG_BATCH])

    def test_replayed_settlement_is_insolvent_or_duplicate(self):
        Watcher(self.state).accept(self.batch, self.honest)
        later = Batch(2, self.batch.intents, 2000, self.state.state_root)  # same intents again
        replayed = build_settlement(later, self.solver.address, self.honest.commitments,
                                    state=None)
        with self.assertRaises(ValueError):  # ledger refuses to complete an intent twice
            self.state.apply_batch(2, replayed.balance_changes,
                                   list(replayed.intent_completions), {})


class TestChallengeGame(WatcherTestCase):

    def setUp(self):
        super().setUp()
        self.competition = SolverCompetition(challenge_window=300)
        self.competition.register_solver(self.solver.address, 50_000)
        self.manager = ChallengeManager(self.competition)

    def _submit(self, settlement, now=0.0):
        return self.manager.submit(self.batch, settlement, self.state, 10_000, now)

    def test_successful_challenge_slashes_and_rewards(self):
        sid = self._submit(self._skim_settlement())
        outcome = self.manager.challenge(sid, challenge_bond=1_000, now=10.0)
        self.assertTrue(outcome.accepted)
        self.assertEqual(outcome.violations[0].type, ViolationType.BALANCE_MISMATCH)
        self.assertEqual((outcome.slashed, outcome.challenger_reward, outcome.burned),
                         (10_000, 5_000, 5_000))
        self.assertEqual(outcome.new_solver_stake, 40_000)
        self.assertEqual(self.competition.solver_stakes[self.solver.address], 40_000)
        self.assertEqual(self.manager.status(sid), SettlementStatus.REJECTED)
        self.assertEqual(self.competition.solver_performance[self.solver.address].failed_executions, 1)
        # a rejected settlement cannot be challenged (or slashed) twice
        again = self.manager.challenge(sid, 1_000, now=11.0)
        self.assertFalse(again.accepted)
        self.assertEqual(self.competition.solver_stakes[self.solver.address], 40_000)

    def test_slash_is_capped_by_remaining_stake(self):
        self.competition.solver_stakes[self.solver.address] = 3_000
        sid = self._submit(self._skim_settlement())
        outcome = self.manager.challenge(sid, 1_000, now=1.0)
        self.assertEqual((outcome.slashed, outcome.challenger_reward, outcome.burned), (3_000, 1_500, 1_500))

    def test_frivolous_challenge_forfeits_bond(self):
        sid = self._submit(self.honest)
        outcome = self.manager.challenge(sid, challenge_bond=1_000, now=5.0)
        self.assertFalse(outcome.accepted)
        self.assertEqual(outcome.forfeited_challenger_bond, 1_000)
        self.assertEqual(outcome.slashed, 0)
        self.assertEqual(self.manager.status(sid), SettlementStatus.PENDING)
        self.assertEqual(self.competition.solver_stakes[self.solver.address], 50_000)

    def test_late_and_unknown_challenges_rejected(self):
        sid = self._submit(self._skim_settlement(), now=0.0)
        late = self.manager.challenge(sid, 1_000, now=301.0)
        self.assertFalse(late.accepted)
        self.assertIn("window", late.reason)
        self.assertFalse(self.manager.challenge(b"\x00" * 32, 1_000, now=1.0).accepted)

    def test_finalization_after_window(self):
        sid = self._submit(self.honest, now=0.0)
        self.assertFalse(self.manager.finalize(sid, now=100.0))  # window still open
        self.assertTrue(self.manager.finalize(sid, now=301.0))
        self.assertEqual(self.manager.status(sid), SettlementStatus.FINALIZED)
        perf = self.competition.solver_performance[self.solver.address]
        self.assertEqual(perf.successful_executions, 1)
        self.assertGreater(perf.total_surplus, 0)
        self.assertFalse(self.manager.challenge(sid, 1_000, now=302.0).accepted)  # too late/final
        self.assertFalse(self.manager.finalize(sid, now=400.0))  # idempotent

    def test_fraud_cannot_finalize(self):
        sid = self._submit(self._skim_settlement())
        self.manager.challenge(sid, 1_000, now=1.0)
        self.assertFalse(self.manager.finalize(sid, now=1000.0))

    def test_manager_snapshots_state_so_later_changes_do_not_matter(self):
        sid = self._submit(self.honest)
        Watcher(self.state).accept(self.batch, self.honest)  # live state moves on
        outcome = self.manager.challenge(sid, 1_000, now=1.0)
        self.assertFalse(outcome.accepted)  # still judged against the pre-batch state
        self.assertEqual(outcome.reason, "settlement is valid; challenge bond forfeited")

    def _skim_settlement(self):
        changes = {a: dict(d) for a, d in self.honest.balance_changes.items()}
        changes[self.alice.address]["USDC"] -= 5 * USDC
        changes[self.solver.address]["USDC"] += 5 * USDC
        return replace(self.honest, balance_changes=changes)


if __name__ == '__main__':
    unittest.main()
