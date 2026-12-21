"""
APEX Protocol - Reference solver engine

Builds bids for a batch. The reference strategy is to take the public baseline
(uniform-price clearing) and optionally *give back* part of the solver's margin as
price improvement to win auctions - the real competition mechanism, since the
winner is whoever returns the most surplus to traders.

Real solvers would add ``EXTERNAL`` / ``CROSS_CHAIN`` routes to fill orders the
baseline cannot; those only differ in which ``IntentCommitment`` list they emit.
"""

from typing import List, Optional

from core.batch.auction import clear_batch
from core.batch.fees import DEFAULT_FEES, FeeSchedule
from core.batch.settlement import Settlement, build_settlement
from core.batch.types import Batch
from core.intent.intent import BPS, ActionType, IntentCommitment, KeyPair
from solver.competition.solver_competition import SolverBid


class SolverEngine:
    """A solver identity plus a bidding strategy."""

    def __init__(self, keypair: KeyPair, fees: FeeSchedule = DEFAULT_FEES):
        self.keypair = keypair
        self.fees = fees

    @property
    def address(self) -> str:
        return self.keypair.address

    def reference_commitments(self, batch: Batch) -> List[IntentCommitment]:
        """The baseline execution: what any honest node computes for the batch."""
        return clear_batch(batch, self.fees).to_commitments()

    def improved_commitments(self, batch: Batch, improvement_bps: int) -> List[IntentCommitment]:
        """
        Baseline fills with every trader's price improved by ``improvement_bps`` of
        the fill's quote amount, funded by the solver. Improvements only move in the
        trader's favour, so the result always respects their limits.
        """
        if not 0 <= improvement_bps < BPS:
            raise ValueError("improvement_bps must be in [0, 10000)")
        by_hash = batch.intent_by_hash()
        out: List[IntentCommitment] = []
        for c in self.reference_commitments(batch):
            shift = c.quote_amount * improvement_bps // BPS
            if by_hash[c.intent_hash].action == ActionType.BUY:
                quote = max(1, c.quote_amount - shift)  # buyer pays less
            else:
                quote = c.quote_amount + shift  # seller receives more
            out.append(IntentCommitment(c.intent_hash, c.executed_amount, quote, c.route))
        return out

    def build_bid(self, batch: Batch, performance_bond: int,
                  improvement_bps: int = 0) -> SolverBid:
        """A signed bid for ``batch``."""
        commitments = (self.improved_commitments(batch, improvement_bps)
                       if improvement_bps else self.reference_commitments(batch))
        return SolverBid(
            solver=self.address,
            batch_id=batch.batch_id,
            intent_commitments=commitments,
            performance_bond=performance_bond,
        ).signed_by(self.keypair)

    def build_settlement(self, batch: Batch, bid: SolverBid, state=None) -> Settlement:
        """The settlement a winning solver publishes (claims the resulting state root if ``state`` is given)."""
        return build_settlement(batch, self.address, bid.intent_commitments, self.fees, state)
