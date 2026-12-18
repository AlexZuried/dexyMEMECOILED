"""
APEX Protocol - VCG (Vickrey-Clarke-Groves) Solver Auction

Replaces hand-tuned scoring weights with a truthful mechanism.  Each solver
submits a bid that states a *trader surplus* (total improvement over the
intents' limit prices) and a fee it charges.  The auction awards the batch to
the solver maximizing net trader surplus, and the winner pays the
second-best net surplus as its clearing price.  Under this rule, bidding
truthfully is a dominant strategy: a solver cannot gain by misreporting its
surplus or fee.

Worked example (see docs/ECONOMICS.md):
    intents: BUY 1 ETH <= 2000 USDC, SELL 1 ETH >= 1900 USDC
    baseline surplus at clearing price P: (2000 - P) + (P - 1900) = 100 USDC
    Solver A claims surplus 100, fee 10 -> net 90
    Solver B claims surplus 100, fee 15 -> net 85
    Winner: A. A pays second-best net 85, retains 90 - 85 = 5 USDC.
"""

from dataclasses import dataclass
from typing import List, Optional
import hashlib

from ...core.encoding import PRICE_SCALE, canonical_bytes
from ...utils.crypto import verify as _verify_signature


@dataclass(frozen=True)
class VCGCommitment:
    """A solver's VCG bid for one batch."""
    solver: str
    batch_id: int
    claimed_surplus_fp: int  # total trader surplus promised, fixed-point
    fee_fp: int  # solver fee, fixed-point
    bond: int
    signature: str
    timestamp: float = 0.0

    @property
    def net_surplus_fp(self) -> int:
        return self.claimed_surplus_fp - self.fee_fp

    def signing_payload(self) -> bytes:
        return canonical_bytes({
            'domain': 'APEX-VCG-BID',
            'solver': self.solver,
            'batch_id': self.batch_id,
            'claimed_surplus_fp': self.claimed_surplus_fp,
            'fee_fp': self.fee_fp,
            'bond': self.bond,
            'timestamp': round(self.timestamp * 1000),
        })

    def verify_signature(self) -> bool:
        return _verify_signature(self.solver, self.signing_payload(), self.signature)

    def hash(self) -> bytes:
        return hashlib.sha256(self.signing_payload()).digest()


@dataclass(frozen=True)
class VCGOutcome:
    batch_id: int
    winner: Optional[VCGCommitment]
    clearing_net_surplus_fp: int  # second-best net surplus (winner's payment)
    winner_profit_fp: int  # winner's net surplus minus payment
    reason: str = ""


class VCGAuction:
    """Truthful batch-execution-rights auction."""

    def __init__(self, batch_id: int, min_solvers: int = 2):
        if min_solvers <= 0:
            raise ValueError("min_solvers must be positive")
        self.batch_id = batch_id
        self.min_solvers = min_solvers
        self._bids: List[VCGCommitment] = []
        self.finalized = False

    def submit(self, bid: VCGCommitment) -> Optional[str]:
        """Add a bid; returns an error string or None on success."""
        if self.finalized:
            return "auction finalized"
        if bid.batch_id != self.batch_id:
            return "wrong batch"
        if not bid.signature or not bid.verify_signature():
            return "invalid signature"
        if bid.fee_fp < 0 or bid.claimed_surplus_fp < 0:
            return "negative values"
        if bid.bond <= 0:
            return "missing bond"
        if any(existing.solver == bid.solver for existing in self._bids):
            return "duplicate solver"
        self._bids.append(bid)
        return None

    def clear(self) -> VCGOutcome:
        """Select winner by net surplus, charging the second-best net surplus."""
        self.finalized = True
        if len(self._bids) < self.min_solvers:
            return VCGOutcome(self.batch_id, None, 0, 0,
                              reason=f"need {self.min_solvers} bids, got {len(self._bids)}")
        ranked = sorted(
            self._bids,
            key=lambda b: (-b.net_surplus_fp, b.solver),
        )
        winner = ranked[0]
        payment = ranked[1].net_surplus_fp if len(ranked) > 1 else 0
        return VCGOutcome(
            batch_id=self.batch_id,
            winner=winner,
            clearing_net_surplus_fp=payment,
            winner_profit_fp=winner.net_surplus_fp - payment,
        )
