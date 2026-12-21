"""
APEX Protocol - Solver Competition Module

Solvers compete for the right to settle each batch by maximizing *trader surplus*:
the total quote units traders gain relative to their own limit prices.

Rules enforced at bid time (so everything left in an auction is legal and ranked):
* the bid is signed by the solver's key (bids are attributable and slashable);
* the solver is registered and its performance bond is covered by its stake;
* every commitment respects the limit and size of the intent it fills;
* total surplus is at least that of the public baseline (the uniform-price clearing),
  so traders can never do worse than the reference execution.

Selection is a pure function of the submitted bids and the batch id - no wall clock,
no floats - so every node picks the same winner. To discourage monopolies, any bid
within ``rotation_tolerance_bps`` of the best surplus is eligible, and the winner
rotates among eligible solvers by batch id.
"""

from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional
import hashlib
import json
import logging
import time

from core.batch.auction import clear_batch
from core.batch.fees import DEFAULT_FEES, FeeSchedule
from core.batch.settlement import trader_surplus, validate_commitments
from core.batch.types import Batch
from core.intent.intent import BPS, IntentCommitment, KeyPair, verify_signature

logger = logging.getLogger("apex.solver")

_BID_DOMAIN = b"APEX/bid/v1\x00"


@dataclass
class SolverBid:
    """
    A solver's bid to settle a batch.

    ``solver`` is the hex Ed25519 public key of the bidder. ``submitted_at`` is
    informational only and is not part of the signed payload.
    """
    solver: str
    batch_id: int
    intent_commitments: List[IntentCommitment]
    performance_bond: int  # slashing collateral backing this bid
    signature: str = ""
    submitted_at: float = 0.0

    def signing_payload(self) -> bytes:
        body = {
            "solver": self.solver,
            "batch_id": self.batch_id,
            "performance_bond": self.performance_bond,
            "commitments": sorted((c.to_dict() for c in self.intent_commitments),
                                  key=lambda d: d["intent_hash"]),
        }
        return _BID_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def hash(self) -> bytes:
        return hashlib.sha256(self.signing_payload()).digest()

    def verify_signature(self) -> bool:
        return verify_signature(self.solver, self.signature, self.signing_payload())

    def signed_by(self, keypair: KeyPair) -> "SolverBid":
        if keypair.address != self.solver:
            raise ValueError("keypair does not match bid.solver")
        return replace(self, signature=keypair.sign(self.signing_payload()))


@dataclass
class SolverAuction:
    """An auction for the right to settle one batch."""
    batch: Batch
    bid_deadline: float
    minimum_solvers: int
    baseline_surplus: int
    bids: List[SolverBid] = field(default_factory=list)
    surplus: Dict[str, int] = field(default_factory=dict)  # solver -> bid surplus
    rejections: Dict[str, str] = field(default_factory=dict)  # solver -> reason
    winner: Optional[str] = None
    status: str = "OPEN"  # OPEN, CLOSED, FINALIZED

    @property
    def batch_id(self) -> int:
        return self.batch.batch_id

    @property
    def competitive(self) -> bool:
        """True if at least ``minimum_solvers`` distinct legal bids were received."""
        return len(self.bids) >= self.minimum_solvers

    def close(self):
        if self.status == "OPEN":
            self.status = "CLOSED"


@dataclass
class SolverPerformance:
    """Track record of a solver. Integer counters only."""
    solver: str
    total_batches: int = 0
    successful_executions: int = 0
    failed_executions: int = 0
    total_slashed: int = 0
    total_surplus: int = 0

    @property
    def success_rate_bps(self) -> int:
        """Laplace-smoothed success rate in bps (a new solver starts at 50%)."""
        return (self.successful_executions + 1) * BPS // (self.total_batches + 2)

    @property
    def reputation_score(self) -> int:
        """Reputation in basis points."""
        return self.success_rate_bps


class SolverCompetition:
    """Runs solver auctions and tracks solver stakes and performance."""

    def __init__(self, min_solvers: int = 3, challenge_window: int = 300,
                 bid_window: float = 0.1, rotation_tolerance_bps: int = 500,
                 min_bond: int = 1, require_registration: bool = True,
                 fees: FeeSchedule = DEFAULT_FEES):
        self.min_solvers = min_solvers
        self.challenge_window = challenge_window  # seconds a settlement can be disputed
        self.bid_window = bid_window  # seconds bids are accepted after batch creation
        self.rotation_tolerance_bps = rotation_tolerance_bps
        self.min_bond = min_bond
        self.require_registration = require_registration
        self.fees = fees
        self.solver_performance: Dict[str, SolverPerformance] = {}
        self.solver_stakes: Dict[str, int] = {}  # solver -> registered stake
        self.auctions: Dict[int, SolverAuction] = {}
        self.winner_history: List[str] = []

    # ---------------------------------------------------------------- auctions

    def request_solver_bids(self, batch: Batch) -> SolverAuction:
        """
        Open an auction for ``batch``. The baseline surplus (the public uniform-price
        clearing) is computed once here and is the floor every bid must clear.
        """
        baseline = clear_batch(batch, self.fees).to_commitments()
        auction = SolverAuction(
            batch=batch,
            bid_deadline=batch.creation_time + self.bid_window,
            minimum_solvers=self.min_solvers,
            baseline_surplus=trader_surplus(batch, baseline),
        )
        self.auctions[batch.batch_id] = auction
        return auction

    def submit_bid(self, bid: SolverBid, now: Optional[float] = None) -> bool:
        """
        Validate and record a bid. Returns False (with the reason stored in
        ``auction.rejections``) if it is late, unsigned, unfunded, illegal or worse
        than the baseline. ``now`` defaults to the wall clock; it only gates the
        bid deadline and never influences winner selection.
        """
        auction = self.auctions.get(bid.batch_id)
        if auction is None:
            return False

        def reject(reason: str) -> bool:
            auction.rejections[bid.solver] = reason
            return False

        now = time.time() if now is None else now
        if auction.status != "OPEN":
            return reject("auction closed")
        if now > auction.bid_deadline:
            return reject("auction deadline passed")
        if bid.solver in auction.surplus:
            return reject("duplicate bid")
        if not bid.verify_signature():
            return reject("invalid signature")
        if bid.performance_bond < self.min_bond:
            return reject("bond below minimum")
        if self.require_registration:
            stake = self.solver_stakes.get(bid.solver, 0)
            if stake <= 0:
                return reject("solver not registered")
            if bid.performance_bond > stake:
                return reject("bond exceeds stake")

        errors = validate_commitments(auction.batch, bid.intent_commitments)
        if errors:
            return reject("illegal commitments: " + "; ".join(errors[:3]))
        surplus = trader_surplus(auction.batch, bid.intent_commitments)
        if surplus < auction.baseline_surplus:
            return reject("surplus below baseline")

        auction.bids.append(bid)
        auction.surplus[bid.solver] = surplus
        self.solver_performance.setdefault(bid.solver, SolverPerformance(solver=bid.solver))
        return True

    def select_winning_bid(self, batch_id: int) -> Optional[SolverBid]:
        """
        Pick the winner deterministically.

        1. Rank by trader surplus (higher is better).
        2. Everything within ``rotation_tolerance_bps`` of the best surplus is eligible.
        3. Eligible bidders are ordered by address and ``batch_id % len(eligible)``
           picks the winner, so repeated near-ties rotate instead of going to one solver.
        """
        auction = self.auctions.get(batch_id)
        if auction is None or not auction.bids:
            return None

        best = max(auction.surplus.values())
        floor_bps = BPS - self.rotation_tolerance_bps
        eligible = sorted(
            (b for b in auction.bids if auction.surplus[b.solver] * BPS >= best * floor_bps),
            key=lambda b: b.solver,
        )
        winner = eligible[batch_id % len(eligible)]

        auction.winner = winner.solver
        auction.status = "FINALIZED"
        self.winner_history.append(winner.solver)
        concentrated = self.detect_concentration()
        if concentrated:
            logger.warning("win concentration detected: %s", [s[:12] for s in concentrated])
        return winner

    def detect_concentration(self, window: int = 100, threshold_bps: int = 5_000) -> List[str]:
        """
        Solvers that won more than ``threshold_bps`` of the last ``window`` auctions.
        Needs at least ``min_solvers`` auctions of history before it reports anything.

        (This replaces a bid-variance "cartel" heuristic that fired whenever solvers
        converged on the same best execution, which is what healthy competition
        looks like.)
        """
        recent = self.winner_history[-window:]
        if len(recent) < max(self.min_solvers, 1) * 2:
            return []
        counts: Dict[str, int] = {}
        for solver in recent:
            counts[solver] = counts.get(solver, 0) + 1
        return sorted(s for s, c in counts.items() if c * BPS > len(recent) * threshold_bps)

    # ----------------------------------------------------------- solver registry

    def register_solver(self, solver: str, stake: int):
        """Register a solver (permissionless: just post stake)."""
        self.solver_stakes[solver] = stake
        self.solver_performance.setdefault(solver, SolverPerformance(solver=solver))

    def update_solver_performance(self, solver: str, success: bool,
                                  slashed_amount: int = 0, surplus: int = 0):
        """Record the outcome of a settled batch."""
        perf = self.solver_performance.setdefault(solver, SolverPerformance(solver=solver))
        perf.total_batches += 1
        if success:
            perf.successful_executions += 1
        else:
            perf.failed_executions += 1
        perf.total_slashed += slashed_amount
        perf.total_surplus += surplus

    def get_eligible_solvers(self, min_stake: int, min_reputation_bps: int = 0) -> List[str]:
        """Registered solvers with enough stake and reputation, in address order."""
        return sorted(
            s for s, stake in self.solver_stakes.items()
            if stake >= min_stake
            and self.solver_performance.get(s, SolverPerformance(s)).reputation_score
            >= min_reputation_bps
        )

    def slash_solver(self, solver: str, amount: int, reason: str) -> int:
        """Slash up to ``amount`` of a solver's stake. Returns the amount actually slashed."""
        if solver not in self.solver_stakes or amount <= 0:
            return 0
        actual = min(amount, self.solver_stakes[solver])
        self.solver_stakes[solver] -= actual
        perf = self.solver_performance.setdefault(solver, SolverPerformance(solver=solver))
        perf.total_slashed += actual
        logger.warning("solver slashed: %s amount=%d reason=%s", solver[:12], actual, reason)
        return actual
