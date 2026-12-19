"""
APEX Protocol - Solver Competition Module

Solver bidding and selection mechanism for batch execution.

Selection is deterministic given the auction contents and the consensus
``now`` argument (no wall-clock time is read).  Price improvement is measured
in the direction favourable to traders:
* BUY commitment: ``baseline - committed`` (positive means trader pays less)
* SELL commitment: ``committed - baseline`` (positive means trader receives more)
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
import hashlib
import logging
import math

from ...core.intent.intent import IntentCommitment, ActionType
from ...core.batch.auction import Batch
from ...core.encoding import canonical_bytes
from ...utils.crypto import verify as _verify_signature
from .vcg import VCGCommitment, VCGOutcome, VCGAuction

logger = logging.getLogger("apex.solver_competition")

# Minimum permissionless solver bond required to submit any bid.
MIN_SOLVER_BOND = 1000


@dataclass
class SolverBid:
    """
    A solver's bid to execute a batch.

    Includes price improvement commitments and performance bond.
    """
    solver: str  # Solver address
    batch_id: int
    intent_commitments: List[IntentCommitment]
    clearing_prices: Dict[tuple, int]  # asset_pair -> committed fixed-point price
    signature: str
    performance_bond: int  # Slashing collateral
    timestamp: float = 0.0  # Consensus time (must be set deterministically)

    def signing_payload(self) -> bytes:
        """Canonical bytes signed by the solver (excludes the signature)."""
        return canonical_bytes({
            'solver': self.solver,
            'batch_id': self.batch_id,
            'intent_commitments': [
                {
                    'intent_id': c.intent_id,
                    'executed_amount': c.executed_amount,
                    'execution_price_fp': c.execution_price_fp,
                    'route': c.route,
                    'action': c.action.value if c.action is not None else None,
                    'asset_pair': list(c.asset_pair) if c.asset_pair is not None else None,
                }
                for c in self.intent_commitments
            ],
            'clearing_prices': [
                {'pair': list(pair), 'price_fp': price}
                for pair, price in sorted(self.clearing_prices.items())
            ],
            'performance_bond': self.performance_bond,
            'timestamp': round(self.timestamp * 1000),
        })

    def hash(self) -> bytes:
        """Compute deterministic hash of the bid."""
        return hashlib.sha256(self.signing_payload()).digest()

    def verify_signature(self, public_key: Optional[str] = None) -> bool:
        """Verify the bid signature against ``public_key`` (default: solver)."""
        key = public_key if public_key is not None else self.solver
        return _verify_signature(key, self.signing_payload(), self.signature)


@dataclass
class SolverAuction:
    """Represents an auction for batch execution rights."""
    batch_id: int
    bid_deadline: float
    minimum_solvers: int
    bids: List[SolverBid] = field(default_factory=list)
    winner: Optional[str] = None
    status: str = "OPEN"  # OPEN, CLOSED, FINALIZED

    def add_bid(self, bid: SolverBid, now: Optional[float] = None):
        """Add a bid to the auction if open and before deadline."""
        if self.status != "OPEN":
            raise ValueError(f"Auction is {self.status}")
        if now is not None and now > self.bid_deadline:
            raise ValueError("Auction deadline passed")
        if bid.batch_id != self.batch_id:
            raise ValueError(f"Invalid batch_id: {bid.batch_id} != {self.batch_id}")
        if any(existing.solver == bid.solver for existing in self.bids):
            raise ValueError(f"Duplicate bid from solver {bid.solver}")
        self.bids.append(bid)

    def close(self):
        """Close the auction to new bids."""
        self.status = "CLOSED"


@dataclass
class SolverPerformance:
    """Tracks historical performance of a solver."""
    solver: str
    total_batches: int = 0
    successful_executions: int = 0
    failed_executions: int = 0
    total_slashed: int = 0
    avg_price_improvement: float = 0.0
    last_active: float = 0.0

    @property
    def success_rate(self) -> float:
        if self.total_batches == 0:
            return 0.5
        return self.successful_executions / self.total_batches

    def reputation_score(self, now: float = 0.0) -> float:
        """Calculate composite reputation score at consensus time ``now``."""
        base_score = self.success_rate
        activity_bonus = min(0.1, math.log(max(1, self.total_batches)) * 0.01)
        recency = max(0.0, now - self.last_active) if self.last_active > 0 else 0.0
        recency_penalty = min(0.2, recency / 86400)  # Decay over days
        return max(0.0, min(1.0, base_score + activity_bonus - recency_penalty))


class SolverCompetition:
    """
    Manages solver competition for batch execution rights.

    Implements minimum-competition checks and deterministic anti-monopoly
    rotation.  Cartel detection emits observability signals; it never silently
    penalizes honest convergence on the same price.
    """

    def __init__(self, min_solvers: int = 3, challenge_window: int = 300):
        self.min_solvers = min_solvers
        self.challenge_window = challenge_window  # seconds
        self.solver_performance: Dict[str, SolverPerformance] = {}
        self.solver_stakes: Dict[str, int] = {}  # solver -> total stake
        self.auctions: Dict[int, SolverAuction] = {}
        self.price_improvement_history: List[float] = []
        self.epoch_surplus: Dict[int, Dict[str, int]] = {}
        self.epoch_counter: int = 0
        self.rotation_history: List[str] = []
        self._win_counts: Dict[str, int] = {}
        self._vcg_auctions: Dict[int, VCGAuction] = {}
        self._slashed_evidence: set = set()
        self.surplus_anomaly_alerts: List[str] = []
        # Verifiable clearing capabilities (core/crypto/capability.py)
        from ...core.crypto.capability import CapabilityRegistry
        self.capability_registry = CapabilityRegistry()
        self._capabilities: Dict[int, list] = {}

    def request_solver_bids(self, batch: Batch) -> SolverAuction:
        """Create auction for batch execution."""
        auction = SolverAuction(
            batch_id=batch.batch_id,
            bid_deadline=batch.creation_time + self.challenge_window,
            minimum_solvers=self.min_solvers,
        )
        self.auctions[batch.batch_id] = auction
        return auction

    def submit_bid(self, bid: SolverBid, now: Optional[float] = None) -> bool:
        """Validate and submit a solver bid to the appropriate auction."""
        if bid.batch_id not in self.auctions:
            return False
        auction = self.auctions[bid.batch_id]

        # Signature must be valid for the solver address.
        if not bid.signature or not bid.verify_signature():
            return False

        # Solvers must have skin in the game: a minimum stake and bond.
        stake = self.solver_stakes.get(bid.solver, 0)
        if stake <= 0:
            return False
        if bid.performance_bond < MIN_SOLVER_BOND:
            return False
        if bid.performance_bond > stake:
            return False

        try:
            auction.add_bid(bid, now=now)
        except ValueError:
            return False

        if bid.solver not in self.solver_performance:
            self.solver_performance[bid.solver] = SolverPerformance(solver=bid.solver)

        return True

    def select_winning_bid(self, batch_id: int, now: float = 0.0,
                           baseline_prices: Optional[Dict[tuple, int]] = None
                           ) -> Optional[SolverBid]:
        """
        Select the winning solver bid using deterministic scoring.

        Requires the auction to be OPEN with at least ``minimum_solvers``
        distinct valid bids; the auction transitions to FINALIZED and returns
        None if the requirement is not met (caller may retry later).

        Scoring: price improvement (60%), normalized stake (30%), historical
        performance (10%).  Bids within 5% of the top score are rotated by
        ``batch_id`` to prevent monopolies.
        """
        auction = self.auctions.get(batch_id)
        if auction is None or auction.status != "OPEN":
            return None
        if len(auction.bids) < auction.minimum_solvers:
            return None

        scored_bids = []
        for bid in auction.bids:
            price_improvement = self._price_improvement_score(bid, baseline_prices)
            stake_score = min(1.0, bid.performance_bond / max(1, MIN_SOLVER_BOND * 10))
            historical_score = self._get_historical_performance(bid.solver, now)

            total_score = (
                0.6 * price_improvement +
                0.3 * stake_score +
                0.1 * historical_score
            )
            scored_bids.append((total_score, bid))

        scored_bids.sort(key=lambda x: (-x[0], x[1].solver))

        # Anti-monopoly: rotate among top bidders using cumulative surplus
        # history, so rotation depends on observed performance rather than a
        # predictable batch_id modulo (which could be gamed).
        top_score = scored_bids[0][0]
        eligible_bids = [
            bid for score, bid in scored_bids
            if score >= top_score * 0.95 or score == top_score
        ]
        winner = self._rotate_by_history(eligible_bids)

        auction.winner = winner.solver
        auction.status = "FINALIZED"

        self.price_improvement_history.append(
            self._price_improvement_score(winner, baseline_prices)
        )
        return winner

    def _price_improvement_score(self, bid: SolverBid,
                                 baseline_prices: Optional[Dict[tuple, int]]) -> float:
        """
        Direction-aware, volume-weighted price improvement in [0, 1].

        Positive when the bid beats the baseline from the trader's point of
        view:
        * BUY:  ``(baseline - committed) / baseline``
        * SELL: ``(committed - baseline) / baseline``

        When no baseline is supplied for a commitment, improvement is 0 so
        bidders cannot manufacture a score by quoting arbitrary prices.
        """
        improvement_value = 0.0
        total_volume = 0
        for commitment in bid.intent_commitments:
            pair = commitment.asset_pair
            baseline = baseline_prices.get(pair) if baseline_prices and pair else None
            price = commitment.execution_price_fp
            if baseline is None or baseline <= 0 or price <= 0 or commitment.action is None:
                improvement = 0.0
            elif commitment.action == ActionType.SELL:
                improvement = (price - baseline) / baseline
            else:
                improvement = (baseline - price) / baseline
            improvement_value += improvement * commitment.executed_amount
            total_volume += commitment.executed_amount

        if total_volume <= 0:
            return 0.0
        raw = improvement_value / total_volume
        return max(0.0, min(1.0, raw))

    def _get_historical_performance(self, solver: str, now: float = 0.0) -> float:
        """Get historical performance score for a solver."""
        if solver not in self.solver_performance:
            return 0.5  # Default for new solvers
        return self.solver_performance[solver].reputation_score(now)

    def _detect_cartel_behavior(self, bids: List[SolverBid]) -> bool:
        """
        Heuristic cartel signal for monitoring (not an automatic penalty).

        Only flags suspiciously *identical* bids from distinct solvers, which
        is weak evidence; genuine independent convergence on the same market
        price is not flagged.  Includes a bid-hash duplicate check.
        """
        if len(bids) < 3:
            return False
        hashes = [b.hash() for b in bids]
        if len(set(hashes)) < len(hashes):
            logger.warning("Duplicate identical bids detected (possible copy-trading)")
            return True
        return False


    def _rotate_by_history(self, eligible: List[SolverBid]) -> SolverBid:
        """Pick the eligible solver with the lowest cumulative epoch surplus.

        Deterministic and unpredictable to outsiders ahead of the epoch, since
        it depends on past outcomes.  Ties fall back to solver address.
        """
        if not eligible:
            raise ValueError("no eligible bids")
        epoch = self.epoch_surplus.setdefault(self.epoch_counter, {})

        def key(bid: SolverBid):
            return (
                epoch.get(bid.solver, 0),          # lowest cumulative surplus
                self._win_counts.get(bid.solver, 0),  # fewest wins so far
                bid.solver,                        # deterministic tie-break
            )

        winner = min(eligible, key=key)
        self._win_counts[winner.solver] = self._win_counts.get(winner.solver, 0) + 1
        self.rotation_history.append(winner.solver)
        return winner

    # ---------------- VCG auction surface ----------------

    def open_vcg_auction(self, batch_id: int, min_solvers: Optional[int] = None) -> VCGAuction:
        auction = VCGAuction(batch_id, min_solvers or self.min_solvers)
        self._vcg_auctions[batch_id] = auction
        return auction

    def submit_vcg_bid(self, bid: VCGCommitment) -> Optional[str]:
        auction = self._vcg_auctions.get(bid.batch_id)
        if auction is None:
            return "no vcg auction for batch"
        stake = self.solver_stakes.get(bid.solver, 0)
        if stake <= 0:
            return "unregistered solver"
        if bid.bond > stake or bid.bond < MIN_SOLVER_BOND:
            return "bond out of range"
        return auction.submit(bid)

    def clear_vcg_auction(self, batch_id: int) -> Optional[VCGOutcome]:
        auction = self._vcg_auctions.get(batch_id)
        if auction is None:
            return None
        return auction.clear()

    # ---------------- verifiable clearing capabilities (crypto binding) ----------------

    def mint_clearing_capability(self, batch: Batch, asset_pair: tuple,
                                 price_fp: int, winner_key,
                                 winner_address: str,
                                 expiry_batch: Optional[int] = None):
        """Mint the bearer capability that is the *right to clear* one batch.

        Returns ``(capability, solver_claim)``.  The capability commits to the
        batch's intent Merkle root, the sealed clearing price, the winner, the
        batch draw beacon, and an expiry - and is signed by the winner.  The
        solver claim is the self-verifying claim emitted for the competition.
        """
        from ...core.crypto.capability import mint_capability
        from ...core.crypto.claims import SolverClaim
        cap = mint_capability(
            batch_id=batch.batch_id,
            batch_root=batch.intent_root(),
            asset_pair=asset_pair,
            price_fp=price_fp,
            winner_key=winner_key,
            winner_address=winner_address,
            draw_beacon=batch.draw_beacon(),
            expiry_batch=expiry_batch,
        )
        self._capabilities.setdefault(batch.batch_id, []).append(cap)
        self.capability_registry.register(cap)
        claim = SolverClaim(
            batch_id=batch.batch_id,
            capability_id=cap.commitment(),
            draw_beacon=cap.draw_beacon,
            winner=cap.winner,
            payment_fp=price_fp,
        )
        return cap, claim

    def register_capability(self, cap) -> Optional[str]:
        """Admit ``cap`` into the competition's one-shot capability registry."""
        if cap.batch_id not in self._capabilities:
            return "capability not minted by this competition"
        if cap not in self._capabilities[cap.batch_id]:
            return "capability not minted by this competition"
        return self.capability_registry.register(cap)

    def consume_capability(self, cap, witness: bytes) -> Optional[str]:
        """Spend ``cap`` with a clearing witness (first valid witness wins)."""
        if cap.batch_id not in self._capabilities:
            return "capability not minted by this competition"
        return self.capability_registry.consume(cap, witness)

    # ---------------- epoch surplus caps + surplus anomaly monitor ----------------

    def record_epoch_surplus(self, solver: str, surplus_fp: int) -> None:
        """Record realized solver surplus for the current epoch."""
        epoch = self.epoch_surplus.setdefault(self.epoch_counter, {})
        epoch[solver] = epoch.get(solver, 0) + max(0, surplus_fp)
        self._check_surplus_anomaly()

    def advance_epoch(self) -> int:
        """Close the current epoch (resets per-epoch caps); returns new epoch id."""
        self.epoch_counter += 1
        self.epoch_surplus.setdefault(self.epoch_counter, {})
        return self.epoch_counter

    def within_epoch_cap(self, solver: str, cap_fp: int) -> bool:
        """True if solver's cumulative surplus is within the epoch cap."""
        epoch = self.epoch_surplus.get(self.epoch_counter, {})
        return epoch.get(solver, 0) <= cap_fp

    def _check_surplus_anomaly(self) -> None:
        """Emit a signed-style alert if one solver dominates an epoch's surplus.

        Observation-only: this never silently penalizes a solver.  It replaces
        the old variance-based cartel heuristic that flagged honest convergence.
        """
        epoch = self.epoch_surplus.get(self.epoch_counter, {})
        total = sum(epoch.values())
        if total <= 0 or len(epoch) < 2:
            return
        top_solver, top_surplus = max(epoch.items(), key=lambda kv: kv[1])
        share = top_surplus / total
        if share > 0.9:
            alert = (f"epoch {self.epoch_counter}: solver {top_solver} holds "
                     f"{share:.0%} of surplus")
            if alert not in self.surplus_anomaly_alerts:
                self.surplus_anomaly_alerts.append(alert)
                logger.warning(alert)

    def update_solver_performance(self, solver: str, success: bool,
                                  slashed_amount: int = 0,
                                  price_improvement: float = 0.0,
                                  now: float = 0.0):
        """Update solver performance metrics after execution."""
        if solver not in self.solver_performance:
            self.solver_performance[solver] = SolverPerformance(solver=solver)

        perf = self.solver_performance[solver]
        perf.total_batches += 1
        if success:
            perf.successful_executions += 1
        else:
            perf.failed_executions += 1

        perf.total_slashed += slashed_amount
        perf.last_active = now
        n = perf.total_batches
        old_avg = perf.avg_price_improvement
        perf.avg_price_improvement = ((n - 1) * old_avg + price_improvement) / n

    def get_eligible_solvers(self, min_stake: int) -> List[str]:
        """Get list of solvers meeting minimum stake requirement."""
        return [solver for solver, stake in sorted(self.solver_stakes.items())
                if stake >= min_stake]

    def register_solver(self, solver: str, stake: int):
        """Register a new solver with stake."""
        if stake < 0:
            raise ValueError("Stake must be non-negative")
        self.solver_stakes[solver] = stake
        self.solver_performance[solver] = SolverPerformance(solver=solver)

    def slash_solver(self, solver: str, amount: int, reason: str,
                     evidence_id: Optional[str] = None) -> int:
        """Slash solver stake for misbehavior.

        If ``evidence_id`` is supplied the slash is idempotent: replaying the
        same evidence (e.g. a re-delivered alert) never slashes twice.  Returns
        the amount actually slashed.
        """
        if solver not in self.solver_stakes:
            return 0
        if evidence_id is not None:
            if evidence_id in self._slashed_evidence:
                return 0
            self._slashed_evidence.add(evidence_id)
        actual_slash = min(max(0, amount), self.solver_stakes[solver])
        self.solver_stakes[solver] -= actual_slash
        if solver in self.solver_performance:
            self.solver_performance[solver].total_slashed += actual_slash
        logger.warning("SOLVER SLASHED: solver=%s amount=%s reason=%s",
                       solver, actual_slash, reason)
        return actual_slash
