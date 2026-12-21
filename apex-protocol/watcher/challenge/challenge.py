"""
APEX Protocol - Watchers and the challenge game

Because execution is deterministic, fraud detection is just re-execution: a watcher
rebuilds the settlement a solver should have published and compares. Any difference
is a provable violation.

``verify_settlement`` is the pure verifier. ``ChallengeManager`` models the
dispute window around it: settlements are PENDING for ``challenge_window`` seconds;
a valid challenge rejects the settlement and slashes the solver (half of the slash
rewards the challenger, the rest is burned); an invalid challenge forfeits the
challenger's bond to the solver (griefing resistance); an unchallenged settlement
FINALIZES.

In production the on-chain contract performs the re-execution step; here the
manager does, using the same ``verify_settlement`` so behaviour is identical.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional
import copy

from core.batch.auction import clear_batch
from core.batch.fees import DEFAULT_FEES, FeeSchedule
from core.batch.settlement import (
    Settlement,
    balance_changes_from_executions,
    executions_from_commitments,
    trader_surplus,
    validate_commitments,
)
from core.batch.types import Batch
from core.intent.intent import BPS
from core.state.state_manager import DeterministicStateManager
from solver.competition.solver_competition import SolverCompetition


class ViolationType(Enum):
    WRONG_BATCH = "WRONG_BATCH"  # settlement is for a different batch / state
    ILLEGAL_COMMITMENT = "ILLEGAL_COMMITMENT"  # fill outside an intent's limits, unknown intent, ...
    BELOW_BASELINE = "BELOW_BASELINE"  # traders get less than the public uniform-price clearing
    BALANCE_MISMATCH = "BALANCE_MISMATCH"  # published ledger deltas differ from the correct ones
    COMPLETION_MISMATCH = "COMPLETION_MISMATCH"  # published completed-intent set is wrong
    INSOLVENT = "INSOLVENT"  # settlement would overdraw a balance (e.g. the solver's)
    STATE_ROOT_MISMATCH = "STATE_ROOT_MISMATCH"  # claimed new root is not the real one


@dataclass(frozen=True)
class Violation:
    type: ViolationType
    detail: str


def verify_settlement(batch: Batch, settlement: Settlement,
                      state_before: DeterministicStateManager,
                      fees: FeeSchedule = DEFAULT_FEES) -> List[Violation]:
    """
    Re-execute ``settlement`` and return every violation found (empty == valid).

    ``state_before`` must be the ledger state *before* the batch is applied.
    """
    violations: List[Violation] = []

    if settlement.batch_id != batch.batch_id:
        return [Violation(ViolationType.WRONG_BATCH,
                          f"settlement for batch {settlement.batch_id}, expected {batch.batch_id}")]
    if batch.state_root != state_before.state_root:
        return [Violation(ViolationType.WRONG_BATCH,
                          "batch was cut against a different state root")]

    errors = validate_commitments(batch, settlement.commitments)
    if errors:
        return [Violation(ViolationType.ILLEGAL_COMMITMENT, e) for e in errors]

    baseline = trader_surplus(batch, clear_batch(batch, fees).to_commitments())
    surplus = trader_surplus(batch, settlement.commitments)
    if surplus < baseline:
        violations.append(Violation(
            ViolationType.BELOW_BASELINE, f"surplus {surplus} < baseline {baseline}"))

    executions = executions_from_commitments(batch, settlement.commitments, fees)
    correct_changes = balance_changes_from_executions(executions, settlement.solver, fees)
    correct_completions = tuple(sorted(e.intent_hash for e in executions))

    if settlement.balance_changes != correct_changes:
        violations.append(Violation(
            ViolationType.BALANCE_MISMATCH, "published balance changes differ from re-execution"))
    if tuple(settlement.intent_completions) != correct_completions:
        violations.append(Violation(
            ViolationType.COMPLETION_MISMATCH, "published completed intents differ from re-execution"))

    try:
        correct_root = state_before.preview_root(
            correct_changes, list(correct_completions), {}, batch.batch_id)
    except ValueError as exc:
        violations.append(Violation(ViolationType.INSOLVENT, str(exc)))
    else:
        if (settlement.claimed_state_root is not None
                and settlement.claimed_state_root != correct_root):
            violations.append(Violation(
                ViolationType.STATE_ROOT_MISMATCH, "claimed state root differs from re-execution"))

    return violations


class Watcher:
    """A permissionless watcher: keeps its own state copy and checks settlements against it."""

    def __init__(self, state: Optional[DeterministicStateManager] = None,
                 fees: FeeSchedule = DEFAULT_FEES):
        self.state = state if state is not None else DeterministicStateManager()
        self.fees = fees

    def check(self, batch: Batch, settlement: Settlement) -> List[Violation]:
        return verify_settlement(batch, settlement, self.state, self.fees)

    def accept(self, batch: Batch, settlement: Settlement, timestamp_ms: int = 0) -> List[Violation]:
        """Verify and, if valid, apply to the watcher's own state. Returns the violations."""
        violations = self.check(batch, settlement)
        if not violations:
            self.state.apply_batch(
                settlement.batch_id, settlement.balance_changes,
                list(settlement.intent_completions), {}, timestamp_ms)
        return violations


class SettlementStatus(Enum):
    PENDING = "PENDING"
    FINALIZED = "FINALIZED"
    REJECTED = "REJECTED"


@dataclass
class TrackedSettlement:
    settlement: Settlement
    batch: Batch
    state_before: DeterministicStateManager  # frozen copy used for re-execution
    performance_bond: int
    window_end: float
    status: SettlementStatus = SettlementStatus.PENDING


@dataclass
class ChallengeOutcome:
    accepted: bool  # True if the challenge proved fraud
    reason: str
    violations: List[Violation] = field(default_factory=list)
    slashed: int = 0
    challenger_reward: int = 0
    burned: int = 0
    forfeited_challenger_bond: int = 0  # paid to the solver when a challenge fails
    new_solver_stake: Optional[int] = None  # mirror into state via solver_stake_updates


class ChallengeManager:
    """Dispute window, slashing and finalization for published settlements."""

    def __init__(self, competition: SolverCompetition, fees: FeeSchedule = DEFAULT_FEES,
                 challenge_window: Optional[float] = None, reward_bps: int = 5_000):
        self.competition = competition
        self.fees = fees
        self.challenge_window = (competition.challenge_window
                                 if challenge_window is None else challenge_window)
        self.reward_bps = reward_bps  # share of a slash paid to the successful challenger
        self.tracked: Dict[bytes, TrackedSettlement] = {}

    def submit(self, batch: Batch, settlement: Settlement,
               state_before: DeterministicStateManager,
               performance_bond: int, now: float) -> bytes:
        """Publish a settlement; returns its id. ``state_before`` is copied."""
        sid = settlement.hash()
        self.tracked[sid] = TrackedSettlement(
            settlement=settlement,
            batch=batch,
            state_before=copy.deepcopy(state_before),
            performance_bond=performance_bond,
            window_end=now + self.challenge_window,
        )
        return sid

    def status(self, settlement_id: bytes) -> SettlementStatus:
        return self.tracked[settlement_id].status

    def challenge(self, settlement_id: bytes, challenge_bond: int, now: float) -> ChallengeOutcome:
        """Challenge a pending settlement by re-executing it."""
        tracked = self.tracked.get(settlement_id)
        if tracked is None:
            return ChallengeOutcome(False, "unknown settlement")
        if tracked.status != SettlementStatus.PENDING:
            return ChallengeOutcome(False, f"settlement already {tracked.status.value}")
        if now > tracked.window_end:
            return ChallengeOutcome(False, "challenge window closed")

        violations = verify_settlement(
            tracked.batch, tracked.settlement, tracked.state_before, self.fees)
        solver = tracked.settlement.solver

        if not violations:
            return ChallengeOutcome(
                False, "settlement is valid; challenge bond forfeited",
                forfeited_challenger_bond=challenge_bond)

        tracked.status = SettlementStatus.REJECTED
        slashed = self.competition.slash_solver(
            solver, tracked.performance_bond, violations[0].type.value)
        reward = slashed * self.reward_bps // BPS
        self.competition.update_solver_performance(solver, success=False, slashed_amount=0)
        return ChallengeOutcome(
            True, "fraud proven", violations=violations,
            slashed=slashed, challenger_reward=reward, burned=slashed - reward,
            new_solver_stake=self.competition.solver_stakes.get(solver, 0),
        )

    def finalize(self, settlement_id: bytes, now: float) -> bool:
        """Finalize an unchallenged settlement once its window has passed."""
        tracked = self.tracked.get(settlement_id)
        if tracked is None or tracked.status != SettlementStatus.PENDING:
            return False
        if now <= tracked.window_end:
            return False
        tracked.status = SettlementStatus.FINALIZED
        surplus = trader_surplus(tracked.batch, tracked.settlement.commitments)
        self.competition.update_solver_performance(
            tracked.settlement.solver, success=True, surplus=surplus)
        return True
