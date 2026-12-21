"""
APEX Protocol - Settlement construction and verification primitives

A *settlement* is the ledger effect of a set of fills. Given a batch and a list of
:class:`IntentCommitment` the whole settlement is a pure function: executions,
fees, balance changes, completed intents. Solvers build it, watchers rebuild it
and compare - that is the entire fraud-proof mechanism.

Conservation is structural: the settling solver is the counterparty of every
trader, so its balance change is defined as the negative sum of everyone else's.
Verification therefore reduces to (a) are the fills legal for each intent and
(b) can the solver afford the net position it takes on.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple
import hashlib
import json

from ..intent.intent import ActionType, IntentCommitment
from .fees import DEFAULT_FEES, RELAYER_POOL, FeeSchedule
from .types import Batch, Execution

BalanceChanges = Dict[str, Dict[str, int]]


def validate_commitments(batch: Batch, commitments: Sequence[IntentCommitment]) -> List[str]:
    """Return human-readable problems with ``commitments`` (empty list == legal)."""
    errors: List[str] = []
    by_hash = batch.intent_by_hash()
    seen = set()
    for c in commitments:
        intent = by_hash.get(c.intent_hash)
        if intent is None:
            errors.append(f"unknown intent {c.intent_hash[:12]}")
            continue
        if c.intent_hash in seen:
            errors.append(f"duplicate commitment for intent {c.intent_hash[:12]}")
            continue
        seen.add(c.intent_hash)
        if intent.action not in (ActionType.BUY, ActionType.SELL):
            errors.append(f"intent {c.intent_hash[:12]} has unsupported action {intent.action.value}")
        elif not intent.accepts_fill(c.executed_amount, c.quote_amount):
            errors.append(f"fill violates limits of intent {c.intent_hash[:12]}")
    return errors


def trader_surplus(batch: Batch, commitments: Sequence[IntentCommitment]) -> int:
    """
    Total quote units traders gain versus their own limit prices. This is the
    objective solvers compete on. Only meaningful for legal commitments.
    """
    by_hash = batch.intent_by_hash()
    total = 0
    for c in commitments:
        intent = by_hash.get(c.intent_hash)
        if intent is not None:
            total += intent.surplus(c.executed_amount, c.quote_amount)
    return total


def executions_from_commitments(batch: Batch, commitments: Sequence[IntentCommitment],
                                fees: FeeSchedule = DEFAULT_FEES) -> List[Execution]:
    """Executions (with fees) for legal commitments, in canonical batch order."""
    by_hash = batch.intent_by_hash()
    by_commit = {c.intent_hash: c for c in commitments}
    executions: List[Execution] = []
    for intent in batch.intents:
        c = by_commit.get(intent.hash_hex)
        if c is None:
            continue
        executions.append(Execution(
            intent_hash=c.intent_hash,
            intent_id=intent.intent_id,
            trader=intent.trader,
            asset_pair=intent.asset_pair,
            action=intent.action,
            base_amount=c.executed_amount,
            quote_amount=c.quote_amount,
            fee=fees.fee(c.quote_amount),
            route=c.route,
        ))
    return executions


def balance_changes_from_executions(executions: Sequence[Execution], solver: str,
                                    fees: FeeSchedule = DEFAULT_FEES) -> BalanceChanges:
    """
    Ledger deltas for a set of executions.

    Buyers receive base and pay ``quote + fee``; sellers deliver base and receive
    ``quote - fee``. The relayer pool is credited its fee share and the solver
    takes the other side of everything else, so every asset sums to exactly zero.
    """
    changes: BalanceChanges = {}

    def add(address: str, asset: str, delta: int):
        if delta:
            changes.setdefault(address, {})
            changes[address][asset] = changes[address].get(asset, 0) + delta

    fee_by_quote: Dict[str, int] = {}
    for e in executions:
        base, quote = e.asset_pair
        fee_by_quote[quote] = fee_by_quote.get(quote, 0) + e.fee
        if e.action == ActionType.BUY:
            add(e.trader, base, e.base_amount)
            add(e.trader, quote, -(e.quote_amount + e.fee))
        else:
            add(e.trader, base, -e.base_amount)
            add(e.trader, quote, e.quote_amount - e.fee)

    for quote, total_fee in sorted(fee_by_quote.items()):
        _, relayer_share = fees.split(total_fee)
        add(RELAYER_POOL, quote, relayer_share)

    net: Dict[str, int] = {}
    for assets in changes.values():
        for asset, delta in assets.items():
            net[asset] = net.get(asset, 0) + delta
    for asset, total in sorted(net.items()):
        add(solver, asset, -total)

    # drop entries that cancelled out
    cleaned: BalanceChanges = {}
    for address, assets in changes.items():
        kept = {a: d for a, d in assets.items() if d}
        if kept:
            cleaned[address] = kept
    return cleaned


@dataclass(frozen=True)
class Settlement:
    """
    What a winning solver publishes for a batch: the fills, the resulting ledger
    deltas, the intents completed, and the state root it claims results from them.
    """
    batch_id: int
    solver: str
    commitments: Tuple[IntentCommitment, ...]
    balance_changes: BalanceChanges
    intent_completions: Tuple[str, ...]
    claimed_state_root: Optional[bytes] = None  # None: root not claimed

    def hash(self) -> bytes:
        body = {
            "batch_id": self.batch_id,
            "solver": self.solver,
            "commitments": [c.to_dict() for c in self.commitments],
            "balance_changes": self.balance_changes,
            "intent_completions": list(self.intent_completions),
            "claimed_state_root": self.claimed_state_root.hex() if self.claimed_state_root else None,
        }
        return hashlib.sha256(
            b"APEX/settlement/v1\x00"
            + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).digest()


def build_settlement(batch: Batch, solver: str, commitments: Sequence[IntentCommitment],
                     fees: FeeSchedule = DEFAULT_FEES, state=None) -> Settlement:
    """
    Honestly construct the settlement for ``commitments``. Raises ``ValueError`` if
    any commitment is illegal. If ``state`` (a ``DeterministicStateManager``) is
    given, the resulting state root is previewed and claimed.
    """
    errors = validate_commitments(batch, commitments)
    if errors:
        raise ValueError("illegal commitments: " + "; ".join(errors))
    executions = executions_from_commitments(batch, commitments, fees)
    changes = balance_changes_from_executions(executions, solver, fees)
    completions = tuple(sorted(e.intent_hash for e in executions))
    claimed = None
    if state is not None:
        claimed = state.preview_root(changes, list(completions), {}, batch.batch_id)
    return Settlement(
        batch_id=batch.batch_id,
        solver=solver,
        commitments=tuple(commitments),
        balance_changes=changes,
        intent_completions=completions,
        claimed_state_root=claimed,
    )
