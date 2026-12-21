"""
APEX Protocol - Batch Auction Engine

Deterministic batch auction: intents are collected into time-window batches and
cleared at one uniform price per asset pair (see ``core/matching``).

``clear_batch`` is a *pure function* of the batch. That is what lets any node act
as a watcher: re-running it reproduces the reference ("baseline") execution that
solver bids are measured against.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Callable, Dict, List, Optional, Tuple
import hashlib
import json

from ..intent.intent import ActionType, IntentCommitment, TradingIntent
from ..matching.call_auction import Order, Side, clear_pair
from .fees import DEFAULT_FEES, FeeSchedule
from .settlement import executions_from_commitments
from .types import Batch, Execution

__all__ = ["Batch", "Execution", "ClearingResult", "clear_batch", "BatchAuctionEngine",
           "GENESIS_STATE_ROOT"]

GENESIS_STATE_ROOT = b"\x00" * 32


@dataclass
class ClearingResult:
    """Result of clearing a batch at uniform prices."""
    batch_id: int
    executions: List[Execution]
    clearing_prices: Dict[tuple, Fraction]  # asset_pair -> price (quote per base), exact
    unmatched_intents: List[str]  # hashes of admissible intents that received no fill
    rejected_intents: Dict[str, str]  # hash -> reason (never eligible for clearing)
    volume_by_pair: Dict[tuple, int]  # base units traded
    notional_by_pair: Dict[tuple, int]  # quote units traded (before fees)

    def to_commitments(self) -> List[IntentCommitment]:
        """The baseline execution expressed as solver commitments."""
        return [IntentCommitment(e.intent_hash, e.base_amount, e.quote_amount, e.route)
                for e in self.executions]

    def result_hash(self) -> bytes:
        """Canonical digest of the result; equal hashes mean identical executions."""
        body = {
            "batch_id": self.batch_id,
            "executions": [
                [e.intent_hash, e.base_amount, e.quote_amount, e.fee, e.route]
                for e in self.executions
            ],
            "prices": [[list(p), f"{v.numerator}/{v.denominator}"]
                       for p, v in sorted(self.clearing_prices.items())],
        }
        return hashlib.sha256(
            b"APEX/clearing/v1\x00"
            + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).digest()


def clear_batch(batch: Batch, fees: FeeSchedule = DEFAULT_FEES) -> ClearingResult:
    """
    Clear a batch: one uniform price per pair, maximum executable volume.

    Pure and deterministic: the result depends only on the batch's contents, not on
    the order intents arrived in, the wall clock, or the machine.
    """
    orders_by_pair: Dict[tuple, List[Order]] = defaultdict(list)
    rejected: Dict[str, str] = {}

    for intent in batch.intents:
        if intent.action not in (ActionType.BUY, ActionType.SELL):
            rejected[intent.hash_hex] = f"unsupported action {intent.action.value}"
            continue
        orders_by_pair[intent.asset_pair].append(Order(
            key=intent.hash_hex,
            side=Side(intent.action.value),
            quantity=intent.quantity,
            limit=intent.limit_price,
            priority=(-intent.stake_deposit, intent.deadline, intent.hash_hex),
        ))

    prices: Dict[tuple, Fraction] = {}
    volume: Dict[tuple, int] = {}
    notional: Dict[tuple, int] = {}
    commitments: List[IntentCommitment] = []

    for pair in sorted(orders_by_pair):
        cleared = clear_pair(orders_by_pair[pair])
        if cleared.price is None:
            continue
        prices[pair] = cleared.price
        volume[pair] = cleared.volume
        notional[pair] = sum(f.quote_amount for f in cleared.fills if f.side == Side.BUY)
        for fill in cleared.fills:
            if fill.quote_amount <= 0:
                # Sub-unit-price dust: a fill that would move zero quote is dropped.
                # The settling solver absorbs the (at most a few units of) base imbalance.
                continue
            commitments.append(IntentCommitment(
                fill.key, fill.base_amount, fill.quote_amount, "INTERNAL"))

    executions = executions_from_commitments(batch, commitments, fees)
    filled = {e.intent_hash for e in executions}
    unmatched = [i.hash_hex for i in batch.intents
                 if i.hash_hex not in filled and i.hash_hex not in rejected]

    return ClearingResult(
        batch_id=batch.batch_id,
        executions=executions,
        clearing_prices=prices,
        unmatched_intents=unmatched,
        rejected_intents=rejected,
        volume_by_pair=volume,
        notional_by_pair=notional,
    )


class BatchAuctionEngine:
    """
    Collects intents into batches and clears them.

    Intents that receive no fill stay in the pool until they expire (use
    :meth:`requeue_unmatched`). An intent that is *partially* filled is considered
    complete: the unfilled remainder lapses (immediate-or-cancel semantics).
    """

    def __init__(self, batch_window_ms: int = 200,
                 state_root_provider: Optional[Callable[[], bytes]] = None,
                 fees: FeeSchedule = DEFAULT_FEES):
        self.batch_window_ms = batch_window_ms
        self.batch_window = batch_window_ms / 1000.0  # seconds
        self.fees = fees
        self._state_root_provider = state_root_provider or (lambda: GENESIS_STATE_ROOT)
        self.pending_intents: List[TradingIntent] = []
        self._pending_hashes = set()
        self.current_batch_id = 0
        self.last_batch_time = 0.0
        # pair -> [(batch creation time in ms, clearing price)]
        self.price_history: Dict[tuple, List[Tuple[int, Fraction]]] = defaultdict(list)

    def add_intent(self, intent: TradingIntent) -> bool:
        """Add an intent to the pending pool. Returns False for a duplicate."""
        h = intent.hash_hex
        if h in self._pending_hashes:
            return False
        self._pending_hashes.add(h)
        self.pending_intents.append(intent)
        return True

    def collect_intents(self, current_time: float) -> Optional[Batch]:
        """
        Cut a batch if the window has closed. Expired intents are dropped. The batch
        timestamp is aligned to the window boundary, so two honest nodes cutting the
        same window agree on it.
        """
        if current_time - self.last_batch_time < self.batch_window:
            return None

        live = [i for i in self.pending_intents if i.deadline >= current_time]
        self.last_batch_time = current_time
        if not live:
            self.pending_intents = []
            self._pending_hashes = set()
            return None

        creation_ms = int(current_time * 1000) // self.batch_window_ms * self.batch_window_ms
        batch = Batch(
            batch_id=self.current_batch_id,
            intents=live,
            creation_time_ms=creation_ms,
            state_root=self._state_root_provider(),
        )
        self.current_batch_id += 1
        self.pending_intents = []
        self._pending_hashes = set()
        return batch

    def compute_clearing_prices(self, batch: Batch) -> ClearingResult:
        """Clear ``batch`` at uniform prices and record the prices in the history."""
        result = clear_batch(batch, self.fees)
        for pair, price in result.clearing_prices.items():
            self.price_history[pair].append((batch.creation_time_ms, price))
        return result

    def requeue_unmatched(self, batch: Batch, result: ClearingResult, current_time: float):
        """Put intents that received no fill back into the pool (if not yet expired)."""
        unmatched = set(result.unmatched_intents)
        for intent in batch.intents:
            if intent.hash_hex in unmatched and intent.deadline >= current_time:
                self.add_intent(intent)

    def get_last_price(self, asset_pair: tuple, now: float,
                       window_seconds: float = 3600.0) -> Optional[Fraction]:
        """Most recent clearing price for the pair within the window ending at ``now``."""
        now_ms = int(now * 1000)
        for t_ms, price in reversed(self.price_history.get(asset_pair, [])):
            if now_ms - t_ms <= window_seconds * 1000:
                return price
        return None

    def get_twap_price(self, asset_pair: tuple, now: float,
                       window_seconds: float = 3600.0) -> Optional[Fraction]:
        """
        Time-weighted average clearing price over the window ending at ``now``: each
        price is weighted by how long it was the latest price.
        """
        now_ms = int(now * 1000)
        points = [(t, p) for t, p in self.price_history.get(asset_pair, [])
                  if now_ms - t <= window_seconds * 1000]
        if not points:
            return None
        weighted = Fraction(0)
        total = 0
        for idx, (t, price) in enumerate(points):
            end = points[idx + 1][0] if idx + 1 < len(points) else max(now_ms, t)
            duration = end - t
            weighted += price * duration
            total += duration
        if total == 0:
            return points[-1][1]
        return weighted / total
