"""
APEX Protocol - Clearing Validity Proofs (reference checker)

Instead of trusting a 5-minute watcher window, every batch emits a
``ClearingReceipt`` whose claims can be checked deterministically.  This
module is the *reference checker*: a pure-Python verification of the clearing
claims.  A production deployment replaces ``verify_receipt`` with a succinct
(zkVM/STARK) proof over the same claims; the interface does not change.

What is verified:
1. Uniform price: every execution in the batch uses the same price per pair.
2. Limit compliance: each fill is within its intent's limit / min-out.
3. Base conservation: buy base volume == sell base volume.
4. Quote conservation: sum of buyer debits == sum of seller credits.
5. State linkage: the receipt's state root matches the post-batch root.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import hashlib

from ..encoding import PRICE_SCALE, canonical_bytes
from ..intent.intent import ActionType
from ..batch.auction import ClearingResult, Execution, limit_price_fp


@dataclass(frozen=True)
class ClearingReceipt:
    """Verifiable summary of one batch clearing."""
    batch_id: int
    clearing_prices_fp: Dict[tuple, int]
    total_base_volume: int
    total_quote_volume: int
    state_root: bytes  # post-batch state root
    clearing_hash: bytes  # hash of the full ClearingResult
    solver: Optional[str] = None  # winning solver address, if any

    def to_dict(self) -> dict:
        return {
            'batch_id': self.batch_id,
            'clearing_prices': [
                {'pair': list(pair), 'price_fp': price}
                for pair, price in sorted(self.clearing_prices_fp.items())
            ],
            'total_base_volume': self.total_base_volume,
            'total_quote_volume': self.total_quote_volume,
            'state_root': self.state_root.hex(),
            'clearing_hash': self.clearing_hash.hex(),
            'solver': self.solver,
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'ClearingReceipt':
        return cls(
            batch_id=data['batch_id'],
            clearing_prices_fp={
                tuple(item['pair']): item['price_fp']
                for item in data['clearing_prices']
            },
            total_base_volume=data['total_base_volume'],
            total_quote_volume=data['total_quote_volume'],
            state_root=bytes.fromhex(data['state_root']),
            clearing_hash=bytes.fromhex(data['clearing_hash']),
            solver=data.get('solver'),
        )

    def digest(self) -> bytes:
        """Deterministic receipt digest (what an L1 settlement posts)."""
        return hashlib.sha256(canonical_bytes(self.to_dict())).digest()


def build_receipt(result: ClearingResult, state_root: bytes,
                  solver: Optional[str] = None) -> ClearingReceipt:
    """Construct a receipt for a completed clearing."""
    return ClearingReceipt(
        batch_id=result.batch_id,
        clearing_prices_fp=dict(result.clearing_prices_fp),
        total_base_volume=result.total_base_volume,
        total_quote_volume=result.total_quote_volume,
        state_root=state_root,
        clearing_hash=hashlib.sha256(result.state_delta).digest(),
        solver=solver,
    )


@dataclass
class VerificationResult:
    valid: bool
    errors: List[str] = field(default_factory=list)


def verify_receipt(receipt: ClearingReceipt, result: ClearingResult,
                   intents_by_id: Dict[int, object],
                   expected_state_root: bytes) -> VerificationResult:
    """Reference checker for clearing claims (SPEC §9).

    Enforces:
    1. receipt/result linkage (batch id, price map, clearing hash, state root)
    2. uniform price and limit compliance per execution
    3. base and quote conservation per pair
    4. *optimality*: the claimed clearing price maximizes executed base volume
       over the supplied intent set (volume-max on crossable books)
    5. *completeness*: if the claimed book crosses (max buy limit >= min sell
       limit), at least one execution must exist; unmatched crossing intents
       are only allowed on the rationed side of the clearing price
    6. every filled intent's fill is positive and its limit is respected
    7. every execution references a supplied intent (fail-closed: a missing
       intent is an error, never a skipped check)
    8. the receipt's volume totals match the result and the executions
    """
    errors: List[str] = []

    if receipt.batch_id != result.batch_id:
        errors.append("batch_id mismatch")
    if receipt.clearing_prices_fp != result.clearing_prices_fp:
        errors.append("clearing price mismatch")
    if receipt.state_root != expected_state_root:
        errors.append("state root mismatch")
    if hashlib.sha256(result.state_delta).digest() != receipt.clearing_hash:
        errors.append("clearing hash mismatch")
    if receipt.total_base_volume != result.total_base_volume:
        errors.append(
            f"base volume mismatch: receipt={receipt.total_base_volume} "
            f"result={result.total_base_volume}"
        )
    if receipt.total_quote_volume != result.total_quote_volume:
        errors.append(
            f"quote volume mismatch: receipt={receipt.total_quote_volume} "
            f"result={result.total_quote_volume}"
        )

    per_pair_base: Dict[tuple, Dict[str, int]] = {}
    per_pair_quote: Dict[tuple, Dict[str, int]] = {}
    filled_by_pair: Dict[tuple, set] = {}
    for ex in result.executions:
        pair = ex.asset_pair
        price = receipt.clearing_prices_fp.get(pair)
        if price is None:
            errors.append(f"execution for {pair} has no clearing price")
            continue
        if ex.execution_price_fp != price:
            errors.append(f"non-uniform price on {pair}: {ex.execution_price_fp} != {price}")
        intent = intents_by_id.get(ex.intent_id)
        if intent is None:
            # Fail closed: without the intent there is nothing to check the
            # fill's limit against, so an execution for an unknown intent must
            # not pass. (An empty map previously skipped every limit check.)
            errors.append(f"execution for unknown intent {ex.intent_id}")
        else:
            if ex.executed_amount <= 0:
                errors.append(f"non-positive fill on intent {ex.intent_id}")
            if ex.action == ActionType.BUY:
                if price > limit_price_fp(intent):
                    errors.append(f"buy intent {ex.intent_id} filled above limit")
            else:
                if price < limit_price_fp(intent):
                    errors.append(f"sell intent {ex.intent_id} filled below limit")
        sides = per_pair_base.setdefault(pair, {'BUY': 0, 'SELL': 0})
        quotes = per_pair_quote.setdefault(pair, {'BUY': 0, 'SELL': 0})
        side = 'BUY' if ex.action == ActionType.BUY else 'SELL'
        sides[side] += ex.executed_amount
        quotes[side] += ex.quote_amount
        filled_by_pair.setdefault(pair, set()).add(ex.intent_id)

    for pair, sides in per_pair_base.items():
        if sides['BUY'] != sides['SELL']:
            errors.append(
                f"base imbalance on {pair}: buys={sides['BUY']} sells={sides['SELL']}"
            )
    for pair, quotes in per_pair_quote.items():
        if quotes['BUY'] != quotes['SELL']:
            errors.append(
                f"quote imbalance on {pair}: debits={quotes['BUY']} credits={quotes['SELL']}"
            )

    # Volume totals must equal what the executions actually add up to.
    sum_base = sum(sides['BUY'] for sides in per_pair_base.values())
    sum_quote = sum(quotes['BUY'] for quotes in per_pair_quote.values())
    if receipt.total_base_volume != sum_base:
        errors.append(
            f"base volume total {receipt.total_base_volume} != executions {sum_base}"
        )
    if receipt.total_quote_volume != sum_quote:
        errors.append(
            f"quote volume total {receipt.total_quote_volume} != executions {sum_quote}"
        )

    # ---- optimality: claimed price must maximize base volume on the book ----
    all_pairs = set(receipt.clearing_prices_fp) | set(per_pair_base)
    for intent in intents_by_id.values():
        pair = getattr(intent, 'asset_pair', None)
        if pair is not None:
            all_pairs.add(pair)
    for pair in sorted(all_pairs, key=str):
        claimed = receipt.clearing_prices_fp.get(pair)
        buys = [(limit_price_fp(i), i) for i in intents_by_id.values()
                if getattr(i, 'asset_pair', None) == pair
                and getattr(i, 'action', None) == ActionType.BUY]
        sells = [(limit_price_fp(i), i) for i in intents_by_id.values()
                 if getattr(i, 'asset_pair', None) == pair
                 and getattr(i, 'action', None) not in (None, ActionType.BUY)]
        if not buys or not sells:
            continue
        best_price = _best_price(buys, sells)
        if best_price is None:
            if claimed is not None:
                errors.append(f"clearing price on {pair} claimed for non-crossing book")
            continue
        if claimed is None:
            errors.append(f"crossing book on {pair} has no clearing price")
            continue
        if claimed != best_price:
            errors.append(
                f"clearing price on {pair} is not volume-maximizing: "
                f"claimed={claimed} best={best_price}"
            )
        # ---- completeness: crossing intents must be filled or rationed ----
        matched = per_pair_base.get(pair, {}).get('SELL', 0)
        buy_vol = sum(i.min_amount_out for limit, i in buys if limit > claimed)
        if matched <= 0 and any(limit >= min(l for l, _ in sells) for limit, _ in buys):
            errors.append(f"crossing book on {pair} produced no executions")
        filled = filled_by_pair.get(pair, set())
        for limit, intent in buys:
            if intent.intent_id not in filled and limit > claimed and buy_vol > matched:
                errors.append(
                    f"buy intent {intent.intent_id} with limit above clearing price left unfilled"
                )

    return VerificationResult(valid=not errors, errors=errors)


def _best_price(buys, sells) -> Optional[int]:
    """Reference volume-maximizing price (same rule as BatchAuctionEngine)."""
    from ..batch.auction import BatchAuctionEngine
    return BatchAuctionEngine()._find_clearing_price(buys, sells)
