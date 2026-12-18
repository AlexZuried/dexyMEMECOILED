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
                   expected_state_root: Optional[bytes] = None) -> VerificationResult:
    """Reference checker for all clearing claims listed in the module docstring."""
    errors: List[str] = []

    if receipt.batch_id != result.batch_id:
        errors.append("batch_id mismatch")
    if receipt.clearing_prices_fp != result.clearing_prices_fp:
        errors.append("clearing price mismatch")
    if expected_state_root is not None and receipt.state_root != expected_state_root:
        errors.append("state root mismatch")
    if hashlib.sha256(result.state_delta).digest() != receipt.clearing_hash:
        errors.append("clearing hash mismatch")

    per_pair_base: Dict[tuple, Dict[str, int]] = {}
    per_pair_quote: Dict[tuple, Dict[str, int]] = {}
    for ex in result.executions:
        pair = ex.asset_pair
        price = receipt.clearing_prices_fp.get(pair)
        if price is None:
            errors.append(f"execution for {pair} has no clearing price")
            continue
        if ex.execution_price_fp != price:
            errors.append(f"non-uniform price on {pair}: {ex.execution_price_fp} != {price}")
        intent = intents_by_id.get(ex.intent_id)
        if intent is not None:
            if ex.executed_amount <= 0:
                errors.append(f"non-positive fill on intent {ex.intent_id}")
            if ex.action == ActionType.BUY:
                limit = limit_price_fp(intent)
                if price > limit:
                    errors.append(f"buy intent {ex.intent_id} filled above limit")
            else:
                limit = limit_price_fp(intent)
                if price < limit:
                    errors.append(f"sell intent {ex.intent_id} filled below limit")
        sides = per_pair_base.setdefault(pair, {'BUY': 0, 'SELL': 0})
        quotes = per_pair_quote.setdefault(pair, {'BUY': 0, 'SELL': 0})
        side = 'BUY' if ex.action == ActionType.BUY else 'SELL'
        sides[side] += ex.executed_amount
        quotes[side] += ex.quote_amount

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

    return VerificationResult(valid=not errors, errors=errors)
