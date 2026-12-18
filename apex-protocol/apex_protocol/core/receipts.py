"""
APEX Protocol - Execution Receipts

A receipt is the product surface: a compact, verifiable claim about one
intent's execution that any wallet or bot can verify offline.  Receipts carry
the batch id, clearing price, fill, quote amount, the solver that cleared the
batch, and a digest binding them together.  The reference verifier is
``verify_receipt`` in ``core/clearing/proof.py``; this module produces the
per-intent receipts and their signatures.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional
import hashlib

from .encoding import PRICE_SCALE, canonical_bytes
from .intent.intent import ActionType


@dataclass(frozen=True)
class IntentReceipt:
    intent_id: int
    trader: str
    batch_id: int
    asset_pair: tuple
    action: ActionType
    executed_amount: int
    execution_price_fp: int
    quote_amount: int
    solver: Optional[str]
    state_root: bytes
    clearing_hash: bytes

    def to_dict(self) -> dict:
        return {
            'intent_id': self.intent_id,
            'trader': self.trader,
            'batch_id': self.batch_id,
            'asset_pair': list(self.asset_pair),
            'action': self.action.value,
            'executed_amount': self.executed_amount,
            'execution_price_fp': self.execution_price_fp,
            'quote_amount': self.quote_amount,
            'solver': self.solver,
            'state_root': self.state_root.hex(),
            'clearing_hash': self.clearing_hash.hex(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'IntentReceipt':
        return cls(
            intent_id=data['intent_id'],
            trader=data['trader'],
            batch_id=data['batch_id'],
            asset_pair=tuple(data['asset_pair']),
            action=ActionType(data['action']),
            executed_amount=data['executed_amount'],
            execution_price_fp=data['execution_price_fp'],
            quote_amount=data['quote_amount'],
            solver=data.get('solver'),
            state_root=bytes.fromhex(data['state_root']),
            clearing_hash=bytes.fromhex(data['clearing_hash']),
        )

    def digest(self) -> bytes:
        return hashlib.sha256(canonical_bytes(self.to_dict())).digest()

    def claim(self):
        """``ReceiptClaim``: this per-intent receipt as a verifiable claim."""
        from .crypto.claims import ReceiptClaim
        return ReceiptClaim(batch_id=self.batch_id,
                            component_roots=(self.digest(),))


def build_intent_receipts(executions, batch_id: int, solver: Optional[str],
                          state_root: bytes, clearing_hash: bytes) -> Dict[int, IntentReceipt]:
    """Build per-intent receipts from executions (keyed by intent_id)."""
    receipts: Dict[int, IntentReceipt] = {}
    for ex in executions:
        receipts[ex.intent_id] = IntentReceipt(
            intent_id=ex.intent_id,
            trader=ex.trader,
            batch_id=batch_id,
            asset_pair=ex.asset_pair,
            action=ex.action,
            executed_amount=ex.executed_amount,
            execution_price_fp=ex.execution_price_fp,
            quote_amount=ex.quote_amount,
            solver=solver,
            state_root=state_root,
            clearing_hash=clearing_hash,
        )
    return receipts


def verify_intent_receipt(receipt: IntentReceipt,
                          clearing_receipt,
                          result) -> bool:
    """Check a per-intent receipt against the batch's clearing receipt/result."""
    if receipt.batch_id != clearing_receipt.batch_id:
        return False
    if receipt.state_root != clearing_receipt.state_root:
        return False
    if receipt.clearing_hash != clearing_receipt.clearing_hash:
        return False
    if receipt.execution_price_fp != clearing_receipt.clearing_prices_fp.get(receipt.asset_pair):
        return False
    for ex in result.executions:
        if ex.intent_id == receipt.intent_id:
            return (
                ex.executed_amount == receipt.executed_amount
                and ex.quote_amount == receipt.quote_amount
                and ex.trader == receipt.trader
            )
    return False
