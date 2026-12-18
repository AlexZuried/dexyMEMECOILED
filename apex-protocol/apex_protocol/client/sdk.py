"""
APEX Protocol - Trader SDK

Minimal client helpers so a wallet/bot can build, sign, seal, and inspect
intents and receipts without touching protocol internals.  This is the surface
frontends and solvers build against.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..core.encoding import canonical_bytes
from ..core.intent.intent import ActionType, TradingIntent
from ..core.intent.envelope import IntentEnvelope, seal_trading_intent, open_trading_intent
from ..core.receipts import IntentReceipt
from ..utils.crypto import generate_keypair, public_key_hex, sign, verify


class IntentBuilder:
    """Fluent builder for signed TradingIntents."""

    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None):
        if private_key is None:
            private_key, _ = generate_keypair()
        self.private_key = private_key
        self.address = public_key_hex(private_key)

    def buy(self, pair: Tuple[str, str], quote_amount: int, min_base_out: int,
            deadline: int, stake: int = 100, nonce: int = 1,
            intent_id: Optional[int] = None, priority: bool = False) -> TradingIntent:
        return self._build(ActionType.BUY, pair, quote_amount, min_base_out,
                           deadline, stake, nonce, intent_id, priority)

    def sell(self, pair: Tuple[str, str], base_amount: int, min_quote_out: int,
             deadline: int, stake: int = 100, nonce: int = 1,
             intent_id: Optional[int] = None, priority: bool = False) -> TradingIntent:
        return self._build(ActionType.SELL, pair, base_amount, min_quote_out,
                           deadline, stake, nonce, intent_id, priority)

    def _build(self, action, pair, amount_in, min_amount_out, deadline, stake,
               nonce, intent_id, priority) -> TradingIntent:
        intent = TradingIntent(
            trader=self.address,
            intent_id=intent_id if intent_id is not None else nonce,
            action=action,
            asset_pair=pair,
            amount_in=amount_in,
            min_amount_out=min_amount_out,
            deadline=deadline,
            stake_deposit=stake,
            signature="",
            nonce=nonce,
            priority=priority,
        )
        intent.signature = sign(self.private_key, intent.signing_payload())
        return intent


def build_intent(private_key: Ed25519PrivateKey, action: ActionType,
                 pair: Tuple[str, str], amount_in: int, min_amount_out: int,
                 deadline: Optional[int] = None, nonce: int = 1,
                 stake: int = 100) -> TradingIntent:
    """One-call helper to build and sign an intent."""
    deadline = deadline if deadline is not None else int(time.time()) + 300
    builder = IntentBuilder(private_key)
    return builder._build(action, pair, amount_in, min_amount_out, deadline,
                          stake, nonce, None, False)


def verify_receipt_signature(address: str, receipt: IntentReceipt,
                             signature: str) -> bool:
    """Verify a solver's signature over an intent receipt digest."""
    return verify(address, receipt.digest(), signature)
