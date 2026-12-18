"""
APEX Protocol - Encrypted Intent Envelopes

An ``IntentEnvelope`` is what traders publish to gossip: the ciphertext of a
signed ``TradingIntent`` plus its commitment, sealed for one L1-anchored slot.
Solvers can order and bid on envelopes without seeing their contents.  After
the slot closes, the threshold committee releases shares and the intent becomes
readable.  This module binds ``TradingIntent`` <-> envelope serialization.
"""

from dataclasses import dataclass
from typing import Optional
import hashlib

from ...network.encryption.threshold import (
    EncryptedIntentEnvelope,
    seal_intent,
    open_intent,
)
from .intent import TradingIntent
from ..encoding import canonical_bytes


@dataclass(frozen=True)
class IntentEnvelope:
    """Signed intent sealable for one slot."""
    envelope: EncryptedIntentEnvelope
    trader: str  # public address of the submitter (visible metadata)
    signature: str = ""  # signature over the envelope commitment by trader

    def to_dict(self) -> dict:
        d = self.envelope.to_dict()
        d.update({'trader': self.trader, 'signature': self.signature})
        return d

    @classmethod
    def from_dict(cls, data: dict) -> 'IntentEnvelope':
        return cls(
            envelope=EncryptedIntentEnvelope.from_dict({
                'slot_id': data['slot_id'],
                'commitment': data['commitment'],
                'ciphertext': data['ciphertext'],
                'nonce': data['nonce'],
            }),
            trader=data['trader'],
            signature=data.get('signature', ''),
        )

    def commitment(self) -> bytes:
        return self.envelope.commitment


def seal_trading_intent(intent: TradingIntent, slot_id: int,
                        slot_secret: bytes,
                        nonce: bytes = b'\x00' * 16) -> IntentEnvelope:
    """Encrypt a signed intent for one slot, preserving its commitment."""
    payload = canonical_bytes(intent.to_dict())
    sealed = seal_intent(payload, slot_id, slot_secret, nonce)
    return IntentEnvelope(envelope=sealed, trader=intent.trader)


def open_trading_intent(envelope: IntentEnvelope, slot_id: int,
                        slot_secret: bytes) -> TradingIntent:
    """Decrypt an envelope back into a TradingIntent (key holder only)."""
    payload = open_intent(envelope.envelope, slot_id, slot_secret)
    import json
    return TradingIntent.from_dict(json.loads(payload.decode('utf-8')))
