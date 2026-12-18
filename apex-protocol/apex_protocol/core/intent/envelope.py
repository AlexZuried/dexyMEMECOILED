"""
APEX Protocol - Encrypted Intent Envelopes

An ``IntentEnvelope`` is what traders publish to gossip: the ciphertext of a
signed ``TradingIntent`` plus its commitment, sealed for one L1-anchored slot.
Solvers can order and bid on envelopes without seeing their contents.  After
the slot closes, the threshold committee releases shares and the intent becomes
readable.  This module binds ``TradingIntent`` <-> envelope serialization.
"""

from dataclasses import dataclass
from typing import Dict, Optional, Set
import hashlib
import os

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

    def claim(self):
        """EnvelopeClaim: the sealed envelope as a self-verifying claim."""
        from ..crypto.claims import EnvelopeClaim
        return EnvelopeClaim(
            batch_id=-1,
            slot_id=self.envelope.slot_id,
            commitment=self.envelope.commitment,
            nonce_hex=self.envelope.nonce.hex(),
            trader=self.trader,
        )


def new_nonce() -> bytes:
    """Fresh 16-byte nonce for one envelope (never reuse across envelopes)."""
    return os.urandom(16)


def seal_trading_intent(intent: TradingIntent, slot_id: int,
                        slot_secret: bytes,
                        nonce: Optional[bytes] = None) -> IntentEnvelope:
    """Encrypt a signed intent for one slot, preserving its commitment.

    If ``nonce`` is omitted a fresh random 16-byte nonce is generated.
    """
    payload = canonical_bytes(intent.to_dict())
    if nonce is None:
        nonce = new_nonce()
    sealed = seal_intent(payload, slot_id, slot_secret, nonce)
    return IntentEnvelope(envelope=sealed, trader=intent.trader)


def open_trading_intent(envelope: IntentEnvelope, slot_id: int,
                        slot_secret: bytes) -> TradingIntent:
    """Decrypt an envelope back into a TradingIntent (key holder only)."""
    payload = open_intent(envelope.envelope, slot_id, slot_secret)
    import json
    return TradingIntent.from_dict(json.loads(payload.decode('utf-8')))


class SlotEnvelopePool:
    """Collects envelopes for one slot and rejects nonce reuse.

    Enforces the per-slot uniqueness rule for the reference encryption
    primitive: two envelopes must never share a nonce.  Also enforces an
    optional per-slot envelope cap to bound memory/DoS.
    """

    def __init__(self, slot_id: int, max_envelopes: Optional[int] = None):
        self.slot_id = slot_id
        self.max_envelopes = max_envelopes
        self._by_nonce: Dict[bytes, IntentEnvelope] = {}
        self._by_commitment: Set[bytes] = set()

    def add(self, envelope: IntentEnvelope) -> Optional[str]:
        """Add an envelope; returns an error string or None on success."""
        if envelope.envelope.slot_id != self.slot_id:
            return "wrong slot"
        nonce = envelope.envelope.nonce
        if nonce in self._by_nonce:
            return "nonce reuse"
        commitment = envelope.envelope.commitment
        if commitment in self._by_commitment:
            return "duplicate intent"
        if self.max_envelopes is not None and len(self._by_nonce) >= self.max_envelopes:
            return "slot envelope cap reached"
        self._by_nonce[nonce] = envelope
        self._by_commitment.add(commitment)
        return None

    def commitments(self) -> Set[bytes]:
        return set(self._by_commitment)

    def __len__(self) -> int:
        return len(self._by_nonce)
