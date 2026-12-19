"""
APEX Protocol - Verifiable Clearing Capabilities

The *right to clear* is the scarce good in a batch exchange (see
``docs/THESES.md`` §T5).  APEX makes it a **bearer capability**: a
cryptographic object anyone can check and no one can forge, minted only from
the batch's own commitment and spent only by producing the clearing it
authorises.

    ClearingCapability = (batch_id, batch_root, price_fp, price_seal,
                          winner, draw_beacon, expiry_batch, signature)

* ``batch_root``  - Merkle root over the batch's intents.  The capability is
  bound to *this* batch and no other.
* ``price_seal``  - sealed clearing price (``PriceSeal``).  The capability
  commits to a number before anyone can check it against the book; the winner
  later *opens* it and anyone recomputes the seal.
* ``winner``      - the solver identity the capability was minted to; the
  signature covers the whole tuple, so a third party cannot re-bind it.
* ``draw_beacon`` - the public randomness (``core.crypto.commit.beacon``) that
  seeded tie-breaking/rotation, recorded so the draw is reproducible.
* ``expiry_batch`` - the slot after which the capability is void.

"Witness competition instead of route competition" is exactly this object:
solvers are not racing to *submit a transaction*; they race to *open the seal*
(produce the clearing witness that matches the sealed price and verifies).
The first valid witness consumes the capability; an invalid one burns only the
loser's bond.
"""

from dataclasses import dataclass
from typing import Dict, Optional

from ..encoding import canonical_bytes
from .commit import domain_hash, seal, verify_seal
from .certificate import PRICE_SEAL_TAG
from .commit import EMPTY_LEAF
from ...utils.crypto import sign as _sign, verify as _verify

CAPABILITY_TAG = "APEX-CLEARING-CAP"


@dataclass(frozen=True)
class ClearingCapability:
    """Signed bearer capability to clear one batch at one sealed price."""
    batch_id: int
    batch_root: bytes
    asset_pair: tuple
    price_fp: int
    price_seal: bytes
    winner: str
    draw_beacon: bytes
    expiry_batch: int
    signature: str = ""

    def payload(self) -> bytes:
        return canonical_bytes({
            'domain': CAPABILITY_TAG,
            'batch_id': self.batch_id,
            'batch_root': self.batch_root.hex(),
            'asset_pair': list(self.asset_pair),
            'price_fp': self.price_fp,
            'price_seal': self.price_seal.hex(),
            'winner': self.winner,
            'draw_beacon': self.draw_beacon.hex(),
            'expiry_batch': self.expiry_batch,
        })

    def commitment(self) -> bytes:
        return domain_hash(CAPABILITY_TAG + "-ID", self.payload())

    def verify(self) -> bool:
        """Signature + price-seal consistency."""
        if not verify_seal(PRICE_SEAL_TAG,
                           {'pair': list(self.asset_pair), 'price_fp': self.price_fp},
                           self.price_seal):
            return False
        return _verify(self.winner, self.payload(), self.signature)

    def is_expired(self, batch_id: int) -> bool:
        return batch_id > self.expiry_batch

    def to_dict(self) -> dict:
        return {
            'batch_id': self.batch_id,
            'batch_root': self.batch_root.hex(),
            'asset_pair': list(self.asset_pair),
            'price_fp': self.price_fp,
            'price_seal': self.price_seal.hex(),
            'winner': self.winner,
            'draw_beacon': self.draw_beacon.hex(),
            'expiry_batch': self.expiry_batch,
            'signature': self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ClearingCapability":
        return cls(
            batch_id=data['batch_id'],
            batch_root=bytes.fromhex(data['batch_root']),
            asset_pair=tuple(data['asset_pair']),
            price_fp=data['price_fp'],
            price_seal=bytes.fromhex(data['price_seal']),
            winner=data['winner'],
            draw_beacon=bytes.fromhex(data['draw_beacon']),
            expiry_batch=data['expiry_batch'],
            signature=data.get('signature', ''),
        )


def mint_capability(batch_id: int, batch_root: bytes, asset_pair: tuple,
                    price_fp: int, winner_key, winner_address: str,
                    draw_beacon: bytes, expiry_batch: Optional[int] = None
                    ) -> ClearingCapability:
    """Mint and sign a capability.  ``winner_key`` is an Ed25519 private key."""
    price_seal = seal(PRICE_SEAL_TAG,
                      {'pair': list(asset_pair), 'price_fp': price_fp})
    cap = ClearingCapability(
        batch_id=batch_id,
        batch_root=batch_root,
        asset_pair=tuple(asset_pair),
        price_fp=price_fp,
        price_seal=price_seal,
        winner=winner_address,
        draw_beacon=draw_beacon,
        expiry_batch=batch_id if expiry_batch is None else expiry_batch,
    )
    signed = _sign(winner_key, cap.payload())
    return ClearingCapability(**{**cap.__dict__, 'signature': signed})


class CapabilityRegistry:
    """In-memory registry: minted -> consumed, one witness per capability.

    A capability is *consumed* exactly once, by whoever presents the first
    clearing witness that matches it.  This is the whole liveness rule of the
    clearing market: no challenge window, no watcher, a one-shot token.
    """

    def __init__(self) -> None:
        self._issued: Dict[bytes, ClearingCapability] = {}
        self._consumed: Dict[bytes, str] = {}

    @staticmethod
    def _id(cap: ClearingCapability) -> bytes:
        return cap.commitment()

    def register(self, cap: ClearingCapability) -> Optional[str]:
        if not cap.verify():
            return "invalid capability"
        cid = self._id(cap)
        if cid in self._issued:
            return "duplicate capability"
        self._issued[cid] = cap
        return None

    def consume(self, cap: ClearingCapability, witness: bytes) -> Optional[str]:
        """Spend the capability.  ``witness`` is the solver's opening proof.

        Returns an error string, or ``None`` when consumed.  The witness is
        recorded, not interpreted here - the interpreter is ``verify_receipt``;
        this layer enforces one-shotness.
        """
        if not cap.verify():
            return "invalid capability"
        cid = self._id(cap)
        if cid not in self._issued:
            return "unknown capability"
        if cid in self._consumed:
            return "capability already consumed"
        if not witness:
            return "empty witness"
        self._consumed[cid] = witness.hex()
        return None

    def is_consumed(self, cap: ClearingCapability) -> bool:
        return self._id(cap) in self._consumed

    def witness_for(self, cap: ClearingCapability) -> Optional[bytes]:
        w = self._consumed.get(self._id(cap))
        return bytes.fromhex(w) if w is not None else None


__all__ = [
    'CAPABILITY_TAG',
    'CapabilityRegistry',
    'ClearingCapability',
    'mint_capability',
]
