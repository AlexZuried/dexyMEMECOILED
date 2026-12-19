"""
APEX Protocol - Threshold-Encrypted Intents (Blind Batch Auction)

Intents are encrypted to a permissionless, chain-seeded committee for exactly
one slot; decryption shares are released only after the slot closes.  Solvers
therefore cannot read the book while bidding — removing last-look, latency
sniping, and mempool front-running without trusting a single sequencer.

Threshold cryptography is real here, not a share *count*: a dealer splits a
random 32-byte slot secret into Shamir shares over the prime field
``P = 2**256 - 2**32 - 977`` (secp256k1's field prime).  Each committee member
holds exactly one share; any ``threshold`` shares reconstruct the secret via
Lagrange interpolation at zero, and fewer than ``threshold`` shares reveal
nothing.  No member, and no committee object, ever stores the assembled secret
unless it is explicitly reconstructed from released shares.

Encryption of the envelope itself remains a reference primitive (XOR with a
SHA-256 counter-mode keystream keyed by
``sha256("APEX-ENVELOPE-KEY" || slot_secret || nonce || slot_id || commitment)``)
so the scheme is deterministic and testable; production swaps in AEAD over the
same envelope shape and the same Shamir layer.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple
import hashlib
import secrets

from ...core.encoding import canonical_bytes

# secp256k1 field prime; larger than any 32-byte integer.
FIELD_PRIME = 2**256 - 2**32 - 977


def _keystream(secret: bytes, slot_id: int, length: int) -> bytes:
    """Deterministic keystream for a slot."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(
            secret + slot_id.to_bytes(8, "big") + counter.to_bytes(8, "big")
        ).digest())
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def _envelope_key(slot_secret: bytes, nonce: bytes, slot_id: int,
                  commitment: bytes) -> bytes:
    """Per-envelope key, bound to slot, nonce, and plaintext commitment.

    Binding the plaintext commitment into the key derivation means a repeated
    nonce with *different* plaintexts still yields independent keystreams
    (synthetic-IV style), so an XOR two-time-pad attack cannot be mounted by
    replaying a nonce across envelopes.
    """
    return hashlib.sha256(
        b"APEX-ENVELOPE-KEY" + slot_secret + nonce
        + slot_id.to_bytes(8, "big") + commitment
    ).digest()


def _eval_poly(coefficients: List[int], x: int) -> int:
    """Evaluate a polynomial (ascending coefficients) at x modulo FIELD_PRIME."""
    result = 0
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % FIELD_PRIME
    return result


def _lagrange_at_zero(shares: List[Tuple[int, int]]) -> int:
    """Interpolate the polynomial's value at 0 from (x, y) shares."""
    secret = 0
    for i, (x_i, y_i) in enumerate(shares):
        numerator = 1
        denominator = 1
        for j, (x_j, _) in enumerate(shares):
            if i == j:
                continue
            numerator = (numerator * (-x_j)) % FIELD_PRIME
            denominator = (denominator * (x_i - x_j)) % FIELD_PRIME
        secret = (secret + y_i * numerator * pow(denominator, -1, FIELD_PRIME)) % FIELD_PRIME
    return secret


@dataclass(frozen=True)
class CommitteeMember:
    """One member of the per-slot decryption committee."""
    address: str  # hex public key
    share: int  # Shamir share y-coordinate (x is the member's index + 1)
    x: int  # Shamir x-coordinate


@dataclass(frozen=True)
class EncryptedIntentEnvelope:
    """Ciphertext + commitment published during a slot."""
    slot_id: int
    commitment: bytes  # sha256 of plaintext intent payload
    ciphertext: bytes
    nonce: bytes

    def to_dict(self) -> dict:
        return {
            'slot_id': self.slot_id,
            'commitment': self.commitment.hex(),
            'ciphertext': self.ciphertext.hex(),
            'nonce': self.nonce.hex(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'EncryptedIntentEnvelope':
        return cls(
            slot_id=data['slot_id'],
            commitment=bytes.fromhex(data['commitment']),
            ciphertext=bytes.fromhex(data['ciphertext']),
            nonce=bytes.fromhex(data['nonce']),
        )


class ThresholdCommittee:
    """
    Committee that can decrypt envelopes for one slot after the slot closes.

    The committee is created by a dealer (`deal_slot_secret`) that splits a
    fresh secret into Shamir shares.  The committee object stores only the
    shares and the x-coordinates; it never stores the assembled secret, so
    fewer than ``threshold`` released shares cannot decrypt anything.  Any
    ``threshold`` shares reconstruct the same secret.

    Shares are also bound to the member address and slot: releasing a share is
    an explicit per-member action (in a deployment, each member runs its own
    node and broadcasts its share after seeing the slot close).
    """

    def __init__(self, members: List[CommitteeMember], threshold: int,
                 slot_id: int):
        if threshold <= 0 or threshold > len(members):
            raise ValueError("threshold must be in [1, len(members)]")
        self.members = {m.address: m for m in members}
        self.threshold = threshold
        self.slot_id = slot_id
        self._released: Dict[str, int] = {}

    def release_share(self, address: str) -> Optional[Tuple[int, int]]:
        """Release (and remember) a member's (x, y) share after slot close."""
        member = self.members.get(address)
        if member is None:
            return None
        self._released[address] = member.share
        return (member.x, member.share)

    def release_all(self) -> Dict[str, Tuple[int, int]]:
        """Release every member's share (after slot close)."""
        return {addr: self.release_share(addr) for addr in self.members}

    def reconstruct_secret(self) -> bytes:
        """Reconstruct the 32-byte slot secret from >= threshold released shares."""
        if len(self._released) < self.threshold:
            raise PermissionError(
                f"Need {self.threshold} shares, have {len(self._released)}"
            )
        points = [
            (self.members[addr].x, share)
            for addr, share in self._released.items()
        ][: self.threshold]
        secret_int = _lagrange_at_zero(points)
        return secret_int.to_bytes(32, "big")

    def decrypt(self, envelope: EncryptedIntentEnvelope,
                shares: Optional[Iterable[Tuple[int, int]]] = None) -> bytes:
        """Decrypt an envelope once at least ``threshold`` shares are present."""
        if envelope.slot_id != self.slot_id:
            raise ValueError("Envelope slot does not match committee slot")
        if shares is not None:
            points = list(shares)
            if len(points) < self.threshold:
                raise PermissionError(
                    f"Need {self.threshold} shares, have {len(points)}"
                )
            secret = _lagrange_at_zero(points[: self.threshold]).to_bytes(32, "big")
        else:
            secret = self.reconstruct_secret()
        return open_intent(envelope, self.slot_id, secret)


def deal_slot_secret(slot_id: int, member_count: int = 5,
                     threshold: int = 3,
                     secret: Optional[bytes] = None
                     ) -> Tuple[ThresholdCommittee, List[CommitteeMember], bytes]:
    """Split a fresh slot secret into Shamir shares for a committee.

    Returns ``(committee, members, secret)``.  In a real deployment the
    dealer is ephemeral (or a DKG) and the secret is discarded after sealing
    the slot's envelopes; here it is returned so callers/tests can seal.
    """
    if threshold <= 0 or threshold > member_count:
        raise ValueError("threshold must be in [1, member_count]")
    if secret is None:
        secret = secrets.token_bytes(32)
    if len(secret) != 32:
        raise ValueError("secret must be 32 bytes")

    secret_int = int.from_bytes(secret, "big") % FIELD_PRIME
    coefficients = [secret_int] + [
        secrets.randbelow(FIELD_PRIME) for _ in range(threshold - 1)
    ]

    members: List[CommitteeMember] = []
    for i in range(member_count):
        x = i + 1
        y = _eval_poly(coefficients, x)
        address = hashlib.sha256(f"member-{slot_id}-{i}".encode()).hexdigest()[:40]
        members.append(CommitteeMember(address=address, share=y, x=x))

    committee = ThresholdCommittee(members, threshold, slot_id)
    return committee, members, secret


def make_committee(slot_id: int, member_count: int = 5,
                   threshold: int = 3) -> ThresholdCommittee:
    """Create a reference committee for a slot (dealer secret is not returned).

    Seal envelopes with the secret returned from :func:`deal_slot_secret`.
    """
    committee, _, _ = deal_slot_secret(slot_id, member_count, threshold)
    return committee


def seal_intent(intent_bytes: bytes, slot_id: int, slot_secret: bytes,
                nonce: bytes) -> EncryptedIntentEnvelope:
    """Encrypt canonical intent bytes for one slot, committing to the plaintext.

    ``nonce`` is REQUIRED and must be at least 16 bytes; callers must use a
    fresh unique nonce per envelope (``SlotEnvelopePool`` enforces this).
    """
    if len(nonce) < 16:
        raise ValueError("nonce must be at least 16 bytes")
    commitment = hashlib.sha256(intent_bytes).digest()
    key = _envelope_key(slot_secret, nonce, slot_id, commitment)
    ciphertext = _xor(intent_bytes, _keystream(key, slot_id, len(intent_bytes)))
    return EncryptedIntentEnvelope(
        slot_id=slot_id,
        commitment=commitment,
        ciphertext=ciphertext,
        nonce=nonce,
    )


def open_intent(envelope: EncryptedIntentEnvelope, slot_id: int,
                slot_secret: bytes) -> bytes:
    """Inverse of :func:`seal_intent` (key holder only)."""
    if envelope.slot_id != slot_id:
        raise ValueError("Envelope slot mismatch")
    key = _envelope_key(slot_secret, envelope.nonce, slot_id, envelope.commitment)
    plaintext = _xor(envelope.ciphertext, _keystream(key, slot_id, len(envelope.ciphertext)))
    if hashlib.sha256(plaintext).digest() != envelope.commitment:
        raise ValueError("Envelope commitment mismatch")
    return plaintext
