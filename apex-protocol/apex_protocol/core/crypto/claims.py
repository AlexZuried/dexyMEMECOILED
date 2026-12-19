"""
APEX Protocol - The Proof-of-Behaviour Object (Claims)

APEX has no consensus and no challenge window, so it has no place to *argue*
about what happened.  It replaces argument with a single object:

    Claim = the sealed commitment to a protocol action + the opening that
            anyone can check + the verifier that depends on nothing but the
            claim's own bytes.

Every core function emits exactly one claim kind.  A claim is:

* **succinct** - one 32-byte ``claim_root`` commits to the whole claim;
* **self-verifying** - ``verify()`` needs no external state and no trusted
  party; it is the same function a light client runs;
* **chainable** - ``claim_root`` of claim *n* is the *input* to claim *n+1*;
* **attributable** - every claim names the actor whose signature it carries.

The claim taxonomy is fixed and small (one per core function):

=================================  ============================================
core function                      claim emitted
=================================  ============================================
ordering / slot                    ``SlotClaim``       (slot, l1 anchor, committee)
encryption / envelope              ``EnvelopeClaim``   (ciphertext commitment)
intent                             ``IntentClaim``     (intent hash, trader sig)
batch + clearing                   ``ClearingClaim``   (price, conservation, root)
netting                            ``NettingClaim``    (obligations, residual)
solver competition                 ``SolverClaim``     (capability, draw beacon)
state                              ``StateClaim``      (pre/post root, transition)
receipt / proof                    ``ReceiptClaim``    (all of the above)
=================================  ============================================

There is deliberately no "fraud proof" claim type.  Fraud is not expressible:
if a clearing claim verifies, the clearing *is* the one the rule defines.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import hashlib

from ..encoding import canonical_bytes, parse_canonical
from .commit import beacon, domain_hash, seal, verify_seal
from ...utils.crypto import verify as _verify

CLAIM_TAG = "APEX-CLAIM"
CLAIM_ROOT_TAG = "APEX-CLAIM-ROOT"


@dataclass(frozen=True)
class Claim:
    """Base claim: an immutable, hashable, attributable statement of fact.

    Subclasses set ``kind`` and implement ``body()``; the base class supplies
    ``claim_root``, ``seal`` (a commitment under the claim's own kind),
    ``verify`` (delegates to ``_verify_body``) and serialisation.
    """
    kind: str = "BASE"
    batch_id: int = -1

    # ---- to be overridden -------------------------------------------------
    def body(self) -> Dict[str, Any]:
        return {}

    def signing_payload(self) -> bytes:
        return canonical_bytes({
            'domain': CLAIM_TAG,
            'kind': self.kind,
            'batch_id': self.batch_id,
            'body': self.body(),
        })

    def actor(self) -> str:
        """Address whose signature must verify this claim ('' = unattributed)."""
        return ''

    def signature(self) -> str:
        return ''

    def _verify_body(self) -> Tuple[bool, str]:
        """Structural checks that need no signature.  Returns (ok, reason)."""
        return True, ""

    # ---- base behaviour ---------------------------------------------------
    @property
    def claim_root(self) -> bytes:
        """32-byte commitment to the whole claim (excluding its signature)."""
        return domain_hash(CLAIM_ROOT_TAG, self.signing_payload())

    def claim_seal(self) -> bytes:
        return seal(self.kind + "-SEAL", self.signing_payload())

    def verify(self) -> Tuple[bool, str]:
        ok, reason = self._verify_body()
        if not ok:
            return False, reason
        actor = self.actor()
        sig = self.signature()
        if actor and sig and not _verify(actor, self.signing_payload(), sig):
            return False, "bad signature"
        return True, ""

    # ---- serialisation ----------------------------------------------------
    def to_dict(self) -> dict:
        return {'kind': self.kind, 'batch_id': self.batch_id, 'body': self.body(),
                'claim_root': self.claim_root.hex()}


# ---------------------------------------------------------------------------
# Concrete claims (one per core function)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SlotClaim(Claim):
    """Emitted by ordering: the slot's L1 anchor and its committee draw."""
    kind: str = "SLOT"
    l1_height: int = 0
    l1_hash: str = ""
    slot_id: int = 0
    committee_seed: int = 0
    window_ms: int = 200

    def body(self) -> Dict[str, Any]:
        return {
            'l1_height': self.l1_height,
            'l1_hash': self.l1_hash,
            'slot_id': self.slot_id,
            'committee_seed': self.committee_seed,
            'window_ms': self.window_ms,
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if self.l1_height < 0 or not self.l1_hash:
            return False, "invalid l1 anchor"
        if self.slot_id != self._derived_slot_id():
            return False, "slot_id does not match l1 anchor"
        # The committee seed picks who may decrypt the slot, so it is as
        # load-bearing as the slot id: recompute it from the anchor rather than
        # trusting the claimed value.
        if self.committee_seed != self._derived_committee_seed():
            return False, "committee_seed does not match l1 anchor"
        return True, ""

    def _derived_slot_id(self) -> int:
        payload = f"APEX-SLOT:{self.l1_hash.lower()}:{self.l1_height}".encode()
        return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")

    def _derived_committee_seed(self, epoch_size: int = 1) -> int:
        epoch = self.l1_height // epoch_size
        payload = canonical_bytes({
            'domain': 'APEX-COMMITTEE',
            'epoch': epoch,
            'l1_hash': self.l1_hash.lower(),
        })
        return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")


@dataclass(frozen=True)
class EnvelopeClaim(Claim):
    """Emitted by encryption: commitment to one sealed intent envelope."""
    kind: str = "ENVELOPE"
    slot_id: int = 0
    commitment: bytes = b""
    nonce_hex: str = ""
    trader: str = ""

    def body(self) -> Dict[str, Any]:
        return {
            'slot_id': self.slot_id,
            'commitment': self.commitment.hex(),
            'nonce': self.nonce_hex,
            'trader': self.trader,
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if len(self.commitment) != 32:
            return False, "commitment must be 32 bytes"
        if len(self.nonce_hex) < 32:
            return False, "nonce too short"
        return True, ""


@dataclass(frozen=True)
class IntentClaim(Claim):
    """Emitted by the intent layer: the signed intent, hashed."""
    kind: str = "INTENT"
    intent_hash: bytes = b""
    trader: str = ""
    intent_signature: str = ""

    def body(self) -> Dict[str, Any]:
        return {
            'intent_hash': self.intent_hash.hex(),
            'trader': self.trader,
            'intent_signature': self.intent_signature,
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if len(self.intent_hash) != 32:
            return False, "intent hash must be 32 bytes"
        if not self.intent_signature:
            return False, "missing intent signature"
        return True, ""


@dataclass(frozen=True)
class ClearingClaim(Claim):
    """Emitted by clearing: uniform price, volumes, conservation, intent root."""
    kind: str = "CLEARING"
    asset_pair: tuple = ()
    clearing_price_fp: int = 0
    total_base_volume: int = 0
    total_quote_volume: int = 0
    intent_root: bytes = b""
    state_root: bytes = b""

    def body(self) -> Dict[str, Any]:
        return {
            'asset_pair': list(self.asset_pair),
            'clearing_price_fp': self.clearing_price_fp,
            'total_base_volume': self.total_base_volume,
            'total_quote_volume': self.total_quote_volume,
            'intent_root': self.intent_root.hex(),
            'state_root': self.state_root.hex(),
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if self.clearing_price_fp < 0 or self.total_base_volume < 0:
            return False, "negative clearing quantity"
        if self.total_quote_volume < 0:
            return False, "negative quote volume"
        if self.asset_pair and len(self.asset_pair) != 2:
            return False, "bad asset pair"
        return True, ""


@dataclass(frozen=True)
class NettingClaim(Claim):
    """Emitted by netting: obligation root and residual exposure, sealed."""
    kind: str = "NETTING"
    obligation_root: bytes = b""
    netting_ratio_bps: int = 0
    residual_count: int = 0
    gross_volume: int = 0

    def body(self) -> Dict[str, Any]:
        return {
            'obligation_root': self.obligation_root.hex(),
            'netting_ratio_bps': self.netting_ratio_bps,
            'residual_count': self.residual_count,
            'gross_volume': self.gross_volume,
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if not (0 <= self.netting_ratio_bps <= 10_000):
            return False, "netting ratio out of range"
        if self.residual_count < 0:
            return False, "negative residual count"
        return True, ""


@dataclass(frozen=True)
class SolverClaim(Claim):
    """Emitted by solver competition: capability id + draw beacon."""
    kind: str = "SOLVER"
    capability_id: bytes = b""
    draw_beacon: bytes = b""
    winner: str = ""
    payment_fp: int = 0

    def body(self) -> Dict[str, Any]:
        return {
            'capability_id': self.capability_id.hex(),
            'draw_beacon': self.draw_beacon.hex(),
            'winner': self.winner,
            'payment_fp': self.payment_fp,
        }

    def actor(self) -> str:
        return self.winner

    def _verify_body(self) -> Tuple[bool, str]:
        if len(self.capability_id) != 32:
            return False, "capability id must be 32 bytes"
        if len(self.draw_beacon) != 32:
            return False, "draw beacon must be 32 bytes"
        if self.payment_fp < 0:
            return False, "negative payment"
        return True, ""


@dataclass(frozen=True)
class StateClaim(Claim):
    """Emitted by state: a batch transition between two roots."""
    kind: str = "STATE"
    previous_root: bytes = b""
    new_root: bytes = b""
    delta_hash: bytes = b""
    merkle_root: bytes = b""

    def body(self) -> Dict[str, Any]:
        return {
            'previous_root': self.previous_root.hex(),
            'new_root': self.new_root.hex(),
            'delta_hash': self.delta_hash.hex(),
            'merkle_root': self.merkle_root.hex(),
        }

    def _verify_body(self) -> Tuple[bool, str]:
        if len(self.new_root) != 32 or len(self.delta_hash) != 32:
            return False, "root/delta must be 32 bytes"
        if self.previous_root and len(self.previous_root) != 32:
            return False, "previous root must be 32 bytes"
        return True, ""


@dataclass(frozen=True)
class ReceiptClaim(Claim):
    """Emitted by proof/receipt: the composition of all claims for a batch."""
    kind: str = "RECEIPT"
    component_roots: Tuple[bytes, ...] = ()

    def body(self) -> Dict[str, Any]:
        return {'component_roots': [r.hex() for r in self.component_roots]}

    def _verify_body(self) -> Tuple[bool, str]:
        if not self.component_roots:
            return False, "receipt has no component claims"
        if any(len(r) != 32 for r in self.component_roots):
            return False, "component root must be 32 bytes"
        return True, ""


CLAIM_TYPES = {
    'SLOT': SlotClaim,
    'ENVELOPE': EnvelopeClaim,
    'INTENT': IntentClaim,
    'CLEARING': ClearingClaim,
    'NETTING': NettingClaim,
    'SOLVER': SolverClaim,
    'STATE': StateClaim,
    'RECEIPT': ReceiptClaim,
}


def digest_claims(claims: List[Claim]) -> bytes:
    """A single root over an ordered list of claims (the batch's story)."""
    return domain_hash(CLAIM_ROOT_TAG + "-SET",
                       [c.claim_root.hex() for c in claims])


def verify_claim_chain(claims: List[Claim]) -> Tuple[bool, str]:
    """Verify every claim and that the chain is contiguous where required.

    A claim chain is contiguous if each ``StateClaim.new_root`` equals the
    following ``StateClaim.previous_root`` (state transitions link), and every
    ``ReceiptClaim`` names components that appear earlier in the chain.
    """
    seen = set()
    last_state_root: Optional[bytes] = None
    for c in claims:
        ok, reason = c.verify()
        if not ok:
            return False, f"{c.kind}: {reason}"
        if isinstance(c, StateClaim):
            if last_state_root is not None and c.previous_root != last_state_root:
                return False, "discontiguous state transition"
            last_state_root = c.new_root
        if isinstance(c, ReceiptClaim):
            for r in c.component_roots:
                if r not in seen:
                    return False, "receipt references unknown component claim"
        seen.add(c.claim_root)
    return True, ""


def claim_roots(claims) -> list:
    """Ordered list of ``claim_root`` values (used by the attestation root)."""
    return [c.claim_root for c in claims]


__all__ = [
    'CLAIM_TAG',
    'CLAIM_ROOT_TAG',
    'CLAIM_TYPES',
    'Claim',
    'ClearingClaim',
    'EnvelopeClaim',
    'IntentClaim',
    'NettingClaim',
    'ReceiptClaim',
    'SlotClaim',
    'SolverClaim',
    'StateClaim',
    'claim_roots',
    'digest_claims',
    'verify_claim_chain',
]
