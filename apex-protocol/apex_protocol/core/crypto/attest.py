"""
APEX Protocol - Batch Attestation: the Proof-of-Behaviour chain

APEX has no consensus and no dispute window, so it cannot *argue* about what
happened.  It replaces argument with one object per batch: an ordered **claim
chain** in which every core function emits a self-verifying claim, and where
each claim is *cryptographically bound to the previous one*.

    slot claim -> envelope claims -> intent claims -> clearing claim
      -> netting claim -> solver claim -> state claim -> receipt claim

    attestation_root = H("APEX-ATTESTATION" || ordered claim roots)

Properties that follow from construction, not from promises:

* **Complete** - every core function has a claim kind (``docs/THESIS.md``);
  a batch cannot be attested with a link missing.
* **Ordered** - a claim chain is a hash chain: reordering breaks the root.
* **Self-verifying** - ``verify()`` recomputes everything from the claim bytes
  and the batch's own inputs; it needs no external state and no trusted party.
* **Non-repudiable** - every claim names its actor; signatures are verified.
* **Composable** - a ``ReceiptClaim`` may only reference claims that appear
  earlier in the chain.
* **Succinct** - one 32-byte root commits to all of it, which is what an L1
  settlement posts (see ``docs/design/BASED_ESCAPE_HATCH.md``).

This module is the "mixture" of the other crypto modules: it consumes
``core.crypto.claims``, ``core.crypto.certificate``, ``core.crypto.capability``
and ``core.crypto.commit`` and produces the single object a light client
checks.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..encoding import canonical_bytes
from ..intent.intent import ActionType, TradingIntent
from ..ordering.slots import SlotContext
from .commit import HashChain, MerkleTree, beacon, domain_hash
from .claims import (
    Claim,
    ClearingClaim,
    EnvelopeClaim,
    IntentClaim,
    NettingClaim,
    ReceiptClaim,
    SlotClaim,
    SolverClaim,
    StateClaim,
    digest_claims,
    verify_claim_chain,
)
from .certificate import (
    ClearingCertificate,
    build_certificate,
    verify_certificate,
)

ATTEST_TAG = "APEX-ATTESTATION"


@dataclass(frozen=True)
class BatchAttestation:
    """One batch's full proof-of-behaviour.

    ``claims``      - ordered, self-verifying claims (one per core function).
    ``certificate`` - the clearing certificate (price seals -> opened prices).
    ``chain_head``  - hash-chain head over the claim roots.
    ``attest_root`` - the single root an L1 settlement posts.
    """
    batch_id: int
    claims: Tuple[Claim, ...]
    certificate: Optional[ClearingCertificate] = None
    chain_head: bytes = b""
    attest_root: bytes = b""

    # ---- construction -----------------------------------------------------
    @staticmethod
    def chain_head_for(claims: Sequence[Claim]) -> bytes:
        chain = HashChain(ATTEST_TAG)
        for c in claims:
            chain.link(c.claim_root)
        return chain.head

    @staticmethod
    def root_for(claims: Sequence[Claim], chain_head: bytes) -> bytes:
        return domain_hash(ATTEST_TAG, [c.claim_root.hex() for c in claims],
                           chain_head.hex())

    def recompute(self) -> "BatchAttestation":
        head = self.chain_head_for(self.claims)
        return BatchAttestation(
            batch_id=self.batch_id,
            claims=self.claims,
            certificate=self.certificate,
            chain_head=head,
            attest_root=self.root_for(self.claims, head),
        )

    # ---- verification -----------------------------------------------------
    def verify(self) -> Tuple[bool, str]:
        """Recompute the chain and the root, then verify every claim.

        A light client with only the attestation verifies structure; adding
        ``expected_intent_root`` / ``expected_state_root`` binds it to a batch.
        """
        ok, reason = verify_claim_chain(list(self.claims))
        if not ok:
            return False, reason
        head = self.chain_head_for(self.claims)
        if head != self.chain_head:
            return False, "claim chain head mismatch"
        if self.root_for(self.claims, head) != self.attest_root:
            return False, "attestation root mismatch"
        if self.certificate is not None:
            ok, reason = verify_certificate(self.certificate)
            if not ok:
                return False, reason
        return True, ""

    def claim_kinds(self) -> List[str]:
        return [c.kind for c in self.claims]

    def claim_of(self, kind: str) -> Optional[Claim]:
        for c in self.claims:
            if c.kind == kind:
                return c
        return None

    def to_dict(self) -> dict:
        return {
            'batch_id': self.batch_id,
            'claims': [c.to_dict() for c in self.claims],
            'certificate': self.certificate.to_dict() if self.certificate else None,
            'chain_head': self.chain_head.hex(),
            'attest_root': self.attest_root.hex(),
        }


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def build_attestation(slot: SlotContext,
                      intents: Sequence[TradingIntent],
                      result,
                      state_claim: Optional[StateClaim] = None,
                      certificate: Optional[ClearingCertificate] = None,
                      envelope_claims: Sequence[EnvelopeClaim] = (),
                      netting_claim: Optional[NettingClaim] = None,
                      solver_claim: Optional[SolverClaim] = None,
                      intent_root: bytes = b"",
                      netting_root: bytes = b""
                      ) -> BatchAttestation:
    """Assemble the full per-batch claim chain.

    ``envelope_claims`` are the sealed-envelope commitments known at
    submission time; ``certificate`` is what ``build_certificate`` returns for
    ``result``; ``state_claim`` is ``StateManager.last_state_claim`` for the
    applied batch.  Everything has a deterministic default so a caller who only
    has ``(slot, intents, result)`` still gets a complete, verifiable chain.
    """
    claims: List[Claim] = [slot.claim()]

    for ec in envelope_claims:
        claims.append(ec)

    for intent in intents:
        claims.append(intent.claim())

    if intent_root == b"":
        tree = MerkleTree({i.hash().hex(): i.to_dict() for i in intents},
                          leaf_tag="APEX-BATCH-LEAF:",
                          node_tag="APEX-BATCH-NODE:")
        intent_root = tree.root
    else:
        intent_root = bytes(intent_root)

    for pair, price in sorted(result.clearing_prices_fp.items()):
        claims.append(ClearingClaim(
            batch_id=result.batch_id,
            asset_pair=tuple(pair),
            clearing_price_fp=price,
            total_base_volume=result.total_base_volume,
            total_quote_volume=result.total_quote_volume,
            intent_root=intent_root,
            state_root=state_claim.new_root if state_claim else b"",
        ))

    if netting_claim is not None:
        claims.append(netting_claim)

    if solver_claim is not None:
        claims.append(solver_claim)

    if certificate is None:
        certificate = build_certificate(
            result=result,
            intent_root=intent_root,
            state_root=state_claim.new_root if state_claim else b"",
            netting_root=netting_claim.obligation_root if netting_claim else netting_root,
        )

    if state_claim is not None:
        claims.append(state_claim)

    receipt = ReceiptClaim(
        batch_id=result.batch_id,
        component_roots=tuple(c.claim_root for c in claims),
    )
    claims.append(receipt)

    head = BatchAttestation.chain_head_for(claims)
    attestation = BatchAttestation(
        batch_id=result.batch_id,
        claims=tuple(claims),
        certificate=certificate,
        chain_head=head,
        attest_root=BatchAttestation.root_for(claims, head),
    )
    return attestation


def verify_attestation(attestation: BatchAttestation,
                       expected_intent_root: bytes = b"",
                       expected_state_root: bytes = b"") -> Tuple[bool, str]:
    """Verify structure + every claim + the certificate's roots.

    Fail-closed: if the caller supplies an expected root, the attestation must
    have a certificate to bind it to. Skipping the check when there is no
    certificate let an attestation with arbitrary roots "verify" against
    whatever root the caller expected.
    """
    ok, reason = attestation.verify()
    if not ok:
        return False, reason
    wants_root = bool(expected_intent_root) or bool(expected_state_root)
    if wants_root and attestation.certificate is None:
        return False, "attestation has no certificate to bind roots to"
    if attestation.certificate is not None:
        if expected_intent_root and attestation.certificate.intent_root != expected_intent_root:
            return False, "attestation intent root mismatch"
        if expected_state_root and attestation.certificate.state_root != expected_state_root:
            return False, "attestation state root mismatch"
    return True, ""


def attestation_beacon(attestation: BatchAttestation) -> bytes:
    """Draw beacon committed by this attestation (tie-break / rotation seed)."""
    return beacon(ATTEST_TAG + "-DRAW", attestation.attest_root)


__all__ = [
    'ATTEST_TAG',
    'BatchAttestation',
    'attestation_beacon',
    'build_attestation',
    'verify_attestation',
]
