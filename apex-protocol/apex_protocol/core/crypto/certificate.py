"""
APEX Protocol - The Clearing Certificate (the crypto IS the clearing)

A clearing is not "a result someone published".  It is an **unforgeable
certificate**: for each cleared asset pair the clearing engine commits to a
sealed price (``PriceSeal``), and afterwards opens that seal to the clearing
witness.  The certificate is valid iff

  1. the seal opens to the price the clearing used (one-wayness of the hash);
  2. the opened price equals the deterministic midpoint rule applied to the
     batch's intents (``_find_clearing_price`` is a pure function); and
  3. the certificate's roots bind that price to the batch (intent Merkle
     root), the clearing claim, the netting obligations, and the post state.

Because (2) is a *computation*, the certificate is a claim about arithmetic -
there is no "who is right" question and therefore no dispute window.  A light
client that holds the sealed price and the opened price checks (1) alone;
holding the intent root it checks all three.  This is the function the zkVM
guest of ``docs/design/CLEARING_PROOF.md`` proves, and
``verify_receipt`` in ``core/clearing/proof.py`` is the full recomputation
path over the same claims.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from ..encoding import canonical_bytes
from ..intent.intent import ActionType
from ..batch.auction import ClearingResult, Batch
from .commit import EMPTY_LEAF, MerkleTree, domain_hash, seal, verify_seal

PRICE_SEAL_TAG = "APEX-PRICE-SEAL"
CERT_TAG = "APEX-CLEARING-CERT"
CERT_LEAF_TAG = "APEX-CERT-LEAF:"
CERT_NODE_TAG = "APEX-CERT-NODE:"


@dataclass(frozen=True)
class PriceSeal:
    """Pre-publication commitment to one pair's clearing price."""
    asset_pair: tuple
    price_fp: int
    sealed: bytes

    @staticmethod
    def create(asset_pair: tuple, price_fp: int) -> "PriceSeal":
        sealed = seal(PRICE_SEAL_TAG,
                      {'pair': list(asset_pair), 'price_fp': price_fp})
        return PriceSeal(asset_pair=tuple(asset_pair), price_fp=price_fp,
                         sealed=sealed)

    def opens_for(self, price_fp: int) -> bool:
        """True iff ``price_fp`` is the preimage of this seal."""
        return verify_seal(PRICE_SEAL_TAG,
                           {'pair': list(self.asset_pair), 'price_fp': price_fp},
                           self.sealed)

    def to_dict(self) -> dict:
        return {'asset_pair': list(self.asset_pair), 'price_fp': self.price_fp,
                'sealed': self.sealed.hex()}

    @classmethod
    def from_dict(cls, data: dict) -> "PriceSeal":
        return cls(tuple(data['asset_pair']), data['price_fp'],
                   bytes.fromhex(data['sealed']))


@dataclass(frozen=True)
class ClearingCertificate:
    """Self-verifying certificate of one batch clearing.

    ``price_seals``   - sealed price per cleared pair.
    ``opened_prices`` - the prices the clearing actually used.
    ``intent_root``   - Merkle root over the batch's intents.
    ``claim_root``    - root over the batch's ``ClearingClaim`` set.
    ``state_root``    - post-batch canonical state root.
    ``netting_root``  - Merkle root over settlement obligations (optional).
    ``merkle_root``   - leaf tree over the per-pair certificate entries.
    """
    batch_id: int
    price_seals: Dict[tuple, PriceSeal]
    opened_prices: Dict[tuple, int]
    intent_root: bytes
    claim_root: bytes
    state_root: bytes
    netting_root: bytes = b""
    merkle_root: bytes = b""
    total_base_volume: int = 0
    total_quote_volume: int = 0
    solver: Optional[str] = None

    def entries(self) -> Dict[str, Any]:
        """Leaf values for the certificate's own Merkle root."""
        out = {}
        for pair in sorted(self.opened_prices):
            price = self.opened_prices[pair]
            seal_obj = self.price_seals.get(pair)
            out[f"pair:{pair[0]}:{pair[1]}"] = {
                'price_fp': price,
                'sealed': seal_obj.sealed.hex() if seal_obj else '',
                'opens': bool(seal_obj and seal_obj.opens_for(price)),
                'base_volume': self.total_base_volume,
                'quote_volume': self.total_quote_volume,
            }
        out['intent_root'] = self.intent_root.hex()
        out['claim_root'] = self.claim_root.hex()
        out['state_root'] = self.state_root.hex()
        out['netting_root'] = self.netting_root.hex()
        return out

    def compute_merkle_root(self) -> bytes:
        return MerkleTree(self.entries(), leaf_tag=CERT_LEAF_TAG,
                          node_tag=CERT_NODE_TAG).root

    def certificate_root(self) -> bytes:
        """32-byte root an L1 settlement posts for this certificate."""
        return domain_hash(CERT_TAG, {
            'batch_id': self.batch_id,
            'intent_root': self.intent_root.hex(),
            'claim_root': self.claim_root.hex(),
            'state_root': self.state_root.hex(),
            'netting_root': self.netting_root.hex(),
            'prices': [[list(p), v] for p, v in sorted(self.opened_prices.items())],
            'volumes': [self.total_base_volume, self.total_quote_volume],
            'merkle_root': self.merkle_root.hex(),
            'solver': self.solver,
        })

    def claim_for_pair(self, asset_pair: tuple):
        """Mint the ``ClearingClaim`` for one pair from this certificate."""
        from .claims import ClearingClaim
        return ClearingClaim(
            batch_id=self.batch_id,
            asset_pair=tuple(asset_pair),
            clearing_price_fp=self.opened_prices.get(tuple(asset_pair), 0),
            total_base_volume=self.total_base_volume,
            total_quote_volume=self.total_quote_volume,
            intent_root=self.intent_root,
            state_root=self.state_root,
        )

    def to_dict(self) -> dict:
        return {
            'batch_id': self.batch_id,
            'price_seals': [s.to_dict() for s in self.price_seals.values()],
            'opened_prices': [[list(p), v]
                              for p, v in sorted(self.opened_prices.items())],
            'intent_root': self.intent_root.hex(),
            'claim_root': self.claim_root.hex(),
            'state_root': self.state_root.hex(),
            'netting_root': self.netting_root.hex(),
            'merkle_root': self.merkle_root.hex(),
            'total_base_volume': self.total_base_volume,
            'total_quote_volume': self.total_quote_volume,
            'solver': self.solver,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ClearingCertificate":
        return cls(
            batch_id=data['batch_id'],
            price_seals={tuple(s['asset_pair']): PriceSeal.from_dict(s)
                         for s in data['price_seals']},
            opened_prices={tuple(p): v for p, v in data['opened_prices']},
            intent_root=bytes.fromhex(data['intent_root']),
            claim_root=bytes.fromhex(data['claim_root']),
            state_root=bytes.fromhex(data['state_root']),
            netting_root=bytes.fromhex(data['netting_root']),
            merkle_root=bytes.fromhex(data['merkle_root']),
            total_base_volume=data['total_base_volume'],
            total_quote_volume=data['total_quote_volume'],
            solver=data.get('solver'),
        )


def build_certificate(result: ClearingResult, intent_root: bytes,
                      state_root: bytes, netting_root: bytes = b"",
                      solver: Optional[str] = None,
                      claim_root: bytes = b"") -> ClearingCertificate:
    """Build the certificate for a completed clearing.

    ``claim_root`` is the root of the batch's ``ClearingClaim`` set; if it is
    not supplied it is derived from the clearing result so the certificate is
    self-contained.
    """
    seals = {pair: PriceSeal.create(pair, price)
             for pair, price in result.clearing_prices_fp.items()}
    if not claim_root:
        from .claims import ClearingClaim
        claims = [ClearingClaim(
            batch_id=result.batch_id,
            asset_pair=pair,
            clearing_price_fp=price,
            total_base_volume=result.total_base_volume,
            total_quote_volume=result.total_quote_volume,
            intent_root=intent_root,
            state_root=state_root,
        ) for pair, price in sorted(result.clearing_prices_fp.items())]
        claim_root = domain_hash("APEX-CERT-CLAIMSET",
                                 [c.claim_root.hex() for c in claims])
    cert = ClearingCertificate(
        batch_id=result.batch_id,
        price_seals=seals,
        opened_prices=dict(result.clearing_prices_fp),
        intent_root=intent_root,
        claim_root=claim_root,
        state_root=state_root,
        netting_root=netting_root,
        total_base_volume=result.total_base_volume,
        total_quote_volume=result.total_quote_volume,
        solver=solver,
    )
    return ClearingCertificate(**{**cert.__dict__,
                                  'merkle_root': cert.compute_merkle_root()})


def verify_certificate(cert: ClearingCertificate,
                       expected_intent_root: bytes = b"",
                       expected_state_root: bytes = b"") -> Tuple[bool, str]:
    """Verify the cryptographic half of a clearing.

    Checks: every sealed price opens to the used price; the certificate's
    Merkle root recomputes; the intent/state roots match the caller's
    expectations when given; volumes are non-negative.
    """
    # An empty book is vacuously fine *for the price seals*, but not for
    # anything else: the expected roots and the certificate's own Merkle root
    # still have to match. Returning early here let an empty certificate
    # "verify" against any intent/state root at all.
    for pair, price in cert.opened_prices.items():
        seal_obj = cert.price_seals.get(pair)
        if seal_obj is None:
            return False, f"no price seal for pair {pair}"
        if seal_obj.price_fp != price:
            return False, f"price mismatch for pair {pair}"
        if not seal_obj.opens_for(price):
            return False, f"seal does not open for pair {pair}"
    if expected_intent_root and cert.intent_root != expected_intent_root:
        return False, "intent root mismatch"
    if expected_state_root and cert.state_root != expected_state_root:
        return False, "state root mismatch"
    if cert.compute_merkle_root() != cert.merkle_root:
        return False, "certificate merkle root mismatch"
    if cert.total_base_volume < 0 or cert.total_quote_volume < 0:
        return False, "negative volume"
    return True, ""


def verify_clearing_certificate(cert: ClearingCertificate,
                                result: ClearingResult,
                                batch: Batch,
                                expected_state_root: bytes = b""
                                ) -> Tuple[bool, str]:
    """Full certificate verification: crypto seal + deterministic clearing.

    This is the executable definition of "the clearing is correct":
      * the seals open and the roots bind the batch;
      * the certificate's prices equal the *recomputed* midpoint rule on
        ``batch.intents``;
      * the recomputed clearing has the same volumes and executions as
        ``result``.
    """
    ok, reason = verify_certificate(cert, batch.intent_root(),
                                    expected_state_root)
    if not ok:
        return False, reason

    from ..batch.auction import BatchAuctionEngine
    engine = BatchAuctionEngine()
    recomputed = engine.compute_clearing_prices(batch)
    if recomputed.clearing_prices_fp != cert.opened_prices:
        return False, "certificate price differs from recomputed clearing"
    if recomputed.total_base_volume != cert.total_base_volume:
        return False, "base volume differs from recomputed clearing"
    if recomputed.total_quote_volume != cert.total_quote_volume:
        return False, "quote volume differs from recomputed clearing"
    if result.clearing_prices_fp != recomputed.clearing_prices_fp:
        return False, "result price differs from recomputed clearing"
    if result.total_base_volume != recomputed.total_base_volume:
        return False, "result base volume differs from recomputed clearing"
    if len(result.executions) != len(recomputed.executions):
        return False, "execution count differs from recomputed clearing"
    for a, b in zip(result.executions, recomputed.executions):
        if (a.intent_id, a.executed_amount, a.quote_amount,
                a.execution_price_fp) != (b.intent_id, b.executed_amount,
                                          b.quote_amount, b.execution_price_fp):
            return False, "execution differs from recomputed clearing"
    return True, ""


__all__ = [
    'CERT_LEAF_TAG',
    'CERT_TAG',
    'PRICE_SEAL_TAG',
    'ClearingCertificate',
    'PriceSeal',
    'build_certificate',
    'verify_certificate',
    'verify_clearing_certificate',
]
