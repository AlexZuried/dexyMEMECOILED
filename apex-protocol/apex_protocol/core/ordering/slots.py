"""
APEX Protocol - L1-Anchored Deterministic Slots

APEX does not run its own consensus or leader election.  Batch slots are
derived from an existing L1's block hash so ordering, reorg resistance, and
data availability inherit from a chain APEX does not pay for.

Convention:
* ``l1_height`` is the L1 block height whose hash anchors the slot.
* ``slot_id = int.from_bytes(sha256("APEX-SLOT:" || l1_hash_hex || ":" || height)[:8], "big")``.
* Batch window boundaries are deterministic: ``slot_time = l1_timestamp`` is
  passed through as the consensus time for ``BatchAuctionEngine``.

The "based" escape hatch: if the designated DA root for a slot is withheld,
anyone may post the batch root + proof directly to L1.  Nothing in this module
requires a privileged sequencer.
"""

from dataclasses import dataclass
import hashlib

from ..encoding import PRICE_SCALE, canonical_bytes  # noqa: F401 (re-exported for callers)


@dataclass(frozen=True)
class SlotContext:
    """Consensus context for one batch slot, anchored to an L1 block."""
    l1_height: int
    l1_hash: str  # hex string of the L1 block hash
    l1_timestamp: float
    window_ms: int = 200

    def __post_init__(self):
        if self.l1_height < 0:
            raise ValueError("l1_height must be non-negative")
        if not self.l1_hash or not isinstance(self.l1_hash, str):
            raise ValueError("l1_hash must be a non-empty hex string")
        if self.window_ms <= 0:
            raise ValueError("window_ms must be positive")

    @property
    def slot_id(self) -> int:
        """Deterministic slot identifier derived from the L1 block."""
        payload = f"APEX-SLOT:{self.l1_hash.lower()}:{self.l1_height}".encode()
        digest = hashlib.sha256(payload).digest()
        return int.from_bytes(digest[:8], "big")

    @property
    def slot_time(self) -> float:
        """Consensus timestamp passed to BatchAuctionEngine.collect_intents."""
        return self.l1_timestamp

    def derive_committee_seed(self, epoch_size: int = 1) -> int:
        """Seed for threshold-committee rotation (chain-derived, no leader)."""
        if epoch_size <= 0:
            raise ValueError("epoch_size must be positive")
        epoch = self.l1_height // epoch_size
        payload = canonical_bytes({
            'domain': 'APEX-COMMITTEE',
            'epoch': epoch,
            'l1_hash': self.l1_hash.lower(),
        })
        return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")

    def claim(self):
        """SlotClaim: the anchor + committee draw as a self-verifying claim.

        The claim's ``slot_id`` is recomputed from the L1 anchor on
        verification, so a slot cannot be claimed against a different block.
        """
        from ..crypto.claims import SlotClaim
        return SlotClaim(
            batch_id=-1,
            l1_height=self.l1_height,
            l1_hash=self.l1_hash,
            slot_id=self.slot_id,
            committee_seed=self.derive_committee_seed(),
            window_ms=self.window_ms,
        )
