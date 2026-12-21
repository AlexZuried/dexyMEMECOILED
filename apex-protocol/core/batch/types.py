"""
APEX Protocol - Batch data types shared by the auction, settlement and solver code.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple
import hashlib
import json

from ..intent.intent import ActionType, TradingIntent

_BATCH_DOMAIN = b"APEX/batch/v1\x00"


@dataclass
class Batch:
    """
    A collection of intents executed together.

    Batches are cut at deterministic intervals (e.g. 200ms). ``creation_time_ms`` is
    an integer so the batch hash is exact. Intents are put into a canonical order:
    stake (descending), deadline (ascending), intent hash (ascending). The list
    passed in is not modified.
    """
    batch_id: int
    intents: List[TradingIntent]
    creation_time_ms: int
    state_root: bytes  # state root *before* this batch is applied

    def __post_init__(self):
        self.intents = sorted(
            self.intents, key=lambda i: (-i.stake_deposit, i.deadline, i.hash())
        )

    @property
    def creation_time(self) -> float:
        """Creation time in seconds (display only; consensus code uses the ms integer)."""
        return self.creation_time_ms / 1000.0

    def intent_by_hash(self) -> Dict[str, TradingIntent]:
        return {i.hash_hex: i for i in self.intents}

    def hash(self) -> bytes:
        """Deterministic hash of the batch (covers its ordered intent hashes)."""
        header = json.dumps(
            {"batch_id": self.batch_id,
             "creation_time_ms": self.creation_time_ms,
             "state_root": self.state_root.hex()},
            sort_keys=True, separators=(",", ":"),
        ).encode()
        return hashlib.sha256(
            _BATCH_DOMAIN + header + b"".join(i.hash() for i in self.intents)
        ).digest()


@dataclass(frozen=True)
class Execution:
    """One intent's fill. Amounts are integers; ``quote_amount`` is before ``fee``."""
    intent_hash: str
    intent_id: int
    trader: str
    asset_pair: Tuple[str, str]
    action: ActionType
    base_amount: int
    quote_amount: int
    fee: int
    route: str = "INTERNAL"
