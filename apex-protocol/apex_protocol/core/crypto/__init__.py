"""
APEX Protocol - Core Crypto Surface

Re-exports the primitives that bind cryptography into every core function:

* commitments  - ``seal`` / ``verify_seal`` / ``seal_hex`` / ``domain_hash``
* structures   - ``MerkleTree`` / ``HashChain`` / ``PointSeal``
* randomness   - ``beacon`` / ``beacon_index``
* signatures   - ``sign`` / ``verify`` from ``utils.crypto``
* threshold    - the Shamir committee from ``network.encryption.threshold``
  is imported lazily by callers to avoid a circular import at package load.
"""

from .commit import (
    EMPTY_LEAF,
    HashChain,
    MerkleTree,
    PointSeal,
    beacon,
    beacon_index,
    beacon_int,
    domain_hash,
    seal,
    seal_hex,
    verify_seal,
)
from ...utils.crypto import generate_keypair, public_key_hex, sign, verify

__all__ = [
    'EMPTY_LEAF',
    'HashChain',
    'MerkleTree',
    'PointSeal',
    'beacon',
    'beacon_index',
    'beacon_int',
    'domain_hash',
    'generate_keypair',
    'public_key_hex',
    'seal',
    'seal_hex',
    'sign',
    'verify',
    'verify_seal',
]
