"""
APEX Protocol - Binary Merkle tree over key/value state entries

Leaves are the state entries sorted by key. Leaf and interior hashes are
domain-separated (0x00 / 0x01 prefixes) so an interior node can never be passed off
as a leaf. An odd node at any level is promoted unchanged to the next level.

This gives real inclusion proofs: given a trusted root, anyone can verify a single
balance without the rest of the state.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import hashlib

EMPTY_ROOT = hashlib.sha256(b"APEX/merkle/empty").digest()


def leaf_hash(key: str, value: str) -> bytes:
    k = key.encode()
    return hashlib.sha256(b"\x00" + len(k).to_bytes(4, "big") + k + value.encode()).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _levels(leaves: List[bytes]) -> List[List[bytes]]:
    levels = [leaves]
    level = leaves
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # odd node promoted
        levels.append(nxt)
        level = nxt
    return levels


def merkle_root(items: Dict[str, str]) -> bytes:
    """Root over ``items`` (deterministic: independent of insertion order)."""
    if not items:
        return EMPTY_ROOT
    leaves = [leaf_hash(k, items[k]) for k in sorted(items)]
    return _levels(leaves)[-1][0]


@dataclass(frozen=True)
class MerkleProof:
    """Inclusion proof for one entry. ``siblings`` are (hash, sibling_is_on_the_right)."""
    key: str
    value: str
    siblings: Tuple[Tuple[bytes, bool], ...]


def build_proof(items: Dict[str, str], key: str) -> Optional[MerkleProof]:
    """Proof that ``key`` is in ``items``, or None if absent."""
    if key not in items:
        return None
    keys = sorted(items)
    index = keys.index(key)
    levels = _levels([leaf_hash(k, items[k]) for k in keys])
    siblings: List[Tuple[bytes, bool]] = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            siblings.append((level[sibling], sibling > index))
        index //= 2
    return MerkleProof(key=key, value=items[key], siblings=tuple(siblings))


def verify_proof(root: bytes, proof: MerkleProof) -> bool:
    """Check that ``proof`` shows (key, value) is committed to by ``root``."""
    current = leaf_hash(proof.key, proof.value)
    for sibling, sibling_is_right in proof.siblings:
        current = node_hash(current, sibling) if sibling_is_right else node_hash(sibling, current)
    return current == root
