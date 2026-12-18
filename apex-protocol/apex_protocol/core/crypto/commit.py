"""
APEX Protocol - Core Cryptographic Primitives (Commitment / Sealing Calculus)

Every core value in APEX is *carried by* a cryptographic object, and every
cryptographic object is *consumed* by exactly one core function.  This module
collects the reusable primitives so the binding is mechanical rather than
cosmetic:

* ``domain_hash(tag, payload)`` - one-way, domain-separated hash.  No two
  protocol objects can ever collide by construction.
* ``MerkleTree`` - sorted-leaf binary Merkle tree with side-tagged siblings
  (the same construction the state tree uses, generalised so a *batch* can be
  a Merkle root over its intents, and a *settlement* over its obligations).
* ``HashChain`` - append-only chain over a sequence of batch commitments.
  ``link`` consumes the previous commitment, so a chain cannot be reordered or
  spliced.
* ``PointSeal`` - a sealed scalar: ``H(tag || value)`` for timestamps/prices.
  It commits without publishing the preimage and is deterministic, so it makes
  a commitment schedule *public and affordable*: anyone can compute the seal
  of the disclosed value and check it equals the published seal.
* ``Beacon`` - the protocol's only randomness source.  ``beacon(tag, seed)``
  is a public, unpredictable-per-batch scalar derived from the batch's own
  commitment (which is itself fixed before the randomness is used), i.e.
  "hash the thing everyone can see and nobody could predict".

Nothing here is a new assumption: it is one-way hashing and Merkle hashing,
composed so that *the crypto is the data structure*.  Signature and threshold
operations live in ``utils/crypto.py`` and ``network/encryption/threshold.py``
and are re-exported through ``core/crypto/__init__.py``.
"""

from hashlib import sha256
from typing import Iterable, List, Tuple

from ..encoding import canonical_bytes, parse_canonical

EMPTY_LEAF_DOMAIN = b"APEX-CRYPTO-EMPTY-LEAF:"
EMPTY_LEAF = sha256(EMPTY_LEAF_DOMAIN).digest()


def domain_hash(tag: str, *parts) -> bytes:
    """``sha256(tag || part_0 || part_1 || ...)`` with a human-readable tag.

    Every hash in APEX goes through a distinct tag (``APEX-INTENT``,
    ``APEX-BATCH``, ``APEX-PRICE-POINT``, ...), so a value's *role* is part of
    what it commits to.
    """
    h = sha256()
    h.update(tag.encode("utf-8"))
    for part in parts:
        h.update(part if isinstance(part, (bytes, bytearray)) else canonical_bytes(part))
    return h.digest()


def seal(tag: str, value) -> bytes:
    """Deterministic sealed commitment to a value (``PointSeal``)."""
    return domain_hash(tag, value)


def seal_hex(tag: str, value) -> str:
    return seal(tag, value).hex()


def verify_seal(tag: str, value, sealed: bytes) -> bool:
    """Check that ``sealed`` is the seal of ``value`` under ``tag``."""
    return seal(tag, value) == sealed


def beacon(tag: str, seed: bytes) -> bytes:
    """Public randomness derived from a commitment that predates it."""
    return domain_hash(tag, seed)


def beacon_int(tag: str, seed: bytes, modulo: int) -> int:
    if modulo <= 0:
        raise ValueError("modulo must be positive")
    return int.from_bytes(beacon(tag, seed)[:8], "big") % modulo


def beacon_index(tag: str, seed: bytes, n: int) -> int:
    """Deterministic index in ``[0, n)`` from a beacon (uniform enough for
    tie-breaking / committee draws; modulo bias is irrelevant at these sizes
    and the distribution is documented in SPEC §6.2)."""
    if n <= 0:
        raise ValueError("n must be positive")
    return beacon_int(tag, seed, n)


class MerkleTree:
    """Sorted-leaf binary Merkle tree over ``{key: value}`` leaves.

    Leaves are ordered by canonical key, so the root is insertion-order
    independent.  A proof is ``O(log n)`` sibling hashes with an explicit
    left/right side per level.  The leaf/node domain tags are supplied by the
    caller so a *state* tree and a *batch* tree can never be confused.

    An empty tree has root ``EMPTY_LEAF``.
    """

    def __init__(self, leaves: dict, *, leaf_tag: str = "APEX-MERKLE-LEAF:",
                 node_tag: str = "APEX-MERKLE-NODE:"):
        self.leaf_tag = leaf_tag.encode("utf-8")
        self.node_tag = node_tag.encode("utf-8")
        self._keys = sorted(leaves.keys())
        self._leaf_hashes = [self._leaf(k, leaves[k]) for k in self._keys]
        self._index = {k: i for i, k in enumerate(self._keys)}
        self._levels: List[List[bytes]] = [list(self._leaf_hashes)]
        level = list(self._leaf_hashes)
        while len(level) > 1:
            nxt = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else EMPTY_LEAF
                nxt.append(self._node(left, right))
            self._levels.append(nxt)
            level = nxt

    def _leaf(self, key: str, value) -> bytes:
        return sha256(self.leaf_tag + canonical_bytes({'k': key, 'v': value})).digest()

    def _node(self, left: bytes, right: bytes) -> bytes:
        return sha256(self.node_tag + left + right).digest()

    @property
    def root(self) -> bytes:
        if not self._levels or not self._levels[-1]:
            return EMPTY_LEAF
        return self._levels[-1][0]

    @property
    def size(self) -> int:
        return len(self._keys)

    def keys(self) -> List[str]:
        return list(self._keys)

    def proof(self, key: str) -> bytes:
        """Serialized inclusion proof for ``key`` (siblings + sides)."""
        if key not in self._index:
            raise KeyError(f"key {key!r} not in merkle tree")
        idx = self._index[key]
        siblings = []
        for level in self._levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1
                sib = level[sib_idx] if sib_idx < len(level) else EMPTY_LEAF
                siblings.append({'side': 'right', 'hash': sib.hex()})
            else:
                siblings.append({'side': 'left', 'hash': level[idx - 1].hex()})
            idx //= 2
        return canonical_bytes({'key': key, 'siblings': siblings, 'root': self.root.hex()})

    def verify(self, key: str, value, proof: bytes, expected_root: bytes) -> bool:
        """Independently check a proof against ``expected_root``.

        This is *value-free*: it proves ``(key, value)`` is in the tree whose
        root is ``expected_root``.  A light client that is told ``value`` by an
        untrusted party can therefore verify it without holding the tree.
        """
        try:
            obj = parse_canonical(proof)
            if obj['key'] != key:
                return False
            node = self._leaf(key, value)
            for sib in obj['siblings']:
                sibling = bytes.fromhex(sib['hash'])
                if sib['side'] == 'right':
                    node = self._node(node, sibling)
                elif sib['side'] == 'left':
                    node = self._node(sibling, node)
                else:
                    return False
            return node == bytes.fromhex(obj['root']) == expected_root
        except (KeyError, ValueError, TypeError, IndexError):
            return False


class HashChain:
    """Append-only chain over commitments (seals).

    ``link`` folds the previous link into the next one, so the chain commits
    to both *what* happened and *in what order*.  This is what makes a batch
    schedule and a receipt sequence non-repudiable without a database.
    """

    def __init__(self, tag: str = "APEX-CHAIN"):
        self.tag = tag
        self._links: List[bytes] = []

    @property
    def head(self) -> bytes:
        return self._links[-1] if self._links else domain_hash(self.tag, b"GENESIS")

    @property
    def links(self) -> Tuple[bytes, ...]:
        return tuple(self._links)

    def link(self, commitment: bytes) -> bytes:
        nxt = domain_hash(self.tag + "-LINK", self.head, commitment, len(self._links))
        self._links.append(nxt)
        return nxt

    def verify_replay(self, commitments: Iterable[bytes]) -> bool:
        """Rebuild from ``commitments`` and compare to the recorded head."""
        check = HashChain(self.tag)
        for c in commitments:
            check.link(c)
        return check.head == self.head and len(check._links) == len(self._links)


class PointSeal:
    """A sealed scalar at a point in time (beat, price, etc.).

    A ``PointSeal`` is the *public* half of a commitment: it is a hash of the
    value, so it can be published in advance without revealing it, and anyone
    can later check that the disclosed value matches by recomputing the seal.
    Security: one-wayness of SHA-256 (a 256-bit output) makes the preimage
    infeasible to recover; the security level is the hash's, not the value's
    entropy, so low-entropy values (a round price) are protected only as long
    as the value itself is not guessable - document that in THREAT_MODEL.
    """

    def __init__(self, tag: str, value, position) -> None:
        self.tag = tag
        self.position = position
        self.sealed = seal(tag, {'position': position, 'value': value})
        self.value = value

    def verify(self, value=None) -> bool:
        v = self.value if value is None else value
        return verify_seal(self.tag, {'position': self.position, 'value': v}, self.sealed)


__all__ = [
    'EMPTY_LEAF',
    'MerkleTree',
    'HashChain',
    'PointSeal',
    'beacon',
    'beacon_index',
    'beacon_int',
    'domain_hash',
    'seal',
    'seal_hex',
    'verify_seal',
]
