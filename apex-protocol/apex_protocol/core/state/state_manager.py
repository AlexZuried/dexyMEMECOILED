"""
APEX Protocol - Deterministic State Management

State reconstruction from snapshots and event logs without a traditional
database.

Determinism rules:
* No wall-clock time enters state, deltas, or roots (timestamps are supplied
  by the caller from consensus and default to 0).
* State changes must be applied in strictly increasing batch order; replaying
  a duplicate or out-of-order delta is rejected.
* Snapshots are self-contained canonical encodings (no cross-snapshot deltas),
  so any snapshot can be loaded independently and verified against its root.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import zlib
from collections import OrderedDict

from ..encoding import canonical_bytes, parse_canonical


@dataclass
class StateDelta:
    """
    Represents changes to state from a single batch.

    Designed for compact storage and deterministic replay.
    """
    batch_id: int
    timestamp: float
    balance_changes: Dict[str, Dict[str, int]]  # address -> {asset -> delta}
    intent_completions: List[int]  # completed intent IDs
    solver_stake_updates: Dict[str, int]  # solver -> new stake
    previous_state_root: bytes
    new_state_root: bytes = field(default_factory=lambda: b'')
    nonce_updates: Dict[str, int] = field(default_factory=dict)  # address -> new nonce

    def serialize(self) -> bytes:
        """Serialize delta to canonical bytes for storage."""
        data = {
            'batch_id': self.batch_id,
            'timestamp': self.timestamp,
            'balance_changes': {
                addr: dict(sorted(assets.items()))
                for addr, assets in sorted(self.balance_changes.items())
            },
            'intent_completions': sorted(self.intent_completions),
            'solver_stake_updates': dict(sorted(self.solver_stake_updates.items())),
            'previous_state_root': self.previous_state_root.hex(),
            'new_state_root': self.new_state_root.hex(),
            'nonce_updates': dict(sorted(self.nonce_updates.items())),
        }
        return canonical_bytes(data)

    @classmethod
    def deserialize(cls, data: bytes) -> 'StateDelta':
        """Deserialize delta from bytes."""
        obj = parse_canonical(data)
        return cls(
            batch_id=obj['batch_id'],
            timestamp=obj['timestamp'],
            balance_changes=obj['balance_changes'],
            intent_completions=obj['intent_completions'],
            solver_stake_updates=obj['solver_stake_updates'],
            previous_state_root=bytes.fromhex(obj['previous_state_root']),
            new_state_root=bytes.fromhex(obj.get('new_state_root', '')),
            nonce_updates=obj.get('nonce_updates', {}),
        )


@dataclass
class CompressedSnapshot:
    """
    Compressed, self-contained state snapshot for fast sync.

    Created periodically (every N batches) to enable fast state reconstruction
    without replaying from genesis.
    """
    height: int
    timestamp: float
    state_root: bytes
    compressed_data: bytes
    merkle_proofs: Dict[str, bytes] = field(default_factory=dict)  # key -> proof

    def serialize(self) -> bytes:
        """Serialize snapshot for storage/transmission."""
        data = {
            'height': self.height,
            'timestamp': self.timestamp,
            'state_root': self.state_root.hex(),
            'compressed_data': self.compressed_data.hex(),
            'merkle_proofs': {k: v.hex() for k, v in sorted(self.merkle_proofs.items())},
        }
        return canonical_bytes(data)

    @classmethod
    def deserialize(cls, data: bytes) -> 'CompressedSnapshot':
        """Deserialize snapshot from bytes."""
        obj = parse_canonical(data)
        return cls(
            height=obj['height'],
            timestamp=obj['timestamp'],
            state_root=bytes.fromhex(obj['state_root']),
            compressed_data=bytes.fromhex(obj['compressed_data']),
            merkle_proofs={k: bytes.fromhex(v) for k, v in obj['merkle_proofs'].items()},
        )


class StateOrderError(ValueError):
    """Raised when a batch is applied out of order or twice."""


class DeterministicStateManager:
    """
    Manages protocol state without traditional database.

    Key properties:
    - State is fully reconstructible from event logs
    - Snapshots enable fast sync
    - All operations are deterministic
    - No floating-point inconsistencies
    """

    def __init__(self, snapshot_interval: int = 10000,
                 require_solvency: bool = False,
                 completed_intents_limit: Optional[int] = None):
        if snapshot_interval <= 0:
            raise ValueError("snapshot_interval must be positive")
        self.snapshot_interval = snapshot_interval
        self.require_solvency = require_solvency
        if completed_intents_limit is not None and completed_intents_limit <= 0:
            raise ValueError("completed_intents_limit must be positive")
        self.completed_intents_limit = completed_intents_limit
        self._completed_order: List[int] = []
        self.current_batch_id = -1
        self.state_root = b''
        # Most recent self-verifying transition claim (core/crypto/claims.py)
        self.last_state_claim = None

        # In-memory state (rebuilt from snapshots/event log on restart)
        self.balances: Dict[str, Dict[str, int]] = {}  # address -> {asset -> balance}
        self.nonces: Dict[str, int] = {}  # address -> nonce
        self.solver_stakes: Dict[str, int] = {}  # solver -> stake
        self.completed_intents: set = set()  # Set of applied intent keys (str)

        # Event log (append-only): (batch_id, serialized StateDelta)
        self.event_log: List[Tuple[int, bytes]] = []

        # Snapshot cache
        self.snapshots: OrderedDict[int, CompressedSnapshot] = OrderedDict()

    def apply_batch(self, batch_id: int,
                    balance_changes: Dict[str, Dict[str, int]],
                    intent_completions: List[int],
                    solver_stake_updates: Dict[str, int],
                    timestamp: float = 0.0) -> StateDelta:
        """
        Apply batch execution results to state.

        Batches must be applied in strictly increasing order; duplicates and
        reordering raise :class:`StateOrderError`.
        """
        if batch_id <= self.current_batch_id:
            raise StateOrderError(
                f"Batch {batch_id} is not ahead of current batch {self.current_batch_id}"
            )

        if self.require_solvency:
            for address, changes in balance_changes.items():
                for asset, delta in changes.items():
                    new_balance = self.get_balance(address, asset) + delta
                    if new_balance < 0:
                        raise ValueError(
                            f"insolvent batch {batch_id}: {address} {asset} "
                            f"would be {new_balance}"
                        )

        previous_root = self.state_root

        # Compute nonce updates deterministically before mutating state.
        nonce_updates: Dict[str, int] = {}
        for address in balance_changes.keys():
            nonce_updates[address] = self.nonces.get(address, 0) + 1

        delta = StateDelta(
            batch_id=batch_id,
            timestamp=timestamp,
            balance_changes=balance_changes,
            intent_completions=list(intent_completions),
            solver_stake_updates=dict(solver_stake_updates),
            previous_state_root=previous_root,
            nonce_updates=nonce_updates,
        )

        self._apply_delta(delta)
        self.current_batch_id = batch_id
        delta.new_state_root = self.compute_state_root()
        self.state_root = delta.new_state_root

        # Append to event log
        self.event_log.append((batch_id, delta.serialize()))

        # Create snapshot if needed (state root already reflects this batch)
        if batch_id % self.snapshot_interval == 0:
            self.create_snapshot(batch_id)

        # Self-verifying transition claim (see core/crypto/claims.py).  The
        # state root itself is *not* changed: it stays a canonical-JSON hash;
        # the Merkle root is a second, parallel commitment with an inclusion
        # proof per leaf (see SPEC: "the two roots are not the same root").
        self.last_state_claim = self._state_claim(delta)
        return delta

    def _state_claim(self, delta: StateDelta):
        """Build the ``StateClaim`` for a just-applied transition."""
        from ..crypto.claims import StateClaim
        from ..crypto.commit import domain_hash
        merkle_root = build_state_tree(self).root
        return StateClaim(
            batch_id=delta.batch_id,
            previous_root=delta.previous_state_root,
            new_root=delta.new_state_root,
            delta_hash=domain_hash("APEX-STATE-DELTA", delta.serialize().hex()),
            merkle_root=merkle_root,
        )

    def _apply_delta(self, delta: StateDelta):
        """Apply a delta's changes to in-memory state (no root update)."""
        for address, changes in delta.balance_changes.items():
            if address not in self.balances:
                self.balances[address] = {}
            for asset, change in changes.items():
                current = self.balances[address].get(asset, 0)
                self.balances[address][asset] = current + change

        for address, nonce in delta.nonce_updates.items():
            self.nonces[address] = nonce

        for intent_id in delta.intent_completions:
            intent_id = str(intent_id)
            self.completed_intents.add(intent_id)
            self._completed_order.append(intent_id)
        if (self.completed_intents_limit is not None
                and len(self._completed_order) > self.completed_intents_limit):
            excess = len(self._completed_order) - self.completed_intents_limit
            for old_id in self._completed_order[:excess]:
                self.completed_intents.discard(old_id)
            del self._completed_order[:excess]

        for solver, stake in delta.solver_stake_updates.items():
            self.solver_stakes[solver] = stake

    def compute_state_root(self) -> bytes:
        """
        Compute Merkle root of current state.

        Deterministic: same state always produces same root.
        """
        state_data = {
            'balances': {
                addr: dict(sorted(assets.items()))
                for addr, assets in sorted(self.balances.items())
            },
            'nonces': dict(sorted(self.nonces.items())),
            'solver_stakes': dict(sorted(self.solver_stakes.items())),
            'completed_intents': sorted(self.completed_intents),
            'batch_id': self.current_batch_id,
        }
        return hashlib.sha256(canonical_bytes(state_data)).digest()

    def create_snapshot(self, batch_id: int) -> CompressedSnapshot:
        """
        Create compressed state snapshot.

        Snapshots are self-contained (full state), so any snapshot can be
        loaded without its predecessors.
        """
        if self.state_root == b'':
            raise StateOrderError("Cannot snapshot empty state; apply a batch first")

        state_data = {
            'balances': {
                addr: dict(sorted(assets.items()))
                for addr, assets in sorted(self.balances.items())
            },
            'nonces': dict(sorted(self.nonces.items())),
            'solver_stakes': dict(sorted(self.solver_stakes.items())),
            'completed_intents': sorted(self.completed_intents),
            'batch_id': self.current_batch_id,
        }
        compressed = zlib.compress(canonical_bytes(state_data))

        snapshot = CompressedSnapshot(
            height=batch_id,
            timestamp=0.0,
            state_root=self.state_root,
            compressed_data=compressed,
            merkle_proofs=self._generate_merkle_proofs(),
        )

        self.snapshots[batch_id] = snapshot
        while len(self.snapshots) > 10:
            self.snapshots.popitem(last=False)

        return snapshot

    def reconstruct_state(self, target_batch_id: int) -> bool:
        """
        Reconstruct state to a specific batch ID.

        Uses nearest snapshot at or before the target + replay of deltas.
        Returns True only if the recomputed state root matches the recorded
        root for ``target_batch_id``.
        """
        if target_batch_id < 0 or target_batch_id > self.current_batch_id:
            return False

        # Find nearest snapshot at or before target
        snapshot_batch_id = None
        snapshot = None
        for batch_id, snap in sorted(self.snapshots.items()):
            if batch_id <= target_batch_id:
                snapshot_batch_id = batch_id
                snapshot = snap
            else:
                break

        expected_root: Optional[bytes] = None

        # Reset state completely
        self._reset_state()

        # Load from snapshot if available
        if snapshot is not None:
            self._load_snapshot(snapshot)
            expected_root = snapshot.state_root
        else:
            snapshot_batch_id = -1

        # Replay events from snapshot to target
        for event_batch_id, event_data in self.event_log:
            if snapshot_batch_id < event_batch_id <= target_batch_id:
                delta = StateDelta.deserialize(event_data)
                if delta.previous_state_root != self.state_root:
                    return False
                self._apply_delta(delta)
                self.current_batch_id = event_batch_id
                expected_root = delta.new_state_root
                self.state_root = expected_root

        if expected_root is None:
            return False

        self.state_root = expected_root
        computed_root = self.compute_state_root()
        return computed_root == expected_root

    def prune_event_log(self, keep_from_batch: Optional[int] = None) -> int:
        """Drop deltas that are covered by a retained snapshot.

        Only deltas with ``batch_id <= earliest snapshot height`` are removed
        (unless ``keep_from_batch`` is supplied), so state can still be
        reconstructed from the snapshot + remaining deltas.  Returns the number
        of removed entries.  Opt-in: callers that reconstruct before the
        earliest snapshot should not prune below that point.
        """
        if not self.snapshots:
            return 0
        if keep_from_batch is None:
            keep_from_batch = min(self.snapshots.keys())
        before = len(self.event_log)
        self.event_log = [
            (bid, data) for bid, data in self.event_log if bid >= keep_from_batch
        ]
        return before - len(self.event_log)

    def verify_state_integrity(self, claimed_root: bytes) -> bool:
        """Verify that claimed state root matches local computation."""
        computed_root = self.compute_state_root()
        return computed_root == claimed_root

    def get_balance(self, address: str, asset: str) -> int:
        """Get balance for an address and asset."""
        return self.balances.get(address, {}).get(asset, 0)

    def get_nonce(self, address: str) -> int:
        """Get current nonce for an address."""
        return self.nonces.get(address, 0)

    def _reset_state(self):
        """Reset all state to empty."""
        self.balances = {}
        self.nonces = {}
        self.solver_stakes = {}
        self.completed_intents = set()
        self._completed_order = []
        self.state_root = b''
        self.current_batch_id = -1

    def _load_snapshot(self, snapshot: CompressedSnapshot):
        """Load state from a self-contained snapshot and verify its root."""
        data = zlib.decompress(snapshot.compressed_data)
        state_data = parse_canonical(data)

        self.balances = state_data.get('balances', {})
        self.nonces = state_data.get('nonces', {})
        self.solver_stakes = state_data.get('solver_stakes', {})
        self.completed_intents = set(state_data.get('completed_intents', []))
        self.current_batch_id = snapshot.height
        self.state_root = snapshot.state_root

        if self.compute_state_root() != snapshot.state_root:
            raise StateOrderError(
                f"Snapshot at batch {snapshot.height} does not match its state root"
            )

    def _generate_merkle_proofs(self) -> Dict[str, bytes]:
        """Merkle inclusion proofs for the first few balance entries."""
        tree = build_state_tree(self)
        proofs = {}
        keys = sorted(
            balance_leaf_key(addr, asset)
            for addr, assets in self.balances.items()
            for asset in assets
        )
        for leaf_key in keys[:10]:
            proofs[leaf_key] = tree.proof(leaf_key)
        return proofs


# ---------------------------------------------------------------------------
# State Merkle tree (sorted-leaf Merkle over canonical state entries)
# ---------------------------------------------------------------------------

STATE_LEAF_DOMAIN = b"APEX-STATE-LEAF:"
STATE_NODE_DOMAIN = b"APEX-STATE-NODE:"
EMPTY_LEAF = hashlib.sha256(STATE_LEAF_DOMAIN + b"EMPTY").digest()


def balance_leaf_key(address: str, asset: str = "") -> str:
    """Canonical leaf key for a balance (or an address's whole balance map)."""
    return f"balance:{address}" if asset == "" else f"balance:{address}:{asset}"


def _leaf_hash(key: str, value) -> bytes:
    return hashlib.sha256(
        STATE_LEAF_DOMAIN + canonical_bytes({'k': key, 'v': value})
    ).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(STATE_NODE_DOMAIN + left + right).digest()


class MerkleStateTree:
    """Sorted-leaf binary Merkle tree over state entries.

    Leaves are ordered by canonical key, so the root is independent of
    insertion order.  Proofs are O(log n) sibling hashes with an explicit
    left/right side per level, so verification is deterministic.
    """

    def __init__(self, leaves: Dict[str, Any]):
        self._keys = sorted(leaves.keys())
        self._leaf_hashes = [_leaf_hash(k, leaves[k]) for k in self._keys]
        self._index = {k: i for i, k in enumerate(self._keys)}
        self._levels: List[List[bytes]] = [list(self._leaf_hashes)]
        level = list(self._leaf_hashes)
        while len(level) > 1:
            next_level = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else EMPTY_LEAF
                next_level.append(_node_hash(left, right))
            self._levels.append(next_level)
            level = next_level

    @property
    def root(self) -> bytes:
        if not self._levels or not self._levels[-1]:
            return EMPTY_LEAF
        return self._levels[-1][0]

    def proof(self, key: str) -> bytes:
        """Serialized inclusion proof for ``key`` (siblings + sides)."""
        if key not in self._index:
            raise KeyError(f"key {key} not in state tree")
        idx = self._index[key]
        siblings: List[dict] = []
        for level in self._levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1
                sib = level[sib_idx] if sib_idx < len(level) else EMPTY_LEAF
                siblings.append({'side': 'right', 'hash': sib.hex()})
            else:
                siblings.append({'side': 'left', 'hash': level[idx - 1].hex()})
            idx //= 2
        return canonical_bytes({
            'key': key,
            'siblings': siblings,
            'root': self.root.hex(),
        })

    @staticmethod
    def verify(key: str, value, proof: bytes, expected_root: bytes) -> bool:
        """Verify a serialized inclusion proof against ``expected_root``."""
        try:
            obj = parse_canonical(proof)
            if obj['key'] != key:
                return False
            node = _leaf_hash(key, value)
            for sib in obj['siblings']:
                sibling = bytes.fromhex(sib['hash'])
                if sib['side'] == 'right':
                    node = _node_hash(node, sibling)
                elif sib['side'] == 'left':
                    node = _node_hash(sibling, node)
                else:
                    return False
            return node == bytes.fromhex(obj['root']) == expected_root
        except (KeyError, ValueError, TypeError):
            return False


def build_state_tree(manager: 'DeterministicStateManager') -> MerkleStateTree:
    """Build the canonical state Merkle tree for a state manager."""
    leaves: Dict[str, Any] = {}
    for address, assets in sorted(manager.balances.items()):
        for asset, amount in sorted(assets.items()):
            leaves[balance_leaf_key(address, asset)] = amount
    for address, nonce in sorted(manager.nonces.items()):
        leaves[f"nonce:{address}"] = nonce
    for solver, stake in sorted(manager.solver_stakes.items()):
        leaves[f"stake:{solver}"] = stake
    for intent_id in sorted(manager.completed_intents):
        leaves[f"completed:{intent_id}"] = True
    return MerkleStateTree(leaves)


def verify_state_proof(manager: 'DeterministicStateManager', key: str,
                       proof: bytes, expected_root: bytes) -> bool:
    """Verify a proof produced by ``manager._generate_merkle_proofs``."""
    if key.startswith("balance:"):
        parts = key.split(":")
        address = parts[1]
        if len(parts) > 2:
            value = manager.get_balance(address, parts[2])
        else:
            value = manager.balances.get(address, {})
    elif key.startswith("nonce:"):
        value = manager.get_nonce(key.split(":", 1)[1])
    elif key.startswith("stake:"):
        value = manager.solver_stakes.get(key.split(":", 1)[1], 0)
    elif key.startswith("completed:"):
        value = key.split(":", 1)[1] in manager.completed_intents
    else:
        return False
    return MerkleStateTree.verify(key, value, proof, expected_root)


# ---------------------------------------------------------------------------
# Exit witness: the state root as a bearer instrument
# ---------------------------------------------------------------------------

def export_exit_witness(manager: 'DeterministicStateManager', address: str,
                        asset: str) -> dict:
    """Produce a self-contained proof of one balance, for exit or settlement.

    The witness is *value-carrying*: it includes the claimed balance next to
    the Merkle proof, so a verifier that holds only the published root can
    check it without the state, the manager, or the protocol's cooperation.
    """
    tree = build_state_tree(manager)
    key = balance_leaf_key(address, asset)
    value = manager.get_balance(address, asset)
    if key not in tree._index:
        # No leaf means a zero balance; there is nothing to prove.
        return {}
    return {
        'address': address,
        'asset': asset,
        'key': key,
        'value': value,
        'proof': tree.proof(key).hex(),
        'root': tree.root.hex(),
        'batch_id': manager.current_batch_id,
    }


def verify_exit_witness(witness: dict, expected_root: Optional[bytes] = None) -> bool:
    """Light-client check of an exit witness against a published Merkle root.

    Needs nothing but the witness and the root: no state manager, no trusted
    indexer.  ``expected_root`` may be supplied as raw bytes or as hex; when
    omitted the root carried in the witness is used (self-consistency only).
    """
    try:
        key = witness['key']
        value = witness['value']
        proof = bytes.fromhex(witness['proof'])
        root = bytes.fromhex(witness['root'])
        if expected_root is not None:
            if isinstance(expected_root, str):
                expected_root = bytes.fromhex(expected_root)
            if root != expected_root:
                return False
        # Recompute the balance leaf directly and walk the proof path.
        if key != balance_leaf_key(witness['address'], witness['asset']):
            return False
        node = _leaf_hash(key, value)
        import json as _json
        obj = _json.loads(proof.decode('utf-8'))
        if obj.get('key') != key:
            return False
        for sib in obj['siblings']:
            sibling = bytes.fromhex(sib['hash'])
            if sib['side'] == 'right':
                node = _node_hash(node, sibling)
            elif sib['side'] == 'left':
                node = _node_hash(sibling, node)
            else:
                return False
        return node == bytes.fromhex(obj['root']) == root
    except (KeyError, ValueError, TypeError, IndexError):
        return False
