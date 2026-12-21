"""
APEX Protocol - Deterministic State Management

State is held in memory and is fully reconstructible from an append-only event log
(optionally accelerated by compressed snapshots). There is no database.

Determinism rules enforced here:
* integers only; no wall-clock reads (callers pass timestamps in);
* one code path (:meth:`_commit`) applies a batch both live and during replay, so
  the two can never diverge;
* every replayed delta is checked against the state root recorded when it was
  first applied.

The state root is a real Merkle root (``core/state/merkle.py``) over the balances,
solver stakes, completed-intent hashes and the last batch id.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from collections import OrderedDict
import json
import zlib

from .merkle import MerkleProof, build_proof, merkle_root, verify_proof

MAX_SNAPSHOTS = 10


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class StateDelta:
    """
    Changes to state from a single batch.

    Designed for compact storage and deterministic replay.
    """
    batch_id: int
    timestamp_ms: int
    balance_changes: Dict[str, Dict[str, int]]  # address -> {asset -> delta}
    intent_completions: List[str]  # hashes of completed intents
    solver_stake_updates: Dict[str, int]  # solver -> new stake
    previous_state_root: bytes
    new_state_root: bytes = b''

    def serialize(self) -> bytes:
        return _canonical({
            'batch_id': self.batch_id,
            'timestamp_ms': self.timestamp_ms,
            'balance_changes': self.balance_changes,
            'intent_completions': self.intent_completions,
            'solver_stake_updates': self.solver_stake_updates,
            'previous_state_root': self.previous_state_root.hex(),
            'new_state_root': self.new_state_root.hex(),
        })

    @classmethod
    def deserialize(cls, data: bytes) -> 'StateDelta':
        obj = json.loads(data.decode())
        return cls(
            batch_id=obj['batch_id'],
            timestamp_ms=obj['timestamp_ms'],
            balance_changes=obj['balance_changes'],
            intent_completions=obj['intent_completions'],
            solver_stake_updates=obj['solver_stake_updates'],
            previous_state_root=bytes.fromhex(obj['previous_state_root']),
            new_state_root=bytes.fromhex(obj['new_state_root']),
        )


@dataclass
class CompressedSnapshot:
    """Full state at ``height``, zlib-compressed, for fast sync."""
    height: int
    timestamp_ms: int
    state_root: bytes
    compressed_data: bytes

    def serialize(self) -> bytes:
        return _canonical({
            'height': self.height,
            'timestamp_ms': self.timestamp_ms,
            'state_root': self.state_root.hex(),
            'compressed_data': self.compressed_data.hex(),
        })

    @classmethod
    def deserialize(cls, data: bytes) -> 'CompressedSnapshot':
        obj = json.loads(data.decode())
        return cls(
            height=obj['height'],
            timestamp_ms=obj['timestamp_ms'],
            state_root=bytes.fromhex(obj['state_root']),
            compressed_data=bytes.fromhex(obj['compressed_data']),
        )


class DeterministicStateManager:
    """
    Manages protocol state without a database.

    Key properties:
    - state is fully reconstructible from the event log
    - snapshots enable fast sync and are verified against their Merkle root
    - all operations are deterministic (integers only, no clock reads)
    - with ``enforce_solvency`` (default) no balance may ever go negative
    """

    def __init__(self, snapshot_interval: int = 10000, enforce_solvency: bool = True):
        self.snapshot_interval = snapshot_interval
        self.enforce_solvency = enforce_solvency
        self.current_batch_id = -1  # -1: no batch applied yet
        self.balances: Dict[str, Dict[str, int]] = {}  # address -> {asset -> balance}
        self.solver_stakes: Dict[str, int] = {}  # solver -> stake
        self.completed_intents: set = set()  # hashes of executed intents
        self.state_root = self.compute_state_root()

        self.event_log: List[Tuple[int, bytes]] = []  # (batch_id, serialized StateDelta)
        self.snapshots: "OrderedDict[int, CompressedSnapshot]" = OrderedDict()

    # ------------------------------------------------------------------ applying

    def apply_batch(self, batch_id: int,
                    balance_changes: Dict[str, Dict[str, int]],
                    intent_completions: List[str],
                    solver_stake_updates: Dict[str, int],
                    timestamp_ms: int = 0) -> StateDelta:
        """
        Apply a batch's results. Atomic: on any error (non-increasing batch id, an
        intent completed twice, a balance that would go negative) nothing changes.
        """
        latest_logged = self.event_log[-1][0] if self.event_log else -1
        if self.current_batch_id < latest_logged:
            raise ValueError("state is behind the event log; reconstruct to the latest batch first")
        if batch_id <= self.current_batch_id:
            raise ValueError(f"batch_id {batch_id} is not newer than {self.current_batch_id}")

        previous_root = self.state_root
        delta = StateDelta(
            batch_id=batch_id,
            timestamp_ms=timestamp_ms,
            balance_changes=balance_changes,
            intent_completions=list(intent_completions),
            solver_stake_updates=solver_stake_updates,
            previous_state_root=previous_root,
        )
        self._commit(delta)
        delta.new_state_root = self.state_root

        self.event_log.append((batch_id, delta.serialize()))
        if batch_id % self.snapshot_interval == 0:
            self.create_snapshot(batch_id, timestamp_ms)
        return delta

    def _check(self, delta: StateDelta) -> Dict[Tuple[str, str], int]:
        """Validate ``delta`` against current state; return the new balance of every touched cell."""
        if len(set(delta.intent_completions)) != len(delta.intent_completions):
            raise ValueError("duplicate intent in completions")
        for intent_hash in delta.intent_completions:
            if intent_hash in self.completed_intents:
                raise ValueError(f"intent already completed: {intent_hash[:12]}")
        updates: Dict[Tuple[str, str], int] = {}
        for address, changes in delta.balance_changes.items():
            for asset, change in changes.items():
                new = self.balances.get(address, {}).get(asset, 0) + change
                if new < 0 and self.enforce_solvency:
                    raise ValueError(f"insufficient {asset} balance for {address[:12]}")
                updates[(address, asset)] = new
        return updates

    def _commit(self, delta: StateDelta):
        """The single code path that mutates state (live application and replay)."""
        updates = self._check(delta)
        for (address, asset), balance in updates.items():
            if balance == 0:
                self.balances.get(address, {}).pop(asset, None)
                if address in self.balances and not self.balances[address]:
                    del self.balances[address]
            else:
                self.balances.setdefault(address, {})[asset] = balance
        for solver, stake in delta.solver_stake_updates.items():
            if stake:
                self.solver_stakes[solver] = stake
            else:
                self.solver_stakes.pop(solver, None)
        self.completed_intents.update(delta.intent_completions)
        self.current_batch_id = delta.batch_id
        self.state_root = self.compute_state_root()

    # ------------------------------------------------------------------- roots

    def _leaves(self) -> Dict[str, str]:
        """Canonical key/value view of the whole state (zero entries omitted)."""
        leaves: Dict[str, str] = {}
        for address, assets in self.balances.items():
            for asset, amount in assets.items():
                if amount:
                    leaves[json.dumps(["balance", address, asset])] = str(amount)
        for solver, stake in self.solver_stakes.items():
            if stake:
                leaves[json.dumps(["stake", solver])] = str(stake)
        for intent_hash in self.completed_intents:
            leaves[json.dumps(["done", intent_hash])] = "1"
        leaves[json.dumps(["meta", "last_batch"])] = str(self.current_batch_id)
        return leaves

    def compute_state_root(self) -> bytes:
        """Merkle root of the current state. Same state always yields the same root."""
        return merkle_root(self._leaves())

    def preview_root(self, balance_changes: Dict[str, Dict[str, int]],
                     intent_completions: List[str],
                     solver_stake_updates: Dict[str, int],
                     batch_id: Optional[int] = None) -> bytes:
        """
        The root that *would* result from applying the given changes, without
        mutating anything. Raises ``ValueError`` where ``apply_batch`` would.
        """
        batch_id = self.current_batch_id + 1 if batch_id is None else batch_id
        delta = StateDelta(batch_id, 0, balance_changes, list(intent_completions),
                           solver_stake_updates, self.state_root)
        updates = self._check(delta)
        leaves = self._leaves()
        for (address, asset), balance in updates.items():
            key = json.dumps(["balance", address, asset])
            if balance:
                leaves[key] = str(balance)
            else:
                leaves.pop(key, None)
        for solver, stake in solver_stake_updates.items():
            key = json.dumps(["stake", solver])
            if stake:
                leaves[key] = str(stake)
            else:
                leaves.pop(key, None)
        for intent_hash in intent_completions:
            leaves[json.dumps(["done", intent_hash])] = "1"
        leaves[json.dumps(["meta", "last_batch"])] = str(batch_id)
        return merkle_root(leaves)

    def prove_balance(self, address: str, asset: str) -> Optional[MerkleProof]:
        """Merkle inclusion proof of a (non-zero) balance against the current root."""
        return build_proof(self._leaves(), json.dumps(["balance", address, asset]))

    @staticmethod
    def verify_balance_proof(root: bytes, address: str, asset: str, amount: int,
                             proof: MerkleProof) -> bool:
        """Verify a balance proof against a trusted ``root``."""
        return (proof.key == json.dumps(["balance", address, asset])
                and proof.value == str(amount)
                and verify_proof(root, proof))

    def verify_state_integrity(self, claimed_root: bytes) -> bool:
        """True iff ``claimed_root`` matches the locally computed root."""
        return self.compute_state_root() == claimed_root

    # ------------------------------------------------------------- snapshots

    def create_snapshot(self, batch_id: int, timestamp_ms: int = 0) -> CompressedSnapshot:
        """Compress the full state for fast sync (verified against the root on load)."""
        raw = _canonical({
            'balances': self.balances,
            'solver_stakes': self.solver_stakes,
            'completed_intents': sorted(self.completed_intents),
            'current_batch_id': self.current_batch_id,
        })
        snapshot = CompressedSnapshot(
            height=batch_id,
            timestamp_ms=timestamp_ms,
            state_root=self.state_root,
            compressed_data=zlib.compress(raw, 9),
        )
        self.snapshots[batch_id] = snapshot
        while len(self.snapshots) > MAX_SNAPSHOTS:
            self.snapshots.popitem(last=False)
        return snapshot

    def _load_snapshot(self, snapshot: CompressedSnapshot):
        data = json.loads(zlib.decompress(snapshot.compressed_data).decode())
        self.balances = data['balances']
        self.solver_stakes = data['solver_stakes']
        self.completed_intents = set(data['completed_intents'])
        self.current_batch_id = data['current_batch_id']
        self.state_root = self.compute_state_root()
        if self.state_root != snapshot.state_root:
            raise ValueError("snapshot does not match its state root")

    # ---------------------------------------------------------- reconstruction

    def reconstruct_state(self, target_batch_id: int) -> bool:
        """
        Rebuild state as of ``target_batch_id`` from the nearest snapshot plus event
        replay, verifying every replayed delta against its recorded root.

        Returns True and adopts the rebuilt state on success; returns False and
        leaves the current state untouched if the target is unknown or the log
        fails verification. The log is kept in full, so a rewound manager can be
        reconstructed forward again (``apply_batch`` is refused while it is behind).
        """
        logged = dict(self.event_log)
        if target_batch_id not in logged:
            return False
        expected_root = StateDelta.deserialize(logged[target_batch_id]).new_state_root

        fresh = DeterministicStateManager(self.snapshot_interval, self.enforce_solvency)
        start = -1
        usable = [h for h in self.snapshots if h <= target_batch_id]
        if usable:
            height = max(usable)
            try:
                fresh._load_snapshot(self.snapshots[height])
            except (ValueError, KeyError, zlib.error):
                fresh = DeterministicStateManager(self.snapshot_interval, self.enforce_solvency)
            else:
                start = height

        for batch_id, data in self.event_log:
            if start < batch_id <= target_batch_id:
                delta = StateDelta.deserialize(data)
                if delta.previous_state_root != fresh.state_root:
                    return False
                try:
                    fresh._commit(delta)
                except ValueError:
                    return False
                if fresh.state_root != delta.new_state_root:
                    return False

        if fresh.state_root != expected_root:
            return False
        self.balances = fresh.balances
        self.solver_stakes = fresh.solver_stakes
        self.completed_intents = fresh.completed_intents
        self.current_batch_id = fresh.current_batch_id
        self.state_root = fresh.state_root
        return True

    # ------------------------------------------------------------------ queries

    def get_balance(self, address: str, asset: str) -> int:
        return self.balances.get(address, {}).get(asset, 0)

    def is_completed(self, intent_hash: str) -> bool:
        return intent_hash in self.completed_intents
