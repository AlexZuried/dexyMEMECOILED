"""
APEX Protocol - Core Intent Module

Signed trading intents, solver commitments and admission control.

Protocol conventions used throughout the code base
--------------------------------------------------
* Every consensus-relevant quantity is an ``int`` in the asset's smallest unit.
  Ratios are exact ``fractions.Fraction`` values. There are no floats in code that
  feeds the state root, so replay on any machine yields identical state.
* ``asset_pair == (base, quote)``; prices are quote-units per base-unit.
* ``BUY``  - spend at most ``amount_in`` *quote* to receive ``min_amount_out`` *base*.
  Equivalent to a limit buy of ``min_amount_out`` base at a maximum price of
  ``amount_in / min_amount_out``.
* ``SELL`` - give up to ``amount_in`` *base* and receive at least ``min_amount_out``
  *quote*. Equivalent to a limit sell of ``amount_in`` base at a minimum price of
  ``min_amount_out / amount_in``.
* Limits are *gross of the protocol fee*; the fee is charged on top (see
  ``core/batch/fees.py``).
* The ``trader`` field is the hex-encoded Ed25519 public key of the signer, so an
  intent is self-authenticating.
"""

from dataclasses import dataclass, replace
from enum import Enum
from fractions import Fraction
from typing import Any, Dict, Optional, Set, Tuple
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

BPS = 10_000  # basis points in 100%
NEUTRAL_REPUTATION_BPS = 5_000
MAX_TRACKED_NONCES = 1_000
ROUTES = ("INTERNAL", "EXTERNAL", "CROSS_CHAIN")

_INTENT_DOMAIN = b"APEX/intent/v1\x00"


class ActionType(Enum):
    """Type of trading action."""
    BUY = "BUY"
    SELL = "SELL"
    LIQUIDATE = "LIQUIDATE"  # reserved: needs the (not yet implemented) liquidation engine


# --------------------------------------------------------------------------- keys


class KeyPair:
    """Ed25519 key pair. The hex public key doubles as the on-protocol address."""

    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "KeyPair":
        """Deterministic key pair from a 32-byte seed (tests and simulations)."""
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_label(cls, label: str) -> "KeyPair":
        """Deterministic key pair derived from a human-readable label."""
        return cls.from_seed(hashlib.sha256(label.encode()).digest())

    @property
    def address(self) -> str:
        raw = self._private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return raw.hex()

    def sign(self, message: bytes) -> str:
        return self._private_key.sign(message).hex()


def verify_signature(address: str, signature_hex: str, message: bytes) -> bool:
    """Verify an Ed25519 signature made by ``address`` (hex public key). Never raises."""
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(address))
        key.verify(bytes.fromhex(signature_hex), message)
        return True
    except (ValueError, InvalidSignature):
        return False


# ------------------------------------------------------------------------- intent


@dataclass(frozen=True)
class TradingIntent:
    """
    A signed trading intent expressing what a trader wants to execute.

    Traders express *what* they want, not *how* to execute. Solvers compete to
    provide the best execution.

    Construction only checks *static* well-formedness. Time-dependent checks
    (expiry) live in :class:`IntentValidator`, because an intent loaded from the
    event log years later must still deserialize for deterministic replay.
    """
    trader: str  # hex Ed25519 public key of the signer
    intent_id: int  # unique per trader (caller-chosen)
    action: ActionType
    asset_pair: tuple  # (base_asset, quote_asset)
    amount_in: int  # see module docstring
    min_amount_out: int  # see module docstring
    deadline: int  # unix timestamp after which the intent is invalid
    stake_deposit: int  # anti-spam stake
    signature: str = ""  # hex Ed25519 signature over ``signing_payload()``
    nonce: int = 0  # replay protection, unique per trader

    def __post_init__(self):
        pair = tuple(self.asset_pair)
        object.__setattr__(self, "asset_pair", pair)
        if len(pair) != 2 or not all(isinstance(a, str) and a for a in pair) or pair[0] == pair[1]:
            raise ValueError("asset_pair must be two distinct non-empty asset names")
        for name in ("amount_in", "min_amount_out", "stake_deposit"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if self.nonce < 0:
            raise ValueError("nonce must be non-negative")

    # -- economics ---------------------------------------------------------------

    @property
    def quantity(self) -> int:
        """Size of the order in *base* units."""
        return self.min_amount_out if self.action == ActionType.BUY else self.amount_in

    @property
    def limit_price(self) -> Fraction:
        """Worst acceptable price (quote per base) as an exact ratio."""
        if self.action == ActionType.BUY:
            return Fraction(self.amount_in, self.min_amount_out)
        return Fraction(self.min_amount_out, self.amount_in)

    def accepts_fill(self, base_amount: int, quote_amount: int) -> bool:
        """
        Exact (integer cross-multiplication) check that a fill of ``base_amount``
        for ``quote_amount`` respects both the size and the price limit.
        """
        if base_amount <= 0 or quote_amount <= 0 or base_amount > self.quantity:
            return False
        if self.action == ActionType.BUY:
            return quote_amount * self.min_amount_out <= self.amount_in * base_amount
        if self.action == ActionType.SELL:
            return quote_amount * self.amount_in >= self.min_amount_out * base_amount
        return False

    def surplus(self, base_amount: int, quote_amount: int) -> int:
        """Quote units the trader gains versus their own limit price (>= 0 for valid fills)."""
        if self.action == ActionType.BUY:
            return (self.amount_in * base_amount) // self.min_amount_out - quote_amount
        # ceil(min_out * base / amount_in)
        worst = -((-self.min_amount_out * base_amount) // self.amount_in)
        return quote_amount - worst

    # -- identity & signatures ---------------------------------------------------

    def signing_payload(self) -> bytes:
        """Canonical byte encoding that the trader signs (signature excluded)."""
        body = {
            "trader": self.trader,
            "intent_id": self.intent_id,
            "action": self.action.value,
            "asset_pair": list(self.asset_pair),
            "amount_in": self.amount_in,
            "min_amount_out": self.min_amount_out,
            "deadline": self.deadline,
            "stake_deposit": self.stake_deposit,
            "nonce": self.nonce,
        }
        return _INTENT_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def hash(self) -> bytes:
        """Deterministic identifier of the intent (does not cover the signature)."""
        return hashlib.sha256(self.signing_payload()).digest()

    @property
    def hash_hex(self) -> str:
        return self.hash().hex()

    def verify_signature(self) -> bool:
        """True iff ``signature`` is a valid signature by ``trader`` over the payload."""
        return verify_signature(self.trader, self.signature, self.signing_payload())

    def signed_by(self, keypair: KeyPair) -> "TradingIntent":
        """Return a copy signed with ``keypair`` (which must match ``trader``)."""
        if keypair.address != self.trader:
            raise ValueError("keypair does not match intent.trader")
        return replace(self, signature=keypair.sign(self.signing_payload()))

    # -- serialization -----------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            'trader': self.trader,
            'intent_id': self.intent_id,
            'action': self.action.value,
            'asset_pair': list(self.asset_pair),
            'amount_in': self.amount_in,
            'min_amount_out': self.min_amount_out,
            'deadline': self.deadline,
            'stake_deposit': self.stake_deposit,
            'signature': self.signature,
            'nonce': self.nonce,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'TradingIntent':
        return cls(
            trader=data['trader'],
            intent_id=data['intent_id'],
            action=ActionType(data['action']),
            asset_pair=tuple(data['asset_pair']),
            amount_in=data['amount_in'],
            min_amount_out=data['min_amount_out'],
            deadline=data['deadline'],
            stake_deposit=data['stake_deposit'],
            signature=data.get('signature', ''),
            nonce=data.get('nonce', 0),
        )


def create_signed_intent(keypair: KeyPair, *, intent_id: int, action: ActionType,
                         asset_pair: tuple, amount_in: int, min_amount_out: int,
                         deadline: int, stake_deposit: int,
                         nonce: Optional[int] = None) -> TradingIntent:
    """Build an intent for ``keypair`` and sign it. ``nonce`` defaults to ``intent_id``."""
    unsigned = TradingIntent(
        trader=keypair.address,
        intent_id=intent_id,
        action=action,
        asset_pair=asset_pair,
        amount_in=amount_in,
        min_amount_out=min_amount_out,
        deadline=deadline,
        stake_deposit=stake_deposit,
        nonce=intent_id if nonce is None else nonce,
    )
    return unsigned.signed_by(keypair)


# ---------------------------------------------------------------------- commitment


@dataclass(frozen=True)
class IntentCommitment:
    """
    A solver's commitment to fill one intent, submitted as part of a bid.

    ``executed_amount`` is in base units, ``quote_amount`` is the quote-asset
    amount that changes hands for that fill *before* protocol fees.
    """
    intent_hash: str  # hex hash of the intent being filled
    executed_amount: int
    quote_amount: int
    route: str = "INTERNAL"  # INTERNAL, EXTERNAL or CROSS_CHAIN

    def __post_init__(self):
        if self.route not in ROUTES:
            raise ValueError(f"route must be one of {ROUTES}")
        if self.executed_amount <= 0 or self.quote_amount <= 0:
            raise ValueError("commitment amounts must be positive")

    def to_dict(self) -> Dict[str, Any]:
        return {
            'intent_hash': self.intent_hash,
            'executed_amount': self.executed_amount,
            'quote_amount': self.quote_amount,
            'route': self.route,
        }


# -------------------------------------------------------------------- validation


@dataclass
class IntentValidationResult:
    """Result of intent validation."""
    valid: bool
    error_message: Optional[str] = None
    required_stake: Optional[int] = None
    reputation_score: Optional[int] = None  # basis points


class IntentValidator:
    """
    Admission control for trading intents.

    Implements stake-based spam prevention, signature verification, replay
    protection and reputation tracking. All arithmetic is integer (basis points)
    so every node computes the same required stake.
    """

    def __init__(self, base_stake: int = 100):
        self.base_stake = base_stake
        self.trader_reputation: Dict[str, int] = {}  # trader -> reputation in bps
        self.processed_nonces: Dict[str, Set[int]] = {}  # trader -> used nonces (above floor)
        self.nonce_floor: Dict[str, int] = {}  # trader -> nonces below this are rejected

    def calculate_required_stake(self, trader: str, amount_in: int,
                                 network_load_bps: int = 5_000) -> int:
        """
        Dynamic stake requirement from:
        - the trader's reputation (good traders pay less, floor of 10% of base)
        - current network load (0..BPS, up to 3x at full load)
        - order size (up to 2x for orders of 10_000_000+ units)
        """
        reputation = self.trader_reputation.get(trader, NEUTRAL_REPUTATION_BPS)
        discount_bps = max(BPS // 10, BPS - reputation // 2)
        load_bps = BPS + 2 * max(0, min(network_load_bps, BPS))
        size_bps = BPS + min(amount_in // 1_000, BPS)
        required = self.base_stake * discount_bps * load_bps * size_bps // (BPS ** 3)
        return max(1, required)

    def validate_intent(self, intent: TradingIntent, current_time: float,
                        network_load_bps: int = 5_000) -> IntentValidationResult:
        """
        Checks, cheapest first:
        1. not expired
        2. not replayed / not stale (nonce)
        3. stake sufficient
        4. signature valid (Ed25519, signer == intent.trader)
        5. only BUY / SELL are admissible (LIQUIDATE needs the liquidation engine)
        """
        if intent.deadline < current_time:
            return IntentValidationResult(valid=False, error_message="Intent deadline expired")

        if intent.action not in (ActionType.BUY, ActionType.SELL):
            return IntentValidationResult(
                valid=False, error_message=f"Unsupported action: {intent.action.value}")

        floor = self.nonce_floor.get(intent.trader, 0)
        if intent.nonce in self.processed_nonces.get(intent.trader, ()):
            return IntentValidationResult(
                valid=False, error_message=f"Duplicate nonce: {intent.nonce}")
        if intent.nonce < floor:
            return IntentValidationResult(
                valid=False, error_message=f"Stale nonce: {intent.nonce} < {floor}")

        required_stake = self.calculate_required_stake(
            intent.trader, intent.amount_in, network_load_bps)
        if intent.stake_deposit < required_stake:
            return IntentValidationResult(
                valid=False,
                error_message=f"Insufficient stake: {intent.stake_deposit} < {required_stake}",
                required_stake=required_stake,
            )

        if not intent.verify_signature():
            return IntentValidationResult(
                valid=False, error_message="Missing or invalid signature",
                required_stake=required_stake)

        return IntentValidationResult(
            valid=True,
            required_stake=required_stake,
            reputation_score=self.get_reputation(intent.trader),
        )

    def mark_intent_processed(self, intent: TradingIntent):
        """
        Record the intent's nonce so it can never be replayed.

        Memory is bounded: once more than ``MAX_TRACKED_NONCES`` nonces are tracked
        for a trader the oldest are dropped *and the floor is raised past them*, so
        a pruned nonce is rejected as stale instead of becoming replayable.
        """
        nonces = self.processed_nonces.setdefault(intent.trader, set())
        nonces.add(intent.nonce)
        if len(nonces) > MAX_TRACKED_NONCES:
            keep = sorted(nonces)[-MAX_TRACKED_NONCES:]
            self.nonce_floor[intent.trader] = keep[0]
            self.processed_nonces[intent.trader] = set(keep)

    def update_reputation(self, trader: str, success: bool, severity_bps: int = BPS):
        """
        Success nudges reputation toward 100% (diminishing returns); failure cuts it
        proportionally. ``severity_bps`` scales the step (BPS == 1.0).
        """
        current = self.trader_reputation.get(trader, NEUTRAL_REPUTATION_BPS)
        if success:
            delta = (BPS - current) * 100 * severity_bps // (BPS * BPS)
            new = min(BPS, current + delta)
        else:
            delta = current * 500 * severity_bps // (BPS * BPS)
            new = max(0, current - delta)
        self.trader_reputation[trader] = new

    def get_reputation(self, trader: str) -> int:
        """Current reputation of ``trader`` in basis points (neutral == 5000)."""
        return self.trader_reputation.get(trader, NEUTRAL_REPUTATION_BPS)
