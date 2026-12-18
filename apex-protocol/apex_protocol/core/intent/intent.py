"""
APEX Protocol - Core Intent Module

Intent structures and validation for the APEX decentralized exchange.

Units and price conventions are documented in ``apex_protocol.core.encoding``.
In short: ``asset_pair`` is ``(base, quote)``, all amounts are integers in
smallest units, prices are integer fixed-point with ``PRICE_SCALE``.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Dict, Any
import hashlib
import time

from ..encoding import canonical_bytes
from ...utils.crypto import verify as _verify_signature


class ActionType(Enum):
    """Type of trading action."""
    BUY = "BUY"
    SELL = "SELL"
    LIQUIDATE = "LIQUIDATE"


@dataclass
class TradingIntent:
    """
    A signed trading intent expressing what a trader wants to execute.

    Traders express *what* they want, not *how* to execute.
    Solvers compete to provide the best execution.

    Expiry is *not* enforced at construction time so that historical intents
    can be deserialized and replayed deterministically.  Use
    ``IntentValidator.validate_intent(intent, current_time)`` to check expiry
    against a consensus-defined time.
    """
    trader: str  # Address (hex Ed25519 public key) of the trader
    intent_id: int  # Unique per trader (nonce-based)
    action: ActionType
    asset_pair: tuple  # (base_asset, quote_asset)
    amount_in: int  # Amount to trade (in smallest units of the input asset)
    min_amount_out: int  # Minimum output (limit protection)
    deadline: int  # Unix timestamp when intent expires
    stake_deposit: int  # Anti-spam stake deposit
    signature: str  # Hex Ed25519 signature over signing_payload()
    nonce: int = 0  # Monotonic per trader, for replay prevention
    priority: bool = False  # Liquidation / backstop intents get priority routing

    def __post_init__(self):
        """Structural validation (independent of wall-clock time)."""
        if len(self.asset_pair) != 2:
            raise ValueError("asset_pair must be (base, quote)")
        if self.amount_in <= 0:
            raise ValueError("Amount must be positive")
        if self.min_amount_out <= 0:
            raise ValueError("Minimum output must be positive")
        if self.stake_deposit <= 0:
            raise ValueError("Stake deposit must be positive")
        if self.nonce < 0:
            raise ValueError("Nonce must be non-negative")

    def signing_payload(self) -> bytes:
        """Canonical bytes that are signed (all fields except ``signature``)."""
        data = self.to_dict()
        del data['signature']
        return canonical_bytes(data)

    def hash(self) -> bytes:
        """Compute deterministic hash of the intent.

        A domain tag is included so an intent hash can never collide with a
        hash of the same fields in another context (e.g. a batch or bid hash).
        """
        return hashlib.sha256(b"APEX-INTENT" + canonical_bytes(self.to_dict())).digest()

    def claim(self):
        """IntentClaim: the signed intent as a self-verifying claim."""
        from ..crypto.claims import IntentClaim
        return IntentClaim(
            batch_id=-1,
            intent_hash=self.hash(),
            trader=self.trader,
            intent_signature=self.signature,
        )

    def verify_signature(self, public_key: Optional[str] = None) -> bool:
        """Verify the intent signature against ``public_key`` (default: trader)."""
        key = public_key if public_key is not None else self.trader
        return _verify_signature(key, self.signing_payload(), self.signature)

    def to_dict(self) -> Dict[str, Any]:
        """Convert intent to dictionary for serialization."""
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
            'priority': self.priority,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'TradingIntent':
        """Create intent from dictionary."""
        return cls(
            trader=data['trader'],
            intent_id=data['intent_id'],
            action=ActionType(data['action']),
            asset_pair=tuple(data['asset_pair']),
            amount_in=data['amount_in'],
            min_amount_out=data['min_amount_out'],
            deadline=data['deadline'],
            stake_deposit=data['stake_deposit'],
            signature=data['signature'],
            nonce=data.get('nonce', 0),
            priority=bool(data.get('priority', False)),
        )


@dataclass
class IntentCommitment:
    """
    Solver's commitment to execute a specific intent.

    Submitted as part of solver bids in the batch auction.
    """
    intent_id: int
    executed_amount: int
    execution_price_fp: int  # Fixed-point price (PRICE_SCALE)
    route: str  # Execution route: INTERNAL, EXTERNAL, CROSS_CHAIN
    action: Optional[ActionType] = None  # Side of the committed intent
    asset_pair: Optional[tuple] = None  # Pair of the committed intent

    def to_dict(self) -> Dict[str, Any]:
        return {
            'intent_id': self.intent_id,
            'executed_amount': self.executed_amount,
            'execution_price_fp': self.execution_price_fp,
            'route': self.route,
            'action': self.action.value if self.action is not None else None,
            'asset_pair': list(self.asset_pair) if self.asset_pair is not None else None,
        }


@dataclass
class IntentValidationResult:
    """Result of intent validation."""
    valid: bool
    error_message: Optional[str] = None
    required_stake: Optional[int] = None
    reputation_score: Optional[float] = None


class IntentValidator:
    """
    Validates trading intents before inclusion in batches.

    Implements stake-based spam prevention, signature verification, and
    replay protection via strictly increasing per-trader nonces.
    """

    def __init__(self, base_stake: int = 100):
        self.base_stake = base_stake
        self.trader_reputation: Dict[str, float] = {}  # trader -> reputation score
        # trader -> highest accepted nonce (None if no intent accepted yet)
        self.last_nonce: Dict[str, int] = {}

    def calculate_required_stake(self, trader: str, amount_in: int,
                                 network_load: float = 0.5) -> int:
        """
        Calculate dynamic stake requirement based on:
        - Trader's historical validity rate (reputation)
        - Current network load
        - Intent size relative to market
        """
        base = self.base_stake
        if not (0.0 <= network_load <= 1.0):
            raise ValueError("network_load must be in [0, 1]")

        # Reputation discount (good traders pay less)
        reputation = self.trader_reputation.get(trader, 0.5)
        reputation_discount = max(0.1, 1.0 - reputation * 0.5)

        # Network load multiplier
        load_multiplier = 1.0 + network_load * 2.0

        # Size-based adjustment (large orders need more stake)
        size_factor = min(amount_in / 1_000_000, 10.0)  # Cap at 10x
        size_multiplier = 1.0 + size_factor * 0.1

        required_stake = int(base * reputation_discount * load_multiplier * size_multiplier)
        return required_stake

    def validate_intent(self, intent: TradingIntent,
                        current_time: float,
                        network_load: float = 0.5) -> IntentValidationResult:
        """
        Comprehensive intent validation (pure; does not mutate nonce state).

        Checks:
        1. Deadline not expired (relative to ``current_time``)
        2. No replay (strictly increasing nonce check)
        3. Stake sufficient
        4. Signature valid
        """
        if intent.deadline < current_time:
            return IntentValidationResult(
                valid=False,
                error_message="Intent deadline expired",
            )

        # Replay protection: nonces must strictly increase per trader.
        last_nonce = self.last_nonce.get(intent.trader)
        if last_nonce is not None and intent.nonce <= last_nonce:
            return IntentValidationResult(
                valid=False,
                error_message=f"Duplicate nonce: {intent.nonce} (must exceed {last_nonce})",
            )

        required_stake = self.calculate_required_stake(
            intent.trader,
            intent.amount_in,
            network_load,
        )
        if intent.stake_deposit < required_stake:
            return IntentValidationResult(
                valid=False,
                error_message=f"Insufficient stake: {intent.stake_deposit} < {required_stake}",
                required_stake=required_stake,
            )

        if not intent.signature or not intent.verify_signature():
            return IntentValidationResult(
                valid=False,
                error_message="Missing or invalid signature",
            )

        reputation = self.trader_reputation.get(intent.trader, 0.5)
        return IntentValidationResult(
            valid=True,
            required_stake=required_stake,
            reputation_score=reputation,
        )

    def validate_and_mark(self, intent: TradingIntent, current_time: float,
                          network_load: float = 0.5) -> IntentValidationResult:
        """Validate an intent and, if valid, consume its nonce atomically."""
        result = self.validate_intent(intent, current_time, network_load)
        if result.valid:
            self.mark_intent_processed(intent)
        return result

    def mark_intent_processed(self, intent: TradingIntent):
        """Consume an intent's nonce to prevent replay.

        Nonces must be strictly increasing per trader, so only the high-water
        mark is stored: memory is O(1) per trader and old nonces can never be
        accepted again (no pruning window to exploit).
        """
        last_nonce = self.last_nonce.get(intent.trader)
        if last_nonce is None or intent.nonce > last_nonce:
            self.last_nonce[intent.trader] = intent.nonce

    def update_reputation(self, trader: str, success: bool, severity: float = 1.0):
        """
        Update trader reputation based on execution outcome.

        Success increases reputation, failure decreases it.
        Severity affects the magnitude of change.
        """
        current_rep = self.trader_reputation.get(trader, 0.5)

        if success:
            # Increase reputation (diminishing returns near 1.0)
            delta = 0.01 * severity * (1.0 - current_rep)
            new_rep = min(1.0, current_rep + delta)
        else:
            # Decrease reputation (larger impact for severe failures)
            delta = 0.05 * severity * current_rep
            new_rep = max(0.0, current_rep - delta)

        self.trader_reputation[trader] = new_rep

    def get_reputation(self, trader: str) -> float:
        """Get current reputation score for a trader."""
        return self.trader_reputation.get(trader, 0.5)
