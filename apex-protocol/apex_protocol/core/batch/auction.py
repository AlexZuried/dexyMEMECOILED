"""
APEX Protocol - Batch Auction Engine

Deterministic batch auction implementation for fair order matching.

Conventions (see ``apex_protocol.core.encoding``):
* ``asset_pair`` is ``(base, quote)``.
* BUY: ``amount_in`` is quote spent, ``min_amount_out`` is base received.
* SELL: ``amount_in`` is base sold, ``min_amount_out`` is quote received.
* Prices are integer fixed-point (``PRICE_SCALE``) quote units per base unit.
* All arithmetic is integer; no floats are used in clearing or hashing.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from collections import defaultdict
import hashlib

from ..intent.intent import TradingIntent, ActionType, IntentValidator
from ..encoding import PRICE_SCALE, canonical_bytes


def limit_price_fp(intent: TradingIntent) -> int:
    """Integer fixed-point limit price for an intent (quote per base).

    BUY: buyer pays up to ``amount_in`` quote for at least ``min_amount_out``
    base, so the maximum acceptable price is ``amount_in / min_amount_out``
    (rounded down: a price strictly above it is not acceptable).
    SELL: seller gives ``amount_in`` base for at least ``min_amount_out``
    quote, so the minimum acceptable price is ``min_amount_out / amount_in``
    (rounded up: a price strictly below it is not acceptable).
    """
    if intent.action == ActionType.BUY:
        return (intent.amount_in * PRICE_SCALE) // intent.min_amount_out
    return -(-(intent.min_amount_out * PRICE_SCALE) // intent.amount_in)


@dataclass
class Batch:
    """
    A collection of intents to be executed together.

    Batches are created at deterministic slot boundaries (e.g. 200ms).
    """
    batch_id: int
    intents: List[TradingIntent]
    creation_time: float
    state_root: bytes  # Merkle root of state before batch

    def __post_init__(self):
        """Ensure intents are sorted deterministically (without mutating input)."""
        # Priority (liquidation backstop) first, then stake desc, deadline, hash.
        self.intents = sorted(
            self.intents,
            key=lambda i: (not i.priority, -i.stake_deposit, i.deadline, i.hash()),
        )

    def hash(self) -> bytes:
        """Compute deterministic hash of the batch."""
        payload = {
            'batch_id': self.batch_id,
            'creation_time_fp': round(self.creation_time * 1000),
            'state_root': self.state_root.hex(),
            'intent_hashes': [i.hash().hex() for i in self.intents],
        }
        return hashlib.sha256(canonical_bytes(payload)).digest()

    def intent_root(self) -> bytes:
        """Merkle root over the batch's signed intents (``APEX-BATCH-LEAF``).

        The leaves are the intents, keyed by their (domain-tagged) intent
        hash, with the *canonical intent dict* as the value.  Anyone holding
        the intent can prove it was in *this* batch without the whole batch.
        """
        from ..crypto.commit import MerkleTree
        leaves = {i.hash().hex(): i.to_dict() for i in self.intents}
        return MerkleTree(leaves, leaf_tag="APEX-BATCH-LEAF:",
                          node_tag="APEX-BATCH-NODE:").root

    def draw_beacon(self) -> bytes:
        """Public randomness for this batch: derived from the batch's own
        commitment, so it is fixed before any tie/rotation draw and
        unpredictable to a solver choosing a bid."""
        from ..crypto.commit import beacon
        return beacon("APEX-BATCH-DRAW", self.hash())


@dataclass
class Execution:
    """Represents a single intent execution.

    ``executed_amount`` is in base units; ``quote_amount`` is the total quote
    paid (BUY) or received (SELL), computed so that total buyer debits equal
    total seller credits exactly.
    """
    intent_id: int
    trader: str
    asset_pair: tuple
    action: ActionType
    executed_amount: int
    execution_price_fp: int
    quote_amount: int
    route: str
    timestamp: float


@dataclass
class ClearingResult:
    """Result of batch clearing computation."""
    batch_id: int
    executions: List[Execution]
    clearing_prices_fp: Dict[tuple, int]  # asset_pair -> fixed-point price
    unmatched_intents: List[int]  # intent_ids that couldn't be matched
    total_base_volume: int
    total_quote_volume: int
    state_delta: bytes  # Canonical encoded state changes
    balance_changes: Dict[str, Dict[str, int]] = field(default_factory=dict)

    @property
    def total_volume(self) -> int:
        """Total base volume executed (single-counted)."""
        return self.total_base_volume

    def clearing_claims(self) -> List:
        """One ``ClearingClaim`` per cleared pair (lazy import)."""
        from ..crypto.claims import ClearingClaim
        claims = []
        for pair, price in sorted(self.clearing_prices_fp.items()):
            pair_execs = [e for e in self.executions if e.asset_pair == pair]
            base_vol = sum(e.executed_amount for e in pair_execs
                           if e.action == ActionType.BUY)
            quote_vol = sum(e.quote_amount for e in pair_execs
                            if e.action == ActionType.BUY)
            claims.append(ClearingClaim(
                batch_id=self.batch_id,
                asset_pair=pair,
                clearing_price_fp=price,
                total_base_volume=base_vol,
                total_quote_volume=quote_vol,
                intent_root=b'',
                state_root=b'',
            ))
        return claims


class BatchAuctionEngine:
    """
    Deterministic batch auction engine.

    Implements uniform price clearing that maximizes executed base volume
    and conserves value between buyers and sellers (integer arithmetic only).
    """

    def __init__(self, batch_window_ms: int = 200,
                 max_intents_per_batch: Optional[int] = None,
                 validator: Optional[IntentValidator] = None,
                 min_price_fp: int = 1,
                 state_root_provider=None):
        if batch_window_ms <= 0:
            raise ValueError("batch_window_ms must be positive")
        if max_intents_per_batch is not None and max_intents_per_batch <= 0:
            raise ValueError("max_intents_per_batch must be positive")
        if min_price_fp <= 0:
            raise ValueError("min_price_fp must be positive")
        self.batch_window = batch_window_ms / 1000.0
        self.max_intents_per_batch = max_intents_per_batch
        self.validator = validator
        self.min_price_fp = min_price_fp
        # Optional callable returning the current state root (e.g.
        # ``lambda: state_manager.state_root``).  When set, Batch.state_root
        # carries the real state root instead of the engine-local placeholder.
        self.state_root_provider = state_root_provider
        self.rejected_intents: List[Tuple[int, str]] = []
        self.pending_intents: List[TradingIntent] = []
        self.current_batch_id = 0
        self.last_batch_slot: Optional[int] = None
        # pair -> [(slot_time, price_fp)]
        self.price_history: Dict[tuple, List[Tuple[float, int]]] = defaultdict(list)

    def _slot_for(self, current_time: float) -> int:
        """Deterministic batch slot for a consensus timestamp."""
        return int(current_time // self.batch_window)

    def collect_intents(self, current_time: float) -> Optional[Batch]:
        """
        Collect intents into deterministic batches.

        A batch is emitted only at a slot boundary (``current_time`` belonging
        to a later deterministic slot than the previous batch) and only if
        there are pending intents.  ``current_time`` must be a consensus time
        so every node derives the same slot and ``creation_time``.
        """
        slot = self._slot_for(current_time)
        if self.last_batch_slot is not None and slot <= self.last_batch_slot:
            return None

        if not self.pending_intents:
            self.last_batch_slot = slot
            return None

        # Gate intents at the slot boundary: expired intents never clear, and
        # if a validator is attached, full stake/signature/nonce validation is
        # enforced here (nonces consumed atomically for admitted intents).
        admitted: List[TradingIntent] = []
        for intent in self.pending_intents:
            if intent.deadline < current_time:
                self.rejected_intents.append((intent.intent_id, "deadline expired"))
                continue
            if self.validator is not None:
                result = self.validator.validate_and_mark(intent, current_time)
                if not result.valid:
                    self.rejected_intents.append(
                        (intent.intent_id, result.error_message or "invalid")
                    )
                    continue
            admitted.append(intent)

        if not admitted:
            self.last_batch_slot = slot
            self.pending_intents = []
            return None

        creation_time = slot * self.batch_window
        batch = Batch(
            batch_id=self.current_batch_id,
            intents=admitted,
            creation_time=creation_time,
            state_root=self._get_current_state_root(),
        )

        self.current_batch_id += 1
        self.pending_intents = []
        self.last_batch_slot = slot
        return batch

    def add_intent(self, intent: TradingIntent) -> bool:
        """Add an intent to the pending pool; returns False if the pool is full."""
        if (self.max_intents_per_batch is not None
                and len(self.pending_intents) >= self.max_intents_per_batch):
            return False
        self.pending_intents.append(intent)
        return True

    def compute_clearing_prices(self, batch: Batch) -> ClearingResult:
        """
        Compute uniform clearing prices using batch auction mechanism.

        For each asset pair: find the price that maximizes executed base
        volume; allocate fills with price priority; split quote value so that
        every buyer debit is a seller credit (exact conservation).
        """
        pair_books: Dict[tuple, Dict[str, List[Tuple[int, TradingIntent]]]] = defaultdict(
            lambda: {'buys': [], 'sells': []}
        )

        for intent in batch.intents:
            book = pair_books[intent.asset_pair]
            if intent.action == ActionType.BUY:
                book['buys'].append((limit_price_fp(intent), intent))
            else:
                # SELL and prioritized LIQUIDATE intents supply the sell side.
                book['sells'].append((limit_price_fp(intent), intent))

        clearing_prices_fp: Dict[tuple, int] = {}
        executions: List[Execution] = []
        unmatched_intents: List[int] = []
        total_base_volume = 0
        total_quote_volume = 0

        for pair, book in pair_books.items():
            # Price priority first; within a price level, liquidation
            # backstop intents (priority=True) fill before ordinary intents.
            book['buys'].sort(key=lambda x: (-x[0], not x[1].priority, x[1].hash()))
            book['sells'].sort(key=lambda x: (x[0], not x[1].priority, x[1].hash()))

            clearing_price = self._find_clearing_price(book['buys'], book['sells'])

            # Dust guard: refuse to clear a pair at a price below the configured
            # floor.  This prevents 1-unit spam from bending a pair's price to
            # zero (and corrupting TWAP / price history).
            if clearing_price is not None and clearing_price < self.min_price_fp:
                clearing_price = None

            if clearing_price is None:
                for _, intent in book['buys']:
                    unmatched_intents.append(intent.intent_id)
                for _, intent in book['sells']:
                    unmatched_intents.append(intent.intent_id)
                continue

            clearing_prices_fp[pair] = clearing_price

            buy_demand = self._buy_demand(book['buys'], clearing_price)
            sell_supply = self._sell_supply(book['sells'], clearing_price)
            matched_volume = min(buy_demand, sell_supply)

            buy_fills, unmatched_buys = self._allocate_fills(
                book['buys'], clearing_price, matched_volume, is_buy=True
            )
            sell_fills, unmatched_sells = self._allocate_fills(
                book['sells'], clearing_price, matched_volume, is_buy=False
            )
            unmatched_intents.extend(unmatched_buys)
            unmatched_intents.extend(unmatched_sells)

            base_volume = sum(fill for _, fill in buy_fills)
            assert base_volume == sum(fill for _, fill in sell_fills)

            # Seller credits: floor(fill * price / SCALE).  Because the clearing
            # price satisfies every seller's limit, a full fill's credit is at
            # least min_amount_out.
            quote_credits = [
                (fill * clearing_price) // PRICE_SCALE for _, fill in sell_fills
            ]
            quote_volume = sum(quote_credits)

            # Buyer debits: split the exact same total quote value so that
            # value is conserved (sum debits == sum credits); largest-remainder
            # allocation bounds each debit by ceil(fill * price / SCALE) which
            # never exceeds the buyer's amount_in.
            quote_debits = self._distribute(
                quote_volume, [fill for _, fill in buy_fills]
            )

            for (intent, base_fill), quote in zip(buy_fills, quote_debits):
                assert quote <= intent.amount_in
                executions.append(Execution(
                    intent_id=intent.intent_id,
                    trader=intent.trader,
                    asset_pair=intent.asset_pair,
                    action=intent.action,
                    executed_amount=base_fill,
                    execution_price_fp=clearing_price,
                    quote_amount=quote,
                    route='INTERNAL',
                    timestamp=batch.creation_time,
                ))
            for (intent, base_fill), quote in zip(sell_fills, quote_credits):
                assert quote >= 0
                executions.append(Execution(
                    intent_id=intent.intent_id,
                    trader=intent.trader,
                    asset_pair=intent.asset_pair,
                    action=intent.action,
                    executed_amount=base_fill,
                    execution_price_fp=clearing_price,
                    quote_amount=quote,
                    route='INTERNAL',
                    timestamp=batch.creation_time,
                ))

            total_base_volume += base_volume
            total_quote_volume += quote_volume
            self.price_history[pair].append((batch.creation_time, clearing_price))

        balance_changes = self._compute_balance_changes(executions)
        state_delta = self._compute_state_delta(batch.batch_id, executions)

        return ClearingResult(
            batch_id=batch.batch_id,
            executions=executions,
            clearing_prices_fp=clearing_prices_fp,
            unmatched_intents=unmatched_intents,
            total_base_volume=total_base_volume,
            total_quote_volume=total_quote_volume,
            state_delta=state_delta,
            balance_changes=balance_changes,
        )

    def _find_clearing_price(self, buys: List[Tuple[int, TradingIntent]],
                             sells: List[Tuple[int, TradingIntent]]) -> Optional[int]:
        """
        Find the uniform clearing price that maximizes executed base volume
        and is *side-neutral*.

        Demand(P) is the sum of eligible buy ``min_amount_out`` (capacity at P
        equals ``min_amount_out`` because P <= the buy's limit) and is
        non-increasing in P; supply(P) is the sum of eligible sell
        ``amount_in`` and is non-decreasing in P.  Hence ``min(demand, supply)``
        is unimodal and the set of prices achieving the maximum volume is an
        interval ``[P_low, P_high]`` with candidate limit prices as endpoints.

        Any price in that interval clears the same volume.  APEX picks the
        **midpoint** ``(P_low + P_high) // 2``: the surplus split is symmetric
        between buyers and sellers, instead of always landing on the lowest
        (or highest) crossing price.  This also makes the result independent
        of how a trader spells an equivalent limit.
        """
        if not buys or not sells:
            return None

        buys_by_limit: Dict[int, int] = defaultdict(int)
        for limit, intent in buys:
            buys_by_limit[limit] += intent.min_amount_out
        sells_by_limit: Dict[int, int] = defaultdict(int)
        for limit, intent in sells:
            sells_by_limit[limit] += intent.amount_in

        buy_limits_asc = sorted(buys_by_limit)
        sell_limits_asc = sorted(sells_by_limit)
        candidates = sorted(set(buy_limits_asc) | set(sell_limits_asc))

        import bisect

        buy_prefix = [0]
        for limit in buy_limits_asc:
            buy_prefix.append(buy_prefix[-1] + buys_by_limit[limit])
        sell_prefix = [0]
        for limit in sell_limits_asc:
            sell_prefix.append(sell_prefix[-1] + sells_by_limit[limit])
        total_buy = buy_prefix[-1]

        best_volume = 0
        volumes: Dict[int, int] = {}
        for price in candidates:
            b_idx = bisect.bisect_left(buy_limits_asc, price)
            s_idx = bisect.bisect_right(sell_limits_asc, price)
            demand = total_buy - buy_prefix[b_idx]
            supply = sell_prefix[s_idx]
            volume = min(demand, supply)
            volumes[price] = volume
            if volume > best_volume:
                best_volume = volume
        if best_volume <= 0:
            return None

        max_candidates = [p for p in candidates if volumes[p] == best_volume]
        p_low, p_high = min(max_candidates), max(max_candidates)
        return (p_low + p_high) // 2

    @staticmethod
    def _buy_capacity(intent: TradingIntent, price_fp: int) -> int:
        """Base units a buyer can receive at ``price_fp``."""
        if price_fp <= 0:
            return 0
        affordable = (intent.amount_in * PRICE_SCALE) // price_fp
        return min(intent.min_amount_out, affordable)

    @staticmethod
    def _buy_demand(buys: List[Tuple[int, TradingIntent]], price_fp: int) -> int:
        return sum(
            BatchAuctionEngine._buy_capacity(intent, price_fp)
            for limit, intent in buys if limit >= price_fp
        )

    @staticmethod
    def _sell_supply(sells: List[Tuple[int, TradingIntent]], price_fp: int) -> int:
        return sum(
            intent.amount_in
            for limit, intent in sells if limit <= price_fp
        )

    def _allocate_fills(self, orders: List[Tuple[int, TradingIntent]],
                        price_fp: int, matched_volume: int,
                        is_buy: bool) -> Tuple[List[Tuple[TradingIntent, int]], List[int]]:
        """Allocate base fills with price priority up to ``matched_volume``."""
        if is_buy:
            capacity = {id(i): self._buy_capacity(i, price_fp) for _, i in orders}
        else:
            capacity = {id(i): i.amount_in for _, i in orders}

        target = matched_volume

        fills: List[Tuple[TradingIntent, int]] = []
        unmatched: List[int] = []
        remaining = target
        for limit, intent in orders:
            eligible = limit >= price_fp if is_buy else limit <= price_fp
            if not eligible:
                unmatched.append(intent.intent_id)
                continue
            cap = capacity[id(intent)]
            fill = min(cap, remaining)
            if fill > 0:
                fills.append((intent, fill))
                remaining -= fill
            if fill < cap:
                if fill == 0:
                    unmatched.append(intent.intent_id)
        return fills, unmatched

    @staticmethod
    def _distribute(total: int, weights: List[int]) -> List[int]:
        """Split integer ``total`` proportionally to ``weights`` (largest remainder).

        Deterministic and exact: ``sum(result) == total`` whenever
        ``sum(weights) > 0``.  Used to convert total quote value into
        per-execution quote amounts without rounding drift.
        """
        weight_sum = sum(weights)
        if weight_sum <= 0:
            return [0] * len(weights)
        shares = [(total * w) // weight_sum for w in weights]
        remainders = sorted(
            range(len(weights)),
            key=lambda i: (-((total * weights[i]) % weight_sum), i),
        )
        for i in remainders[: total - sum(shares)]:
            shares[i] += 1
        return shares

    def _compute_balance_changes(self, executions: List[Execution]) -> Dict[str, Dict[str, int]]:
        """Convert executions into per-address asset balance deltas."""
        changes: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for ex in executions:
            base, quote = ex.asset_pair
            if ex.action == ActionType.BUY:
                changes[ex.trader][base] += ex.executed_amount
                changes[ex.trader][quote] -= ex.quote_amount
            else:
                changes[ex.trader][base] -= ex.executed_amount
                changes[ex.trader][quote] += ex.quote_amount
        return {addr: dict(assets) for addr, assets in changes.items()}

    def _compute_state_delta(self, batch_id: int, executions: List[Execution]) -> bytes:
        """Canonical, deterministic encoding of the batch's executions."""
        payload = {
            'batch_id': batch_id,
            'executions': [
                {
                    'intent_id': e.intent_id,
                    'trader': e.trader,
                    'asset_pair': list(e.asset_pair),
                    'action': e.action.value,
                    'executed_amount': e.executed_amount,
                    'execution_price_fp': e.execution_price_fp,
                    'quote_amount': e.quote_amount,
                    'route': e.route,
                }
                for e in sorted(executions, key=lambda e: (e.intent_id, e.trader))
            ],
        }
        return canonical_bytes(payload)

    def _get_current_state_root(self) -> bytes:
        """Current state root: provider's root, or a deterministic engine-local root.

        The fallback root commits only to engine-local state (batch id and
        pending count) and is intended for standalone auction use; production
        wires ``state_root_provider`` to the ``DeterministicStateManager`` so
        ``Batch.state_root`` is the real post-previous-batch state root.
        """
        if self.state_root_provider is not None:
            return self.state_root_provider()
        state_data = canonical_bytes({
            'batch_id': self.current_batch_id,
            'pending': len(self.pending_intents),
        })
        return hashlib.sha256(state_data).digest()

    def get_last_price(self, asset_pair: tuple, current_time: float,
                       window_seconds: float = 3600.0) -> Optional[int]:
        """Get the last clearing price (fp) for a pair within the window."""
        prices = self.price_history.get(asset_pair, [])
        for t, price in reversed(prices):
            if 0 <= current_time - t <= window_seconds:
                return price
        return None

    def get_twap_price(self, asset_pair: tuple, current_time: float,
                       window_seconds: float = 3600.0) -> Optional[int]:
        """Time-weighted average clearing price (fp) over the window."""
        prices = self.price_history.get(asset_pair, [])
        window_prices = [(t, p) for t, p in prices if 0 <= current_time - t <= window_seconds]
        if not window_prices:
            return None
        if len(window_prices) == 1:
            return window_prices[0][1]

        weighted_sum = 0
        total_weight = 0
        for (t0, p0), (t1, _) in zip(window_prices, window_prices[1:]):
            weight = max(0, t1 - t0)
            weighted_sum += p0 * weight
            total_weight += weight
        if total_weight <= 0:
            return window_prices[-1][1]
        return int(weighted_sum / total_weight)
