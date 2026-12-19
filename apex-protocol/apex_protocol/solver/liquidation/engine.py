"""
APEX Protocol - Liquidation as Ordinary Intents

There is no privileged liquidator bot or special liquidation module.  A
liquidation is just a signed ``TradingIntent`` with ``action=LIQUIDATE`` and
``priority=True`` that enters the same batch as every other intent.  Solvers
compete to clear it exactly as they compete for ordinary flow.  If no solver
bids within ``backstop_slots`` slots, a deterministic backstop intent is
emitted at the Dutch-auction floor so the batch still clears without any
privileged actor.

``dutch_floor_price_fp`` computes a monotonically decaying floor price:
``start_price_fp * (1 - decay_bps * elapsed_slots // 10_000)`` clamped at the
protocol's minimum accepted price.
"""

from dataclasses import dataclass
from typing import Optional

from ...core.encoding import PRICE_SCALE
from ...core.intent.intent import ActionType, TradingIntent


def dutch_floor_price_fp(start_price_fp: int, elapsed_slots: int,
                         decay_bps_per_slot: int = 50,
                         min_price_fp: int = 1) -> int:
    """Monotonic price decay for liquidation backstop."""
    if start_price_fp <= 0 or min_price_fp <= 0:
        raise ValueError("prices must be positive")
    if decay_bps_per_slot < 0 or decay_bps_per_slot > 10_000:
        raise ValueError("decay must be in [0, 10000] bps")
    factor_bps = max(0, 10_000 - decay_bps_per_slot * max(0, elapsed_slots))
    price = (start_price_fp * factor_bps) // 10_000
    return max(min_price_fp, price)


@dataclass
class LiquidationEngine:
    """Turns under-collateralized positions into ordinary intents."""
    backstop_slots: int = 5
    decay_bps_per_slot: int = 50
    min_price_fp: int = 1

    def liquidation_intent(self, position_owner: str, asset_pair: tuple,
                           amount_in: int, min_amount_out: int,
                           deadline: int, nonce: int, signature: str,
                           stake_deposit: int = 100) -> TradingIntent:
        """Create a liquidation intent for a permissionless keeper to sign/publish."""
        return TradingIntent(
            trader=position_owner,
            intent_id=nonce,
            action=ActionType.LIQUIDATE,
            asset_pair=asset_pair,
            amount_in=amount_in,
            min_amount_out=min_amount_out,
            deadline=deadline,
            stake_deposit=stake_deposit,
            signature=signature,
            nonce=nonce,
            priority=True,
        )

    def backstop_intent(self, position_owner: str, asset_pair: tuple,
                        start_price_fp: int, elapsed_slots: int,
                        amount_in: int, deadline: int, nonce: int,
                        signature: str) -> Optional[TradingIntent]:
        """Deterministic fallback intent once ``backstop_slots`` have passed.

        Returns None before the backstop window.  The floor price decays with
        elapsed slots so the backstop is never above market by construction.
        """
        if elapsed_slots < self.backstop_slots:
            return None
        floor_fp = dutch_floor_price_fp(
            start_price_fp, elapsed_slots - self.backstop_slots,
            self.decay_bps_per_slot, self.min_price_fp,
        )
        # amount_in is base; min_amount_out is quote at the floor price.
        min_out = (amount_in * floor_fp) // PRICE_SCALE
        return TradingIntent(
            trader=position_owner,
            intent_id=nonce,
            action=ActionType.LIQUIDATE,
            asset_pair=asset_pair,
            amount_in=amount_in,
            min_amount_out=max(1, min_out),
            deadline=deadline,
            stake_deposit=100,
            signature=signature,
            nonce=nonce,
            priority=True,
        )
