"""
APEX Protocol - Fee schedule

The protocol charges a flat fee (default 0.04%) on the quote notional of every
fill, to the trader on each side. It is charged *on top of* the trader's limit
(buyers pay ``quote + fee``, sellers receive ``quote - fee``).

Fees are split between the settling solver and a relayer pool. Everything is
integer arithmetic; the split never creates or destroys a unit.
"""

from dataclasses import dataclass
from typing import Tuple

BPS = 10_000

# Well-known account that accrues the relayers' share. Per-relayer payout from this
# pool requires relay-proof accounting, which is not implemented yet.
RELAYER_POOL = "apex:relayer_pool"


@dataclass(frozen=True)
class FeeSchedule:
    fee_bps: int = 4  # 0.04% per fill, per side
    solver_share_bps: int = 7_000  # 70% of fees to the settling solver

    def __post_init__(self):
        if not 0 <= self.fee_bps < BPS:
            raise ValueError("fee_bps must be in [0, 10000)")
        if not 0 <= self.solver_share_bps <= BPS:
            raise ValueError("solver_share_bps must be in [0, 10000]")

    def fee(self, quote_amount: int) -> int:
        """Fee for a fill of ``quote_amount`` (rounded up so dust never escapes the fee)."""
        if self.fee_bps == 0:
            return 0
        return -((-quote_amount * self.fee_bps) // BPS)

    def split(self, total_fee: int) -> Tuple[int, int]:
        """Return ``(solver_share, relayer_share)``; they always sum to ``total_fee``."""
        solver = total_fee * self.solver_share_bps // BPS
        return solver, total_fee - solver


DEFAULT_FEES = FeeSchedule()
