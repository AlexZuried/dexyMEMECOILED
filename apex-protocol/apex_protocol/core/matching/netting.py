"""
APEX Protocol - Netting-First Liquidity Model

The default execution model is an N-party netting graph, not pool liquidity:
all crossing intents in a batch are matched against each other, and only the
residual (if any) is routed externally.  There are no LP tokens, no
impermanent loss, and no pool TVL requirement.

``netting_graph`` returns, for each asset, the net balance delta per
participant produced by a set of executions.  The invariant is simple and
tested: every asset sums to zero across all participants (value cannot be
created or destroyed).  A pair whose net delta is non-zero means external
liquidity is required for that residual.
"""

from collections import defaultdict
from typing import Dict, List

from ..batch.auction import Execution
from ..intent.intent import ActionType


def netting_graph(executions: List[Execution]) -> Dict[str, Dict[str, int]]:
    """Return per-address per-asset net deltas for a list of executions.

    Output shape: ``{address: {asset: signed_net_delta}}``.
    Zero-valued entries are omitted.
    """
    net: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for ex in executions:
        base, quote = ex.asset_pair
        if ex.action == ActionType.BUY:
            net[ex.trader][base] += ex.executed_amount
            net[ex.trader][quote] -= ex.quote_amount
        else:
            net[ex.trader][base] -= ex.executed_amount
            net[ex.trader][quote] += ex.quote_amount
    return {
        addr: {asset: delta for asset, delta in assets.items() if delta != 0}
        for addr, assets in net.items()
        if any(delta != 0 for delta in assets.values())
    }


def residual_exposure(netting: Dict[str, Dict[str, int]]) -> Dict[str, int]:
    """Per-asset net imbalance across all participants.

    For a closed internal clearing this is all zeros (fully netted).  Any
    non-zero asset is the external-routing requirement.
    """
    totals: Dict[str, int] = defaultdict(int)
    for assets in netting.values():
        for asset, delta in assets.items():
            totals[asset] += delta
    return {asset: total for asset, total in totals.items() if total != 0}


def settlement_obligations(executions: List[Execution]) -> Dict[str, Dict[str, int]]:
    """Net settlement obligations per participant (what actually moves on-chain).

    Unlike raw balance changes, obligations are netted across all pairs: a
    participant who is long ETH in one pair and short ETH in another owes only
    the difference.  This is the clearinghouse efficiency claim made concrete:
    gross traded notional can be many times the settlement volume.
    """
    return netting_graph(executions)


def gross_volume(executions: List[Execution]) -> int:
    """Total base volume traded across all executions (single-counted by side)."""
    buys = sum(ex.executed_amount for ex in executions
               if ex.action == ActionType.BUY)
    sells = sum(ex.executed_amount for ex in executions
                if ex.action != ActionType.BUY)
    return max(buys, sells)


def netting_ratio(executions: List[Execution], external_volume: int = 0) -> float:
    """Fraction of total traded base volume that cleared internally.

    ``1.0`` means no external leg was needed; if an execution list carries only
    internal fills and ``external_volume`` is supplied, the ratio is
    ``internal / (internal + external)``.  ``0.0`` when nothing traded.
    """
    # Base volume is single-counted: sum the BUY side (equal to the SELL side
    # in a conserved clearing); fall back to the sell side if no buys present.
    buys = sum(ex.executed_amount for ex in executions
               if ex.action == ActionType.BUY)
    sells = sum(ex.executed_amount for ex in executions
                if ex.action != ActionType.BUY)
    internal = buys if buys > 0 else sells
    total = internal + max(0, external_volume)
    return (internal / total) if total > 0 else 0.0


def netting_claim(executions: List[Execution], batch_id: int = -1):
    """``NettingClaim``: the obligation root + residual, sealed.

    The obligation root is a Merkle root over ``netting_graph(executions)``;
    anyone holding one participant's obligations can prove them against it.
    """
    from ..crypto.commit import MerkleTree
    from ..crypto.claims import NettingClaim
    graph = netting_graph(executions)
    tree = MerkleTree(graph, leaf_tag="APEX-NET-LEAF:", node_tag="APEX-NET-NODE:")
    residual = residual_exposure(graph)
    return NettingClaim(
        batch_id=batch_id,
        obligation_root=tree.root,
        netting_ratio_bps=int(round(netting_ratio(executions) * 10_000)),
        residual_count=len(residual),
        gross_volume=gross_volume(executions),
    )
