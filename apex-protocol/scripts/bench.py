#!/usr/bin/env python3
"""APEX Protocol - Micro-benchmarks (clearing, replay, receipt check)."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apex_protocol.core.batch.auction import BatchAuctionEngine
from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.state.state_manager import DeterministicStateManager

BASE = ("ETH", "USDC")


def make_book(n, seed_price=2000):
    intents = []
    for i in range(n):
        side = ActionType.BUY if i % 2 == 0 else ActionType.SELL
        price_fp = (seed_price + (i % 20) - 10) * 10**6
        if side == ActionType.BUY:
            amount_in = 1000 * 10**6
            min_out = (amount_in * 10**18) // price_fp
        else:
            amount_in = 10**17
            min_out = (amount_in * price_fp) // 10**18
        intents.append(TradingIntent(
            trader=f"0x{i:040x}", intent_id=i + 1, action=side, asset_pair=BASE,
            amount_in=amount_in, min_amount_out=min_out, deadline=10**9,
            stake_deposit=100, signature="sig", nonce=i + 1,
        ))
    return intents


def timed(label, fn):
    t0 = time.perf_counter()
    out = fn()
    dt = (time.perf_counter() - t0) * 1000
    print(f"{label:<36} {dt:8.2f} ms")
    return out


def main():
    for n in (20, 100, 500):
        intents = make_book(n)
        engine = BatchAuctionEngine(batch_window_ms=200)
        for intent in intents:
            engine.add_intent(intent)
        batch = engine.collect_intents(1000.0)
        result = timed(f"clear {n} intents", lambda: engine.compute_clearing_prices(batch))
        state = DeterministicStateManager(snapshot_interval=100)
        timed(f"apply_state {n}", lambda: state.apply_batch(
            0, result.balance_changes, [e.intent_id for e in result.executions], {},
        ))
        receipt = build_receipt(result, state.state_root)
        intents_by_id = {i.intent_id: i for i in intents}
        timed(f"verify_receipt {n}", lambda: verify_receipt(
            receipt, result, intents_by_id, state.state_root,
        ))
    print("benchmark complete")


if __name__ == "__main__":
    main()
