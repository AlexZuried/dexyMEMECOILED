#!/usr/bin/env python3
"""Generate conformance test vectors for APEX Protocol.

Writes deterministic JSON vectors to tests/vectors/.  Any independent
implementation MUST reproduce these exact bytes/values.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apex_protocol.core.batch.auction import BatchAuctionEngine, limit_price_fp
from apex_protocol.core.clearing.proof import build_receipt
from apex_protocol.core.encoding import canonical_bytes
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.receipts import build_intent_receipts
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.utils.crypto import sign

VECTORS = Path(__file__).resolve().parent.parent / "tests" / "vectors"
VECTORS.mkdir(parents=True, exist_ok=True)

BASE = ("ETH", "USDC")
ONE_ETH = 10**18
TWO_THOUSAND_USDC = 2000 * 10**6
PRICE_1900_FP = 1900 * 10**6


def fixed_intent(action, amount_in, min_out, nonce, intent_id, trader=None):
    trader = trader or ("a" * 64 if action == ActionType.BUY else "b" * 64)
    return TradingIntent(
        trader=trader, intent_id=intent_id, action=action, asset_pair=BASE,
        amount_in=amount_in, min_amount_out=min_out, deadline=10**9,
        stake_deposit=100, signature="", nonce=nonce,
    )


def write(name, payload):
    path = VECTORS / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"wrote {path.relative_to(VECTORS.parent.parent)}")


def main():
    # 1. canonical encoding + intent hashing
    buy = fixed_intent(ActionType.BUY, TWO_THOUSAND_USDC, ONE_ETH, 1, 1, trader="a" * 64)
    sell = fixed_intent(ActionType.SELL, ONE_ETH, PRICE_1900_FP, 2, 2, trader="b" * 64)
    write("intent_vectors.json", {
        "buy": {
            "intent": buy.to_dict(),
            "canonical": canonical_bytes(buy.to_dict()).decode(),
            "hash": buy.hash().hex(),
            "limit_price_fp": limit_price_fp(buy),
        },
        "sell": {
            "intent": sell.to_dict(),
            "canonical": canonical_bytes(sell.to_dict()).decode(),
            "hash": sell.hash().hex(),
            "limit_price_fp": limit_price_fp(sell),
        },
    })

    # 2. slot context vectors
    ctx = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=100.0)
    write("slot_vectors.json", {
        "slot_id": ctx.slot_id,
        "slot_time": ctx.slot_time,
        "committee_seed_epoch5": ctx.derive_committee_seed(5),
    })

    # 3. clearing + state + receipts
    engine = BatchAuctionEngine(batch_window_ms=200)
    engine.add_intent(buy)
    engine.add_intent(sell)
    batch = engine.collect_intents(1000.0)
    result = engine.compute_clearing_prices(batch)
    state = DeterministicStateManager(snapshot_interval=100)
    delta = state.apply_batch(0, result.balance_changes, [1, 2], {})
    receipt = build_receipt(result, delta.new_state_root, "solver-vector")
    intent_receipts = build_intent_receipts(
        result.executions, 0, "solver-vector", delta.new_state_root,
        receipt.clearing_hash,
    )
    write("clearing_vectors.json", {
        "batch_hash": batch.hash().hex(),
        "clearing_prices_fp": {f"{p[0]}/{p[1]}": v
                               for p, v in result.clearing_prices_fp.items()},
        "executions": [
            {
                "intent_id": e.intent_id,
                "trader": e.trader,
                "action": e.action.value,
                "executed_amount": e.executed_amount,
                "execution_price_fp": e.execution_price_fp,
                "quote_amount": e.quote_amount,
            }
            for e in result.executions
        ],
        "total_base_volume": result.total_base_volume,
        "total_quote_volume": result.total_quote_volume,
        "state_delta_sha256": receipt.clearing_hash.hex(),
        "balance_changes": result.balance_changes,
        "state_root": delta.new_state_root.hex(),
        "receipt": receipt.to_dict(),
        "receipt_digest": receipt.digest().hex(),
        "intent_receipts": {
            str(k): {"digest": v.digest().hex(), "dict": v.to_dict()}
            for k, v in sorted(intent_receipts.items())
        },
    })

    # 4. snapshot + replay vectors
    s = DeterministicStateManager(snapshot_interval=1)
    roots = []
    for i in range(3):
        d = s.apply_batch(i, {f"0x{i:040x}": {"ETH": 100 * (i + 1)}}, [i], {})
        roots.append(d.new_state_root.hex())
    snap = s.snapshots[1]
    write("state_vectors.json", {
        "roots": roots,
        "snapshot_1": {
            "height": snap.height,
            "state_root": snap.state_root.hex(),
            "compressed_data": snap.compressed_data.hex(),
        },
    })


if __name__ == "__main__":
    main()
