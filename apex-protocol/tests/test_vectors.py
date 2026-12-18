"""
APEX Protocol - Conformance Vector Tests

Recompute every value in tests/vectors/ from the reference implementation and
assert exact equality.  Any divergence is a breaking protocol change and MUST
be accompanied by a spec version bump and regenerated vectors
(``python scripts/gen_vectors.py``).
"""

import json
import unittest
from pathlib import Path

from apex_protocol.core.batch.auction import BatchAuctionEngine, limit_price_fp
from apex_protocol.core.clearing.proof import build_receipt
from apex_protocol.core.encoding import canonical_bytes
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.receipts import IntentReceipt, build_intent_receipts
from apex_protocol.core.state.state_manager import DeterministicStateManager

VECTORS = Path(__file__).resolve().parent / "vectors"


def load(name):
    return json.loads((VECTORS / name).read_text())


class TestVectorFilesExist(unittest.TestCase):
    def test_vectors_present(self):
        for name in ("intent_vectors.json", "slot_vectors.json",
                     "clearing_vectors.json", "state_vectors.json"):
            self.assertTrue((VECTORS / name).is_file(), f"missing {name}")


class TestIntentVectors(unittest.TestCase):
    def test_intent_vectors(self):
        vectors = load("intent_vectors.json")
        for side, expected in vectors.items():
            intent = TradingIntent.from_dict(expected["intent"])
            self.assertEqual(canonical_bytes(intent.to_dict()).decode(), expected["canonical"])
            self.assertEqual(intent.hash().hex(), expected["hash"])
            self.assertEqual(limit_price_fp(intent), expected["limit_price_fp"])


class TestSlotVectors(unittest.TestCase):
    def test_slot_vectors(self):
        vectors = load("slot_vectors.json")
        ctx = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=100.0)
        self.assertEqual(ctx.slot_id, vectors["slot_id"])
        self.assertEqual(ctx.slot_time, vectors["slot_time"])
        self.assertEqual(ctx.derive_committee_seed(5), vectors["committee_seed_epoch5"])


class TestClearingVectors(unittest.TestCase):
    def test_clearing_and_receipts(self):
        vectors = load("clearing_vectors.json")
        intents = list(load("intent_vectors.json").values())
        engine = BatchAuctionEngine(batch_window_ms=200)
        for item in intents:
            engine.add_intent(TradingIntent.from_dict(item["intent"]))
        batch = engine.collect_intents(1000.0)
        self.assertEqual(batch.hash().hex(), vectors["batch_hash"])
        result = engine.compute_clearing_prices(batch)

        prices = {f"{p[0]}/{p[1]}": v for p, v in result.clearing_prices_fp.items()}
        self.assertEqual(prices, vectors["clearing_prices_fp"])
        self.assertEqual(result.total_base_volume, vectors["total_base_volume"])
        self.assertEqual(result.total_quote_volume, vectors["total_quote_volume"])
        self.assertEqual(result.balance_changes, vectors["balance_changes"])
        for actual, expected in zip(result.executions, vectors["executions"]):
            self.assertEqual(actual.intent_id, expected["intent_id"])
            self.assertEqual(actual.trader, expected["trader"])
            self.assertEqual(actual.action.value, expected["action"])
            self.assertEqual(actual.executed_amount, expected["executed_amount"])
            self.assertEqual(actual.execution_price_fp, expected["execution_price_fp"])
            self.assertEqual(actual.quote_amount, expected["quote_amount"])

        state = DeterministicStateManager(snapshot_interval=100)
        delta = state.apply_batch(0, result.balance_changes, [1, 2], {})
        self.assertEqual(delta.new_state_root.hex(), vectors["state_root"])

        receipt = build_receipt(result, delta.new_state_root, "solver-vector")
        self.assertEqual(receipt.to_dict(), vectors["receipt"])
        self.assertEqual(receipt.digest().hex(), vectors["receipt_digest"])
        self.assertEqual(
            {f"{p[0]}/{p[1]}": v for p, v in receipt.clearing_prices_fp.items()},
            vectors["clearing_prices_fp"],
        )

        receipts = build_intent_receipts(
            result.executions, 0, "solver-vector", delta.new_state_root,
            receipt.clearing_hash,
        )
        for key, expected in vectors["intent_receipts"].items():
            actual = receipts[int(key)]
            self.assertEqual(actual.digest().hex(), expected["digest"])
            restored = IntentReceipt.from_dict(expected["dict"])
            self.assertEqual(restored.digest(), actual.digest())


class TestStateVectors(unittest.TestCase):
    def test_state_and_snapshot_vectors(self):
        vectors = load("state_vectors.json")
        manager = DeterministicStateManager(snapshot_interval=1)
        roots = []
        for i in range(3):
            delta = manager.apply_batch(
                i, {f"0x{i:040x}": {"ETH": 100 * (i + 1)}}, [i], {}
            )
            roots.append(delta.new_state_root.hex())
        self.assertEqual(roots, vectors["roots"])

        expected_snap = vectors["snapshot_1"]
        snap = manager.snapshots[1]
        self.assertEqual(snap.height, expected_snap["height"])
        self.assertEqual(snap.state_root.hex(), expected_snap["state_root"])
        self.assertEqual(snap.compressed_data.hex(), expected_snap["compressed_data"])
        self.assertTrue(manager.reconstruct_state(1))


if __name__ == "__main__":
    unittest.main()
