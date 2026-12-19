#!/usr/bin/env python3
"""Generate cross-implementation conformance vectors for the Rust crate.

Writes ``apex-protocol-rust/vectors/conformance.json``.  The Rust
implementation (``apex-protocol-rust``) is a second, zero-dependency,
memory-safe implementation of the reference; these vectors pin it to the
Python reference byte-for-byte:

* canonical JSON encoding of an intent, its domain-tagged hash, its limit price;
* slot id and committee seed from an L1 anchor;
* a multi-intent clearing (partial fills, largest-remainder quote split,
  state delta hash, balance changes, unmatched intents);
* the state root, the state Merkle root, a Merkle inclusion proof, the state
  claim and the exit witness;
* netting obligations and the netting claim;
* the clearing certificate (price seals, certificate Merkle root, certificate root);
* the full batch attestation (claim chain, chain head, attestation root).

Run from ``apex-protocol``:
    python scripts/gen_rust_vectors.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apex_protocol.core.batch.auction import BatchAuctionEngine, limit_price_fp
from apex_protocol.core.crypto.attest import build_attestation
from apex_protocol.core.crypto.certificate import build_certificate, verify_certificate
from apex_protocol.core.crypto.claims import (
    Claim,
    ClearingClaim,
    NettingClaim,
    ReceiptClaim,
    SlotClaim,
    StateClaim,
)
from apex_protocol.core.encoding import canonical_bytes
from apex_protocol.core.intent.intent import ActionType, TradingIntent
from apex_protocol.core.matching.netting import netting_claim
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.state.state_manager import (
    DeterministicStateManager,
    build_state_tree,
    export_exit_witness,
    verify_exit_witness,
)

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "apex-protocol-rust" / "vectors" / "conformance.json"

BASE = ("ETH", "USDC")
ONE_ETH = 10**18
USDC = 10**6


# Deterministic stand-in for a trader signature.  These vectors exercise the
# *structural* claim checks; real Ed25519 signature verification is covered by
# the Python suite (tests/test_crypto_binding.py).  The Rust crate carries the
# signature bytes unverified (Ed25519 is the one deferred primitive there).
PLACEHOLDER_SIG = "ab" * 64


def intent(trader, action, amount_in, min_out, nonce, intent_id=None,
           signature=PLACEHOLDER_SIG):
    return TradingIntent(
        trader=trader, intent_id=intent_id or nonce, action=action,
        asset_pair=BASE, amount_in=amount_in, min_amount_out=min_out,
        deadline=10**9, stake_deposit=100, signature=signature,
        nonce=nonce, priority=False,
    )


def pair_map(prices):
    return {f"{p[0]}/{p[1]}": v for p, v in sorted(prices.items())}


def hexs(b):
    return b.hex() if b else ""


def main():
    # ---- 1. intent vectors -------------------------------------------------
    buy = intent("a" * 64, ActionType.BUY, 2000 * USDC, ONE_ETH, 1)
    sell = intent("b" * 64, ActionType.SELL, ONE_ETH, 1900 * USDC, 2)

    # ---- 2. slot vectors ---------------------------------------------------
    slot = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=100.0)
    slot_claim = slot.claim()
    assert slot_claim.verify()[0]

    # ---- 3. a realistic multi-intent clearing ------------------------------
    # Two buys, three sells: one buy is partly filled (largest-remainder split),
    # one sell is unmatched, and the state ends with several balances.
    b1 = intent("a" * 64, ActionType.BUY, 2000 * USDC, ONE_ETH, 1)
    b2 = intent("c" * 64, ActionType.BUY, 1500 * USDC, 700 * 10**15, 2)
    s1 = intent("b" * 64, ActionType.SELL, ONE_ETH, 1900 * USDC, 3)
    s2 = intent("d" * 64, ActionType.SELL, 6 * 10**17, 1100 * USDC, 4)
    s3 = intent("e" * 64, ActionType.SELL, 5 * 10**17, 1200 * USDC, 5)  # too expensive

    engine = BatchAuctionEngine(batch_window_ms=200)
    for i in (b1, b2, s1, s2, s3):
        engine.add_intent(i)
    batch = engine.collect_intents(slot.slot_time)
    result = engine.compute_clearing_prices(batch)

    sm = DeterministicStateManager(snapshot_interval=100)
    delta = sm.apply_batch(0, result.balance_changes, [1, 2, 3, 4, 5], {})

    tree = build_state_tree(sm)
    proof_key = None
    for k in tree._keys:
        if k.startswith("balance:"):
            proof_key = k
            break
    proof = tree.proof(proof_key) if proof_key else b""

    witness = export_exit_witness(sm, "a" * 64, "ETH")
    assert verify_exit_witness(witness, tree.root)

    # ---- 4. netting + certificate + attestation ----------------------------
    net = netting_claim(result.executions, 0)
    cert = build_certificate(result, batch.intent_root(), sm.state_root,
                             net.obligation_root)
    ok, reason = verify_certificate(cert, batch.intent_root(), sm.state_root)
    assert ok, reason
    att = build_attestation(slot, batch.intents, result, state_claim=sm.last_state_claim,
                            certificate=cert, netting_claim=net)
    ok, reason = att.verify()
    assert ok, reason

    payload = {
        "encoding": {"price_scale": 10**18},
        "intent": {
            "buy": {
                "dict": buy.to_dict(),
                "canonical": canonical_bytes(buy.to_dict()).decode(),
                "hash": buy.hash().hex(),
                "limit_price_fp": limit_price_fp(buy),
            },
            "sell": {
                "dict": sell.to_dict(),
                "canonical": canonical_bytes(sell.to_dict()).decode(),
                "hash": sell.hash().hex(),
                "limit_price_fp": limit_price_fp(sell),
            },
        },
        "slot": {
            "l1_height": slot.l1_height,
            "l1_hash": slot.l1_hash,
            "l1_timestamp_ms": round(slot.l1_timestamp * 1000),
            "window_ms": slot.window_ms,
            "slot_id": slot.slot_id,
            "committee_seed_epoch5": slot.derive_committee_seed(5),
            "committee_seed_epoch1": slot.derive_committee_seed(1),
            "claim_kind": slot_claim.kind,
            "claim_batch_id": slot_claim.batch_id,
            "claim_root": slot_claim.claim_root.hex(),
            "claim_payload": slot_claim.signing_payload().decode(),
        },
        "clearing": {
            "batch_id": batch.batch_id,
            "collect_time_ms": round(slot.slot_time * 1000),
            "creation_time_ms": round(batch.creation_time * 1000),
            "intent_hashes": [i.hash().hex() for i in batch.intents],
            "intent_root": batch.intent_root().hex(),
            "batch_hash": batch.hash().hex(),
            "draw_beacon": batch.draw_beacon().hex(),
            "clearing_prices_fp": pair_map(result.clearing_prices_fp),
            "executions": [
                {
                    "intent_id": e.intent_id,
                    "trader": e.trader,
                    "asset_pair": list(e.asset_pair),
                    "action": e.action.value,
                    "executed_amount": e.executed_amount,
                    "execution_price_fp": e.execution_price_fp,
                    "quote_amount": e.quote_amount,
                    "route": e.route,
                }
                for e in result.executions
            ],
            "intents": [i.to_dict() for i in batch.intents],
            "unmatched_intents": sorted(result.unmatched_intents),
            "total_base_volume": result.total_base_volume,
            "total_quote_volume": result.total_quote_volume,
            "state_delta_sha256": __import__("hashlib").sha256(result.state_delta).hexdigest(),
            "state_delta_canonical": result.state_delta.decode(),
            "balance_changes": {
                addr: dict(sorted(assets.items()))
                for addr, assets in sorted(result.balance_changes.items())
            },
        },
        "state": {
            "batch_id": sm.current_batch_id,
            "state_root": sm.state_root.hex(),
            "merkle_root": tree.root.hex(),
            "merkle_keys": list(tree._keys),
            "proof_key": proof_key,
            "proof_hex": proof.hex(),
            "exit_witness": {
                "address": witness["address"],
                "asset": witness["asset"],
                "key": witness["key"],
                "value": witness["value"],
                "proof": witness["proof"],
                "root": witness["root"],
                "batch_id": witness["batch_id"],
            },
            "state_claim": {
                "previous_root": hexs(sm.last_state_claim.previous_root),
                "new_root": sm.last_state_claim.new_root.hex(),
                "delta_hash": sm.last_state_claim.delta_hash.hex(),
                "merkle_root": sm.last_state_claim.merkle_root.hex(),
                "claim_root": sm.last_state_claim.claim_root.hex(),
            },
            "delta_canonical": delta.serialize().decode(),
        },
        "netting": {
            "obligation_root": net.obligation_root.hex(),
            "netting_ratio_bps": net.netting_ratio_bps,
            "residual_count": net.residual_count,
            "gross_volume": net.gross_volume,
            "claim_root": net.claim_root.hex(),
        },
        "certificate": {
            "seals": [s.to_dict() for s in cert.price_seals.values()],
            "opened_prices": pair_map(cert.opened_prices),
            "intent_root": cert.intent_root.hex(),
            "claim_root": cert.claim_root.hex(),
            "state_root": cert.state_root.hex(),
            "netting_root": cert.netting_root.hex(),
            "merkle_root": cert.merkle_root.hex(),
            "certificate_root": cert.certificate_root().hex(),
            "total_base_volume": cert.total_base_volume,
            "total_quote_volume": cert.total_quote_volume,
        },
        "attestation": {
            "batch_id": att.batch_id,
            "kinds": att.claim_kinds(),
            "claim_roots": [c.claim_root.hex() for c in att.claims],
            "chain_head": att.chain_head.hex(),
            "attest_root": att.attest_root.hex(),
            "claims": [
                {"kind": c.kind, "batch_id": c.batch_id,
                 "payload": c.signing_payload().decode(),
                 "claim_root": c.claim_root.hex()}
                for c in att.claims
            ],
        },
    }

    # ---- 5. envelope vectors (seal / open round trip + byte checks) --------
    from apex_protocol.network.encryption.threshold import seal_intent as seal_envelope, open_intent as open_envelope
    slot_secret = bytes(range(32))
    nonce = bytes([7] * 16)
    plaintext = b"apex-envelope-conformance"
    sealed = seal_envelope(plaintext, 42, slot_secret, nonce)
    assert open_envelope(sealed, 42, slot_secret) == plaintext
    payload["envelope"] = {
        "slot_id": 42,
        "slot_secret": slot_secret.hex(),
        "nonce": nonce.hex(),
        "plaintext": plaintext.hex(),
        "commitment": sealed.commitment.hex(),
        "ciphertext": sealed.ciphertext.hex(),
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}")
    print(f"  clearing price: {payload['clearing']['clearing_prices_fp']}")
    print(f"  executions: {len(payload['clearing']['executions'])} "
          f"unmatched: {payload['clearing']['unmatched_intents']}")
    print(f"  attestation: {' -> '.join(att.claim_kinds())}")
    print(f"  attest_root: {att.attest_root.hex()[:24]}...")


if __name__ == "__main__":
    main()
