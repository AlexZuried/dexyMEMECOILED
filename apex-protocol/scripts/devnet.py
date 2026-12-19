#!/usr/bin/env python3
"""APEX Protocol - Single-batch local devnet demo.

Runs the full pipeline without any network:

  L1 slot -> encrypted intent envelopes -> threshold committee -> VCG auction
  -> deterministic clearing -> state delta -> clearing/intent receipts -> verify

    python scripts/devnet.py
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apex_protocol.client.sdk import IntentBuilder
from apex_protocol.core.batch.auction import BatchAuctionEngine
from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
from apex_protocol.core.intent.envelope import open_trading_intent, seal_trading_intent
from apex_protocol.core.intent.intent import ActionType
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.receipts import build_intent_receipts, verify_intent_receipt
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.network.encryption.threshold import deal_slot_secret
from apex_protocol.solver.competition.vcg import VCGCommitment, VCGAuction
from apex_protocol.utils.crypto import generate_keypair, sign

BASE = ("ETH", "USDC")
ONE_ETH = 10**18


def main():
    print("== 1. L1-anchored slot ==")
    ctx = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=1000.0)
    committee, members, slot_secret = deal_slot_secret(ctx.slot_id)
    print(f"slot_id={ctx.slot_id} slot_time={ctx.slot_time} "
          f"committee={len(members)} threshold={committee.threshold}")

    print("\n== 2. Trader intents sealed for the slot ==")
    buyer_key, buyer = generate_keypair()
    seller_key, seller = generate_keypair()
    builder = IntentBuilder(buyer_key)
    buy = builder.buy(BASE, 2000 * 10**6, ONE_ETH, deadline=10**9, nonce=1)
    sell = IntentBuilder(seller_key).sell(
        BASE, ONE_ETH, 1900 * 10**6, deadline=10**9, nonce=2
    )
    envelopes = [
        seal_trading_intent(buy, ctx.slot_id, slot_secret, nonce=b"buy-nonce-000001"),
        seal_trading_intent(sell, ctx.slot_id, slot_secret, nonce=b"sell-nonce-00001"),
    ]
    for env in envelopes:
        print(f"envelope trader={env.trader[:12]}... commitment={env.commitment().hex()[:16]}... "
              f"ciphertext={env.envelope.ciphertext[:8].hex()}...")

    print("\n== 3. Solvers bid on ciphertext (VCG) ==")
    auction = VCGAuction(batch_id=0, min_solvers=2)
    solvers = []
    for i, net_surplus in enumerate((90, 85)):
        key, address = generate_keypair()
        fee = 10 if i == 0 else 15
        bid = VCGCommitment(
            solver=address, batch_id=0, claimed_surplus_fp=100,
            fee_fp=fee, bond=10000, signature="",
        )
        import dataclasses
        bid = dataclasses.replace(bid, signature=sign(key, bid.signing_payload()))
        err = auction.submit(bid)
        assert err is None, err
        solvers.append((key, address))
    outcome = auction.clear()
    winner_address = outcome.winner.solver
    print(f"winner={winner_address[:12]}... payment={outcome.clearing_net_surplus_fp} "
          f"winner_profit={outcome.winner_profit_fp}")

    print("\n== 4. Slot closes: committee releases shares, intents open ==")
    committee.release_all()
    opened = []
    for env in envelopes:
        plaintext = committee.decrypt(env.envelope)
        opened.append(open_trading_intent(env, ctx.slot_id, slot_secret))
        print(f"opened intent {plaintext[:48]!r}...")

    print("\n== 5. Deterministic clearing ==")
    engine = BatchAuctionEngine(batch_window_ms=200)
    for intent in opened:
        engine.add_intent(intent)
    batch = engine.collect_intents(ctx.slot_time)
    result = engine.compute_clearing_prices(batch)
    print(f"clearing_prices_fp={result.clearing_prices_fp}")
    print(f"base_volume={result.total_base_volume} quote_volume={result.total_quote_volume} "
          f"executions={len(result.executions)}")

    print("\n== 6. State delta and receipts ==")
    state = DeterministicStateManager(snapshot_interval=100)
    delta = state.apply_batch(
        0, result.balance_changes, [e.intent_id for e in result.executions], {},
    )
    receipt = build_receipt(result, state.state_root, winner_address)
    receipts = build_intent_receipts(
        result.executions, 0, winner_address, state.state_root, receipt.clearing_hash,
    )
    print(f"state_root={state.state_root.hex()[:16]}... receipt_digest={receipt.digest().hex()[:16]}...")

    print("\n== 7. Anyone can verify ==")
    intents_by_id = {i.intent_id: i for i in opened}
    verification = verify_receipt(receipt, result, intents_by_id,
                                  expected_state_root=state.state_root)
    assert verification.valid, verification.errors
    for r in receipts.values():
        assert verify_intent_receipt(r, receipt, result)
    print(f"clearing receipt valid={verification.valid}; "
          f"{len(receipts)} intent receipts verified offline")

    print("\n== 8. The whole batch is one chain of proofs ==")
    from apex_protocol.core.crypto.attest import build_attestation
    from apex_protocol.core.crypto.certificate import (
        build_certificate, verify_clearing_certificate,
    )
    from apex_protocol.core.matching.netting import netting_claim
    net_claim = netting_claim(result.executions, 0)
    cert = build_certificate(result, batch.intent_root(), state.state_root,
                             net_claim.obligation_root, solver=winner_address)
    assert verify_clearing_certificate(cert, result, batch, state.state_root)[0]
    attestation = build_attestation(
        ctx, batch.intents, result, state_claim=state.last_state_claim,
        certificate=cert, netting_claim=net_claim,
    )
    ok, reason = attestation.verify()
    assert ok, reason
    print("claim chain:", " -> ".join(attestation.claim_kinds()))
    print(f"attest_root={attestation.attest_root.hex()[:16]}... "
          f"claims={len(attestation.claims)}")
    print("clearing price seal opens:",
          cert.price_seals[next(iter(cert.price_seals))].opens_for(
              cert.opened_prices[next(iter(cert.opened_prices))]))


if __name__ == "__main__":
    main()
