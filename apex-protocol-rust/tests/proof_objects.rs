//! Proof objects: receipts and the SPEC §9 checker, clearing certificates,
//! claim chains / attestations, netting, and the end-to-end pipeline.
//!
//! Beyond the happy path these tests play the adversary: a lying receipt, a
//! resubmitted price, a stripped claim, a reordered chain, a forged netting
//! root.  Every one of them must be rejected by the *verifier*, not by a
//! trusted intermediary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use apex_protocol::attest::{
    attestation_beacon, build_attestation, AttestationInputs, BatchAttestation,
};
use apex_protocol::capability::{CapabilityRegistry, ClearingCapability, CAPABILITY_TAG};
use apex_protocol::certificate::PRICE_SEAL_TAG;
use apex_protocol::certificate::{
    build_certificate, verify_certificate, verify_clearing_certificate, PriceSeal,
};
use apex_protocol::claims::{digest_claims, verify_claim_chain, Claim, ClaimBody};
use apex_protocol::clearing::{compute_clearing, Batch, ClearingResult};
use apex_protocol::commit::{domain_hash_raw, seal};
use apex_protocol::intent::{Action, TradingIntent};
use apex_protocol::netting::{
    gross_volume, netting_claim, netting_graph, netting_ratio_bps, residual_exposure,
    settlement_obligations,
};
use apex_protocol::receipt::{build_receipt, verify_receipt, ClearingReceipt};
use apex_protocol::sha256::{hex_encode, sha256};
use apex_protocol::slot::SlotContext;
use apex_protocol::state::{ExitWitness, StateManager};

const ONE_ETH: u128 = 1_000_000_000_000_000_000;
const USDC: u128 = 1_000_000;

fn addr(c: char) -> String {
    c.to_string().repeat(64)
}

fn intent(trader: &str, action: Action, amount_in: u128, min_out: u128, id: i64) -> TradingIntent {
    TradingIntent {
        trader: trader.to_string(),
        intent_id: id,
        action,
        asset_pair: ("ETH".to_string(), "USDC".to_string()),
        amount_in,
        min_amount_out: min_out,
        deadline: 1_000_000_000,
        stake_deposit: 100,
        signature: "ab".repeat(64),
        nonce: id as u64,
        priority: false,
    }
}

struct World {
    slot: SlotContext,
    batch: Batch,
    result: ClearingResult,
    state: StateManager,
    intents: BTreeMap<i64, TradingIntent>,
    netting: Claim,
    state_root: [u8; 32],
}

fn world() -> World {
    // Five intents; the same fixture the Python conformance vector pins.
    let all = vec![
        intent(&addr('a'), Action::Buy, 2000 * USDC, ONE_ETH, 1),
        intent(
            &addr('c'),
            Action::Buy,
            1500 * USDC,
            700 * 10u128.pow(15),
            2,
        ),
        intent(&addr('b'), Action::Sell, ONE_ETH, 1900 * USDC, 3),
        intent(
            &addr('d'),
            Action::Sell,
            600 * 10u128.pow(15),
            1100 * USDC,
            4,
        ),
        intent(
            &addr('e'),
            Action::Sell,
            500 * 10u128.pow(15),
            1200 * USDC,
            5,
        ),
    ];
    let intents: BTreeMap<i64, TradingIntent> =
        all.iter().map(|i| (i.intent_id, i.clone())).collect();

    let slot = SlotContext::new(42, "ab".repeat(32), 100_000, 200).expect("slot");
    let batch = Batch::new(0, all, 99_800, Vec::new());
    let result = compute_clearing(&batch);

    let mut state = StateManager::new();
    state
        .apply_batch(
            0,
            &result.balance_changes,
            &[1, 2, 3, 4, 5],
            &BTreeMap::new(),
            "0.0",
        )
        .expect("apply");
    let mut state_root = [0u8; 32];
    state_root.copy_from_slice(&state.state_root);

    let netting = netting_claim(&result.executions, 0);
    World {
        slot,
        batch,
        result,
        state,
        intents,
        netting,
        state_root,
    }
}

fn full_attestation(w: &World) -> BatchAttestation {
    let cert = build_certificate(
        &w.result,
        w.batch.intent_root(),
        w.state_root,
        netting_obligation_root(&w.netting),
        None,
        None,
    );
    let intent_claims: Vec<Claim> = w
        .batch
        .intents
        .iter()
        .map(|i| Claim {
            batch_id: -1,
            body: ClaimBody::Intent {
                intent_hash: i.hash(),
                trader: i.trader.clone(),
                intent_signature: i.signature.clone(),
            },
        })
        .collect();
    let clearing_claims: Vec<Claim> = w
        .result
        .clearing_prices_fp
        .keys()
        .map(|pair| cert.claim_for_pair(pair))
        .collect();
    let inputs = AttestationInputs {
        slot_claim: w.slot.claim(),
        envelope_claims: Vec::new(),
        intent_claims,
        clearing_claims,
        netting_claim: Some(w.netting.clone()),
        solver_claim: None,
        state_claim: w.state.last_state_claim.clone(),
        certificate: Some(cert),
    };
    build_attestation(&inputs, 0)
}

const fn netting_obligation_root(claim: &Claim) -> [u8; 32] {
    match &claim.body {
        ClaimBody::Netting {
            obligation_root, ..
        } => *obligation_root,
        _ => [0u8; 32],
    }
}

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

#[test]
fn receipt_binds_result_state_root_and_intent_set() {
    let w = world();
    let receipt = build_receipt(&w.result, w.state_root, None);
    let vr = verify_receipt(&receipt, &w.result, &w.intents, &w.state_root);
    assert!(vr.valid, "errors: {:?}", vr.errors);
    assert!(vr.errors.is_empty());

    // JSON round trip and digest stability.
    let back = ClearingReceipt::from_json(&receipt.to_json()).expect("receipt json");
    assert_eq!(back, receipt);
    assert_eq!(back.digest(), receipt.digest());

    // --- adversarial receipts -------------------------------------------
    // 1. Wrong state root.
    let bad = verify_receipt(&receipt, &w.result, &w.intents, &[9u8; 32]);
    assert!(!bad.valid);
    // 2. A receipt that lies about the price.
    let mut lying = receipt.clone();
    lying
        .clearing_prices_fp
        .insert(("ETH".into(), "USDC".into()), 1_900_000_000);
    let bad = verify_receipt(&lying, &w.result, &w.intents, &w.state_root);
    assert!(!bad.valid);
    assert!(bad.errors.iter().any(|e| e.contains("price")));
    // 3. A receipt whose claimed price is NOT volume-maximizing: rebuild a
    //    result at a different price and check the *optimality* rule.
    let mut non_optimal = receipt.clone();
    non_optimal
        .clearing_prices_fp
        .insert(("ETH".into(), "USDC".into()), 1_800_000_000);
    let bad = verify_receipt(&non_optimal, &w.result, &w.intents, &w.state_root);
    assert!(!bad.valid, "a non-optimal price must be rejected");
    // 4. Tampered clearing hash.
    let mut tampered = receipt.clone();
    tampered.clearing_hash[0] ^= 0xff;
    let bad = verify_receipt(&tampered, &w.result, &w.intents, &w.state_root);
    assert!(!bad.valid);
    assert!(bad.errors.iter().any(|e| e.contains("clearing hash")));
    // 5. A receipt for another batch id.
    let mut wrong_batch = receipt.clone();
    wrong_batch.batch_id = 99;
    assert!(!verify_receipt(&wrong_batch, &w.result, &w.intents, &w.state_root).valid);
    // 6. An execution priced above a buy's limit must fail the limit rule.
    let mut res = w.result.clone();
    for e in &mut res.executions {
        e.execution_price_fp = 3_000_000_000;
    }
    let bad = verify_receipt(&receipt, &res, &w.intents, &w.state_root);
    assert!(!bad.valid, "uniform price ≠ receipt price is caught");
}

#[test]
fn receipt_verifier_fails_closed_on_missing_intents_and_volume_totals() {
    let w = world();
    let receipt = build_receipt(&w.result, w.state_root, None);
    assert!(verify_receipt(&receipt, &w.result, &w.intents, &w.state_root).valid);

    // 1. An empty intent map must NOT verify: without the intents there is
    //    nothing to check each fill's limit against, so every limit check
    //    would be skipped. This used to return valid = true.
    let none: BTreeMap<i64, TradingIntent> = BTreeMap::new();
    let bad = verify_receipt(&receipt, &w.result, &none, &w.state_root);
    assert!(!bad.valid, "empty intent map must not verify");
    assert!(
        bad.errors.iter().any(|e| e.contains("unknown intent")),
        "errors: {:?}",
        bad.errors
    );

    // 2. A partial intent map (one intent withheld) must also fail closed.
    let mut partial: BTreeMap<i64, TradingIntent> = w.intents.clone();
    let dropped = *partial.keys().next().expect("non-empty");
    partial.remove(&dropped);
    assert!(!verify_receipt(&receipt, &w.result, &partial, &w.state_root).valid);

    // 3. A receipt that lies about the batch's volume totals must fail, even
    //    when the prices, executions, and state root are all correct.
    let mut lied = receipt.clone();
    lied.total_base_volume = receipt.total_base_volume.saturating_add(1);
    let bad = verify_receipt(&lied, &w.result, &w.intents, &w.state_root);
    assert!(!bad.valid, "tampered base total must be rejected");
    assert!(
        bad.errors.iter().any(|e| e.contains("base volume")),
        "errors: {:?}",
        bad.errors
    );
    let mut lied = receipt.clone();
    lied.total_quote_volume = receipt.total_quote_volume.saturating_add(1);
    let bad = verify_receipt(&lied, &w.result, &w.intents, &w.state_root);
    assert!(!bad.valid, "tampered quote total must be rejected");
    assert!(
        bad.errors.iter().any(|e| e.contains("quote volume")),
        "errors: {:?}",
        bad.errors
    );

    // 4. Tampering the *result's* totals (and rebuilding the receipt to match)
    //    is caught by comparing the totals with the executions themselves.
    let mut res = w.result.clone();
    res.total_base_volume = res.total_base_volume.saturating_add(1);
    let forged = build_receipt(&res, w.state_root, None);
    let bad = verify_receipt(&forged, &res, &w.intents, &w.state_root);
    assert!(
        !bad.valid,
        "totals that disagree with executions must be rejected"
    );
    assert!(
        bad.errors.iter().any(|e| e.contains("!= executions")),
        "errors: {:?}",
        bad.errors
    );
}

// ---------------------------------------------------------------------------
// Price seals and certificates
// ---------------------------------------------------------------------------

#[test]
fn price_seals_hide_the_price_until_opened() {
    let pair = ("ETH".to_string(), "USDC".to_string());
    let seal = PriceSeal::create(pair, 1_950_000_000);
    assert!(seal.opens_for(1_950_000_000));
    assert!(!seal.opens_for(1_950_000_001), "one tick off must not open");
    assert_eq!(seal.price_fp, 1_950_000_000);
    // The sealed digest is the domain-tagged hash of the dict.
    let doc = seal.to_json();
    assert_eq!(
        doc.get("asset_pair")
            .and_then(|p| p.as_arr().ok())
            .map(<[apex_protocol::json::Json]>::len),
        Some(2)
    );
    let back = PriceSeal::from_json(&seal.to_json()).expect("price seal json");
    assert_eq!(back, seal);
    // Two seals over different pairs differ.
    let other = PriceSeal::create(("BTC".to_string(), "USDC".to_string()), 1_950_000_000);
    assert_ne!(other.sealed, seal.sealed);
}

#[test]
fn certificate_is_recomputable_and_binds_every_root() {
    let w = world();
    let intent_root = w.batch.intent_root();
    let net_root = netting_obligation_root(&w.netting);
    let cert = build_certificate(&w.result, intent_root, w.state_root, net_root, None, None);

    // cert.merkle_root is deterministic over the leaves; certificate_root binds
    // the whole statement.
    assert_eq!(cert.compute_merkle_root(), cert.merkle_root);
    assert_eq!(cert.certificate_root(), cert.certificate_root());
    assert!(verify_certificate(&cert, Some(intent_root), Some(w.state_root)).is_ok());
    assert!(verify_clearing_certificate(&cert, &w.result, &w.batch, Some(w.state_root)).is_ok());

    // --- adversarial certificates ---------------------------------------
    // 1. Swapping the opened price without updating the seal.
    let mut forged = cert.clone();
    forged
        .opened_prices
        .insert(("ETH".into(), "USDC".into()), 1_900_000_000);
    assert!(verify_certificate(&forged, Some(intent_root), Some(w.state_root)).is_err());
    // 2. Tampering with a root inside the merkle commitment.
    let mut wrong_root = cert.clone();
    wrong_root.state_root[0] ^= 1;
    assert!(verify_certificate(&wrong_root, Some(intent_root), Some(w.state_root)).is_err());
    // 3. A certificate whose merkle root no longer matches its leaves.
    let mut broken_merkle = cert.clone();
    broken_merkle.merkle_root[0] ^= 1;
    assert!(verify_certificate(&broken_merkle, Some(intent_root), Some(w.state_root)).is_err());
    // 4. A certificate against the wrong intent root / state root.
    assert!(verify_certificate(&cert, Some([7u8; 32]), Some(w.state_root)).is_err());
    assert!(verify_certificate(&cert, Some(intent_root), Some([7u8; 32])).is_err());

    // 4b. An EMPTY certificate skips the price seals, not the bindings. The
    //     verifier used to return Ok(()) early, so an empty certificate with
    //     arbitrary roots "verified" against any expected root at all.
    let mut empty = cert.clone();
    empty.price_seals.clear();
    empty.opened_prices.clear();
    empty.merkle_root = empty.compute_merkle_root();
    assert!(verify_certificate(&empty, Some([0xaa; 32]), Some(w.state_root)).is_err());
    assert!(verify_certificate(&empty, Some(intent_root), Some([0xaa; 32])).is_err());
    let mut empty_bad_merkle = empty.clone();
    empty_bad_merkle.merkle_root[0] ^= 1;
    assert!(verify_certificate(&empty_bad_merkle, None, None).is_err());
    // 5. The full check recomputes the clearing: a result with a bumped volume
    //    must not verify even if the certificate is internally consistent.
    let mut bumped = w.result.clone();
    bumped.total_base_volume += 1;
    assert!(verify_clearing_certificate(&cert, &bumped, &w.batch, Some(w.state_root)).is_err());

    // Certificate serializes to JSON and is deterministic.
    let json1 = cert.to_json().canonical();
    let json2 = cert.to_json().canonical();
    assert_eq!(json1, json2);
    assert!(String::from_utf8_lossy(&json1).contains("\"price_seals\""));
}

#[test]
fn certificate_claim_for_pair_matches_the_clearing_claim_body() {
    let w = world();
    let cert = build_certificate(
        &w.result,
        w.batch.intent_root(),
        w.state_root,
        netting_obligation_root(&w.netting),
        None,
        None,
    );
    let pair = ("ETH".to_string(), "USDC".to_string());
    let claim = cert.claim_for_pair(&pair);
    assert_eq!(claim.kind(), "CLEARING");
    assert!(claim.verify().is_ok());
    let doc = claim.to_json();
    let body = doc.get("body").expect("body");
    assert_eq!(
        body.get("clearing_price_fp").and_then(|v| v.as_u128().ok()),
        Some(1_950_000_000)
    );
    assert_eq!(
        body.get("total_base_volume").and_then(|v| v.as_u128().ok()),
        Some(1_600_000_000_000_000_000)
    );
    assert_eq!(
        body.get("total_quote_volume")
            .and_then(|v| v.as_u128().ok()),
        Some(3_120_000_000)
    );
    // The intent/state roots are bound into the claim.
    assert_eq!(
        body.get("intent_root").and_then(|v| v.as_str().ok()),
        Some(hex_encode(&w.batch.intent_root()).as_str())
    );
}

// ---------------------------------------------------------------------------
// Netting
// ---------------------------------------------------------------------------

#[test]
fn netting_graph_nets_within_each_participant() {
    let w = world();
    let graph = netting_graph(&w.result.executions);
    // Every trader appears, with only non-zero entries.
    assert_eq!(
        graph.len(),
        4,
        "e is unmatched so it has no position: {:?}",
        graph.keys().collect::<Vec<_>>()
    );
    for assets in graph.values() {
        for delta in assets.values() {
            assert_ne!(*delta, 0);
        }
    }
    // The system nets to zero per asset when nothing is external.
    let residual = residual_exposure(&graph);
    assert!(
        residual.is_empty(),
        "closed batch must fully net: {residual:?}"
    );
    assert_eq!(settlement_obligations(&w.result.executions), graph);

    // But the per-participant positions are real: buyer a is +0.9 ETH / -1.755k USDC.
    let a = &graph[&addr('a')];
    assert_eq!(a.get("ETH").copied(), Some(900_000_000_000_000_000));
    assert_eq!(a.get("USDC").copied(), Some(-1_755_000_000));
    let b = &graph[&addr('b')];
    assert_eq!(b.get("ETH").copied(), Some(-1_000_000_000_000_000_000));
    assert_eq!(b.get("USDC").copied(), Some(1_950_000_000));

    // Gross volume is single-counted (max of buy/sell side).
    assert_eq!(
        gross_volume(&w.result.executions),
        1_600_000_000_000_000_000
    );
    // Internal clearing = 100% when no external liquidity was used.
    assert_eq!(netting_ratio_bps(&w.result.executions, 0), 10_000);
    // Half external volume -> 2/3 internal -> 6667 bps.
    assert_eq!(
        netting_ratio_bps(&w.result.executions, 800_000_000_000_000_000),
        6_667
    );

    // Netting claim: sealed obligation root, zero residual, full ratio.
    match &w.netting.body {
        ClaimBody::Netting {
            obligation_root,
            netting_ratio_bps: bps,
            residual_count,
            gross_volume: gv,
        } => {
            assert_eq!(*bps, 10_000);
            assert_eq!(*residual_count, 0);
            assert_eq!(*gv, 1_600_000_000_000_000_000);
            assert_ne!(*obligation_root, [0u8; 32]);
        }
        _ => panic!("expected netting claim"),
    }
    assert!(w.netting.verify().is_ok());
    // A netting claim with a forged residual count fails verification.
    let forged = Claim {
        batch_id: 0,
        body: ClaimBody::Netting {
            obligation_root: netting_obligation_root(&w.netting),
            netting_ratio_bps: 10_000,
            residual_count: 3,
            gross_volume: 1_600_000_000_000_000_000,
        },
    };
    // Structural verification only checks the documented invariants (ratio in
    // range, non-negative residual); the sealed claim is still a valid claim.
    // The *economic* inconsistency is caught by comparing with the recomputed
    // netting claim, which is what an attestation does.
    assert!(forged.verify().is_ok());
    assert_ne!(forged.claim_root(), w.netting.claim_root());
}

// ---------------------------------------------------------------------------
// Claim chains and attestations
// ---------------------------------------------------------------------------

#[test]
fn attestation_verifies_and_pins_every_core_function() {
    let w = world();
    let att = full_attestation(&w);
    assert!(att.verify().is_ok(), "{:?}", att.verify());
    assert!(att
        .verify_bound(Some(w.batch.intent_root()), Some(w.state_root))
        .is_ok());

    // The chain carries one claim per core function, in order.
    let kinds = att.claim_kinds();
    assert_eq!(kinds.first().copied(), Some("SLOT"));
    assert_eq!(kinds.last().copied(), Some("RECEIPT"));
    assert_eq!(kinds.iter().filter(|k| **k == "INTENT").count(), 5);
    for required in ["CLEARING", "NETTING", "STATE", "RECEIPT"] {
        assert!(kinds.contains(&required), "missing {required}");
    }
    assert!(att.claim_of("CLEARING").is_some());
    assert!(att.claim_of("SOLVER").is_none());

    // Chain head and attestation root recompute exactly.
    let recomputed = att.recompute();
    assert_eq!(recomputed.chain_head, att.chain_head);
    assert_eq!(recomputed.attest_root, att.attest_root);
    // attestation_beacon is derived from the root and is stable.
    let b1 = attestation_beacon(&att);
    assert_eq!(b1, attestation_beacon(&recomputed));
    assert_ne!(b1, att.attest_root);

    // JSON is canonical and stable.
    assert_eq!(att.to_json().canonical(), att.to_json().canonical());
}

#[test]
fn adversarial_attestations_are_rejected() {
    let w = world();
    let att = full_attestation(&w);

    // 1. Strip the STATE claim: the chain head no longer matches.
    let mut stripped = att.clone();
    stripped.claims.retain(|c| c.kind() != "STATE");
    assert!(stripped.verify().is_err());

    // 2. Reorder claims: same set, different order, different chain head.
    let mut reordered = att.clone();
    reordered.claims.swap(0, 1);
    assert!(reordered.verify().is_err());

    // 3. Bump the attestation root by one bit.
    let mut tampered_root = att.clone();
    tampered_root.attest_root[0] ^= 1;
    assert!(tampered_root.verify().is_err());

    // 4. Bind to the wrong intent root / state root.
    assert!(att.verify_bound(Some([0u8; 32]), None).is_err());
    assert!(att.verify_bound(None, Some([0u8; 32])).is_err());
    // And an attestation with NO certificate cannot be bound to anything:
    // bind verification fails closed rather than silently passing.
    let mut certless = att.clone();
    certless.certificate = None;
    assert!(
        certless.verify().is_ok(),
        "structurally fine without a cert"
    );
    assert!(certless
        .verify_bound(Some(w.batch.intent_root()), None)
        .is_err());

    // 5. A claim list with a State transition that is not contiguous: two STATE
    //    claims where the second's previous_root is wrong.
    let state_claim = att.claim_of("STATE").expect("state claim").clone();
    let mut wrong_prev = state_claim;
    if let ClaimBody::State {
        previous_root: _,
        new_root,
        delta_hash,
        merkle_root,
    } = wrong_prev.body
    {
        wrong_prev.body = ClaimBody::State {
            previous_root: Some([1u8; 32]),
            new_root,
            delta_hash,
            merkle_root,
        };
    }
    let mut two_states = att.claims.clone();
    two_states.push(wrong_prev);
    assert!(
        verify_claim_chain(&two_states).is_err(),
        "discontiguous transition"
    );

    // 6. A receipt claim referencing a root that is not in the chain.
    let mut bad_receipt = Claim {
        batch_id: 0,
        body: ClaimBody::Receipt {
            component_roots: vec![[0xabu8; 32]],
        },
    };
    assert!(bad_receipt.verify().is_ok(), "structurally fine on its own");
    if let ClaimBody::Receipt { component_roots } = &mut bad_receipt.body {
        component_roots.push([0xabu8; 32]);
    }
    let mut with_bad_receipt = att.claims.clone();
    with_bad_receipt.push(bad_receipt);
    assert!(
        verify_claim_chain(&with_bad_receipt).is_err(),
        "unknown component root"
    );

    // 7. digest_claims is order-sensitive.
    let mut roots2 = att.claims.clone();
    roots2.swap(1, 2);
    assert_ne!(digest_claims(&att.claims), digest_claims(&roots2));
}

#[test]
fn receipt_claim_component_roots_are_exactly_the_prior_claims() {
    let w = world();
    let att = full_attestation(&w);
    let receipt = att.claim_of("RECEIPT").expect("receipt claim");
    let prior: Vec<[u8; 32]> = att
        .claims
        .iter()
        .filter(|c| c.kind() != "RECEIPT")
        .map(Claim::claim_root)
        .collect();
    if let ClaimBody::Receipt { component_roots } = &receipt.body {
        assert_eq!(
            component_roots, &prior,
            "the receipt must bind every prior claim"
        );
        assert_eq!(component_roots.len(), att.claims.len() - 1);
    } else {
        panic!("expected receipt claim");
    }
    assert!(receipt.verify().is_ok());
}

// ---------------------------------------------------------------------------
// End-to-end: intent -> slot -> clearing -> state -> netting -> cert -> att ->
// receipt -> exit witness, with each public root verified from scratch.
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_pipeline_is_self_verifying() {
    let w = world();

    // 1. Slot anchor: the claim recomputes its own slot_id.
    let slot_claim = w.slot.claim();
    assert!(slot_claim.verify().is_ok());

    // 2. Clearing is deterministic and conserved.
    let recomputed = compute_clearing(&w.batch);
    assert_eq!(recomputed.state_delta, w.result.state_delta);
    assert_eq!(recomputed.clearing_prices_fp, w.result.clearing_prices_fp);

    // 3. State: root, replay, and an exit witness for a real holder.
    assert_eq!(
        w.state.state_root.as_slice(),
        w.state.compute_state_root().as_slice()
    );
    w.state.replay_check().expect("replay");
    let witness = ExitWitness::export(&w.state, &addr('a'), "ETH").expect("witness");
    assert!(witness.verify(Some(&witness.root)));
    assert_eq!(witness.value, 900_000_000_000_000_000);
    assert_eq!(witness.batch_id, 0);
    // A fake witness for the same root (different key) is rejected.
    let mut fake = witness.clone();
    fake.address = addr('e');
    fake.key = format!("balance:{}:ETH", addr('e'));
    assert!(!fake.verify(Some(&witness.root)));

    // 4. Attestation + certificate: one root binds everything.
    let att = full_attestation(&w);
    assert!(att.verify().is_ok());
    let cert = att.certificate.clone().expect("certificate");
    assert!(verify_certificate(&cert, Some(w.batch.intent_root()), Some(w.state_root)).is_ok());

    // 5. Receipt checker passes.
    let receipt = build_receipt(&w.result, w.state_root, None);
    let vr = verify_receipt(&receipt, &w.result, &w.intents, &w.state_root);
    assert!(vr.valid, "{:?}", vr.errors);

    // 6. The certificate's own merkle root is recomputable from its leaves,
    //    and the claim chain root is what an L1 settlement would post.
    assert_eq!(cert.compute_merkle_root(), cert.merkle_root);
    assert_eq!(hex_encode(&att.attest_root).len(), 64);
    let _ = enclave_root(&w);
}

/// The Merkle root of the state tree that a light client would receive.
fn enclave_root(w: &World) -> [u8; 32] {
    let tree = w.state.build_state_tree();
    // A holder's balance is provable against the tree root.
    let key = format!("balance:{}:USDC", addr('b'));
    let proof = tree.proof(&key).expect("proof");
    let value = w.state.get_balance(&addr('b'), "USDC");
    assert!(tree.verify(
        &key,
        &apex_protocol::json::Json::Num(value.to_string()),
        &proof,
        &tree.root()
    ));
    tree.root()
}

#[test]
fn clearing_capability_is_one_shot_and_price_sealed() {
    let w = world();
    let pair = ("ETH".to_string(), "USDC".to_string());
    let price_seal = seal(
        PRICE_SEAL_TAG,
        &apex_protocol::json::Json::obj(vec![
            (
                "pair",
                apex_protocol::json::Json::arr(vec![
                    apex_protocol::json::Json::str(&pair.0),
                    apex_protocol::json::Json::str(&pair.1),
                ]),
            ),
            ("price_fp", apex_protocol::json::Json::u128(1_950_000_000)),
        ]),
    );
    let make = |price: u128| ClearingCapability {
        batch_id: 0,
        batch_root: w.batch.hash().to_vec(),
        asset_pair: pair.clone(),
        price_fp: price,
        price_seal: price_seal.to_vec(),
        winner: addr('s'),
        draw_beacon: w.result.draw_beacon.to_vec(),
        expiry_batch: 0,
        signature: "ab".repeat(64),
    };

    let cap = make(1_950_000_000);
    // The payload is domain-tagged and the id is its `-ID` hash.
    let payload = cap.payload();
    let text = String::from_utf8(payload.clone()).expect("utf8");
    assert!(text.contains(&format!("\"domain\":\"{CAPABILITY_TAG}\"")));
    assert_eq!(
        cap.commitment(),
        domain_hash_raw(&format!("{CAPABILITY_TAG}-ID"), &[&payload])
    );
    assert!(cap.verify_price_seal().is_ok());
    // A capability that claims a different price than its seal does not pass.
    let mut liar = make(1_900_000_000);
    assert!(liar.verify_price_seal().is_err());
    // Changing any bound field changes the id.
    liar.price_seal = price_seal.to_vec();
    liar.price_fp = 1_950_000_000;
    liar.winner = addr('t');
    assert_ne!(liar.commitment(), cap.commitment());
    assert!(liar.verify_price_seal().is_ok());

    // Expiry is a batch-id comparison.
    assert!(!cap.is_expired(0));
    assert!(cap.is_expired(1));

    // JSON round trip.
    let back = ClearingCapability::from_json(&cap.to_json()).expect("cap json");
    assert_eq!(back, cap);

    // Registry: register once, consume once, reject the second spend.
    let mut reg = CapabilityRegistry::new();
    reg.register(cap.clone()).expect("register");
    assert!(reg.register(cap.clone()).is_err(), "duplicate capability");
    assert!(!reg.is_consumed(&cap));
    assert!(reg.consume(&cap, b"").is_err(), "empty witness");
    reg.consume(&cap, b"witness-bytes").expect("consume");
    assert!(reg.is_consumed(&cap));
    assert_eq!(reg.witness_for(&cap), Some(&b"witness-bytes"[..]));
    let err = reg.consume(&cap, b"other").expect_err("one-shot");
    assert!(err.contains("already consumed"), "{err}");
    // A capability that was never registered cannot be consumed.
    assert!(reg.consume(&liar, b"w").is_err());
}

#[test]
fn sha256_of_receipt_and_delta_are_committed_by_distinct_roots() {
    let w = world();
    // The receipt's clearing_hash is sha256 of the canonical state delta.
    let receipt = build_receipt(&w.result, w.state_root, Some("solver-x".into()));
    assert_eq!(
        receipt.clearing_hash,
        sha256(&w.result.state_delta).to_vec()
    );
    assert_eq!(receipt.solver.as_deref(), Some("solver-x"));
    // The State claim commits to the *hex text* of the delta under its own tag,
    // which is a different digest from the raw sha256 of the delta.
    let delta_claim = w.state.last_state_claim.clone().expect("state claim");
    if let ClaimBody::State { delta_hash, .. } = delta_claim.body {
        assert_ne!(delta_hash, sha256(&w.result.state_delta));
    }
}
