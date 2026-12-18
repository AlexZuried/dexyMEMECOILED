//! Cross-implementation conformance: Rust vs. the Python-generated vectors.
//!
//! Run with:
//! ```text
//! cargo run --release --bin apex-conformance -- vectors/conformance.json
//! ```
//! Exits 0 only when every vector reproduces byte-for-byte.

// The conformance runner is a *test harness*: a vector that cannot be read or
// parsed aborts the run with a panic, and that is the desired behaviour (a
// truncated vector file is a CI failure, not a partial pass).  The library
// itself keeps `unwrap_used`/`expect_used`/`panic` denied.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::process::ExitCode;

use apex_protocol::attest::{build_attestation, AttestationInputs, BatchAttestation};
use apex_protocol::certificate::{
    build_certificate, verify_certificate, verify_clearing_certificate, PriceSeal,
};
use apex_protocol::claims::{Claim, ClaimBody};
use apex_protocol::clearing::compute_clearing;
use apex_protocol::envelope::{seal_intent, EncryptedIntentEnvelope};
use apex_protocol::intent::{limit_price_fp, TradingIntent};
use apex_protocol::json::parse;
use apex_protocol::netting::netting_claim;
use apex_protocol::receipt::{build_receipt, verify_receipt};
use apex_protocol::sha256::{hex_decode, hex_encode, sha256};
use apex_protocol::slot::SlotContext;
use apex_protocol::state::{ExitWitness, StateManager};

use std::cell::Cell;

thread_local! {
    static FAILURES: Cell<u32> = const { Cell::new(0) };
}

fn check(name: &str, ok: bool, detail: &str) {
    if ok {
        println!("  ok   {name}");
    } else {
        println!("  FAIL {name}: {detail}");
        FAILURES.with(|f| f.set(f.get().wrapping_add(1)));
    }
}

fn eq_str(name: &str, got: &str, want: &str) -> bool {
    let ok = got == want;
    if ok {
        println!("  ok   {name}");
    } else {
        check(name, false, &format!("got {got}, want {want}"));
    }
    ok
}

fn eq_u128(name: &str, got: u128, want: u128) -> bool {
    let ok = got == want;
    if ok {
        println!("  ok   {name}");
    } else {
        check(name, false, &format!("got {got}, want {want}"));
    }
    ok
}

fn main() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "vectors/conformance.json".to_string());
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let doc = match parse(&text) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {path}: {e}");
            return ExitCode::from(2);
        }
    };

    // ---- 1. intent encoding, hash, limit price ---------------------------
    println!("== intent ==");
    for side in ["buy", "sell"] {
        let v = doc
            .get("intent")
            .and_then(|i| i.get(side))
            .expect("intent vector");
        let dict = v.get("dict").expect("dict");
        let intent = TradingIntent::from_json(dict).expect("intent parse");
        let canonical = String::from_utf8(intent.to_json().canonical()).expect("utf8");
        eq_str(
            &format!("{side} canonical"),
            &canonical,
            v.get("canonical").unwrap().as_str().unwrap(),
        );
        eq_str(
            &format!("{side} hash"),
            &hex_encode(&intent.hash()),
            v.get("hash").unwrap().as_str().unwrap(),
        );
        eq_u128(
            &format!("{side} limit price"),
            limit_price_fp(&intent),
            v.get("limit_price_fp").unwrap().as_u128().unwrap(),
        );
    }

    // ---- 2. slot claim ----------------------------------------------------
    println!("== slot ==");
    let slot = doc.get("slot").unwrap();
    let l1_height = slot.get("l1_height").unwrap().as_i64().unwrap();
    let l1_hash = slot.get("l1_hash").unwrap().as_str().unwrap().to_string();
    let window_ms = slot.get("window_ms").unwrap().as_i64().unwrap() as u64;
    let l1_timestamp_ms = slot.get("l1_timestamp_ms").unwrap().as_u128().unwrap();
    let slot_ctx = SlotContext::new(l1_height as u64, l1_hash, l1_timestamp_ms, window_ms)
        .expect("slot context from vector");

    eq_u128(
        "slot_id",
        u128::from(slot_ctx.slot_id()),
        slot.get("slot_id").unwrap().as_u128().unwrap(),
    );
    eq_u128(
        "committee_seed_epoch5",
        u128::from(slot_ctx.derive_committee_seed(5).expect("epoch 5")),
        slot.get("committee_seed_epoch5")
            .unwrap()
            .as_u128()
            .unwrap(),
    );
    eq_u128(
        "committee_seed_epoch1",
        u128::from(slot_ctx.derive_committee_seed(1).expect("epoch 1")),
        slot.get("committee_seed_epoch1")
            .unwrap()
            .as_u128()
            .unwrap(),
    );
    let slot_claim = slot_ctx.claim();
    eq_str(
        "slot claim root",
        &hex_encode(&slot_claim.claim_root()),
        slot.get("claim_root").unwrap().as_str().unwrap(),
    );
    eq_str(
        "slot claim payload",
        &String::from_utf8(slot_claim.signing_payload()).unwrap(),
        slot.get("claim_payload").unwrap().as_str().unwrap(),
    );
    check(
        "slot claim verifies",
        slot_claim.verify().is_ok(),
        "verify failed",
    );

    // ---- 3. clearing ------------------------------------------------------
    println!("== clearing ==");
    let clearing = doc.get("clearing").unwrap();
    let intents_from_vectors = doc.get("intent_list");
    let _ = intents_from_vectors;
    // Rebuild the exact batch from the vector's intents: the vector stores
    // intent hashes, so we need the intents themselves; they are embedded in
    // the attestation's INTENT claims?  No: we rebuild from `intents` array.
    let intents_json = clearing
        .get("intents")
        .expect("clearing.intents in vectors (regenerate with gen_rust_vectors.py)");
    let mut intents: Vec<TradingIntent> = Vec::new();
    for ij in intents_json.as_arr().unwrap() {
        intents.push(TradingIntent::from_json(ij).expect("intent from vector"));
    }
    let batch_id = clearing.get("batch_id").unwrap().as_i64().unwrap();
    let collect_time_ms = clearing.get("collect_time_ms").unwrap().as_u128().unwrap();
    // The batch's pre-state root is the empty root in this vector.
    // Reproduce the engine-local state root the Python engine attached at
    // collect time (batch_id 0, pending 0 after collection → see vector).
    let mut engine = apex_protocol::clearing::BatchAuctionEngine::new(200);
    for i in &intents {
        engine.add_intent(i.clone());
    }
    let batch = engine.collect_intents(collect_time_ms).expect("collect");
    assert_eq!(batch.intents.len(), intents.len());
    let result = compute_clearing(&batch);

    eq_str(
        "intent_root",
        &hex_encode(&batch.intent_root()),
        clearing.get("intent_root").unwrap().as_str().unwrap(),
    );
    eq_str(
        "batch_hash",
        &hex_encode(&batch.hash()),
        clearing.get("batch_hash").unwrap().as_str().unwrap(),
    );
    eq_str(
        "draw_beacon",
        &hex_encode(&batch.draw_beacon()),
        clearing.get("draw_beacon").unwrap().as_str().unwrap(),
    );

    // prices
    let want_prices = clearing.get("clearing_prices_fp").unwrap();
    for (pair, price) in &result.clearing_prices_fp {
        let key = format!("{}/{}", pair.0, pair.1);
        let want = want_prices
            .get(&key)
            .and_then(|v| v.as_u128().ok())
            .unwrap_or(u128::MAX);
        eq_u128(&format!("price {key}"), *price, want);
    }
    eq_u128(
        "total_base_volume",
        result.total_base_volume,
        clearing
            .get("total_base_volume")
            .unwrap()
            .as_u128()
            .unwrap(),
    );
    eq_u128(
        "total_quote_volume",
        result.total_quote_volume,
        clearing
            .get("total_quote_volume")
            .unwrap()
            .as_u128()
            .unwrap(),
    );
    let want_execs = clearing.get("executions").unwrap().as_arr().unwrap();
    check(
        "execution count",
        result.executions.len() == want_execs.len(),
        "count mismatch",
    );
    for (got, want) in result.executions.iter().zip(want_execs.iter()) {
        let ok = got.intent_id == want.get("intent_id").unwrap().as_i64().unwrap()
            && got.trader == want.get("trader").unwrap().as_str().unwrap()
            && got.executed_amount == want.get("executed_amount").unwrap().as_u128().unwrap()
            && got.quote_amount == want.get("quote_amount").unwrap().as_u128().unwrap()
            && got.execution_price_fp == want.get("execution_price_fp").unwrap().as_u128().unwrap();
        check(
            &format!("execution {}", got.intent_id),
            ok,
            "field mismatch",
        );
    }
    let want_unmatched: Vec<i64> = clearing
        .get("unmatched_intents")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    let mut got_unmatched = result.unmatched_intents.clone();
    got_unmatched.sort_unstable();
    check(
        "unmatched intents",
        got_unmatched == want_unmatched,
        "mismatch",
    );
    eq_str(
        "state_delta canonical",
        &String::from_utf8(result.state_delta.clone()).unwrap(),
        clearing
            .get("state_delta_canonical")
            .unwrap()
            .as_str()
            .unwrap(),
    );
    eq_str(
        "state_delta sha256",
        &hex_encode(&sha256(&result.state_delta)),
        clearing
            .get("state_delta_sha256")
            .unwrap()
            .as_str()
            .unwrap(),
    );
    // balance changes
    let want_balances = clearing.get("balance_changes").unwrap();
    let mut balance_ok = true;
    for (addr, assets) in &result.balance_changes {
        for (asset, delta) in assets {
            let want = want_balances
                .get(addr)
                .and_then(|a| a.get(asset))
                .and_then(|v| v.as_i64().ok())
                .map(i128::from);
            if want != Some(*delta) {
                balance_ok = false;
            }
        }
    }
    check("balance changes", balance_ok, "mismatch");

    // ---- 4. state ---------------------------------------------------------
    println!("== state ==");
    let state_v = doc.get("state").unwrap();
    let mut sm = StateManager::new();
    // timestamp_py: Python float seconds for the batch; vectors say "0.0".
    let delta = sm
        .apply_batch(
            batch_id,
            &result.balance_changes,
            &[1, 2, 3, 4, 5],
            &BTreeMap::new(),
            "0.0",
        )
        .expect("apply batch");
    eq_str(
        "state_root",
        &hex_encode(&sm.state_root),
        state_v.get("state_root").unwrap().as_str().unwrap(),
    );
    eq_str(
        "delta canonical",
        &String::from_utf8(delta.canonical()).unwrap(),
        state_v.get("delta_canonical").unwrap().as_str().unwrap(),
    );
    let tree = sm.build_state_tree();
    eq_str(
        "merkle_root",
        &hex_encode(&tree.root()),
        state_v.get("merkle_root").unwrap().as_str().unwrap(),
    );
    let proof_key = state_v.get("proof_key").unwrap().as_str().unwrap();
    let proof = tree.proof(proof_key).expect("proof");
    eq_str(
        "merkle proof",
        &hex_encode(&proof),
        state_v.get("proof_hex").unwrap().as_str().unwrap(),
    );

    // exit witness
    let witness_v = state_v.get("exit_witness").unwrap();
    let witness = ExitWitness::export(
        &sm,
        witness_v.get("address").unwrap().as_str().unwrap(),
        witness_v.get("asset").unwrap().as_str().unwrap(),
    )
    .expect("witness");
    eq_str(
        "exit witness proof",
        &hex_encode(&witness.proof),
        witness_v.get("proof").unwrap().as_str().unwrap(),
    );
    check(
        "exit witness verifies",
        witness.verify(Some(&witness.root)),
        "verify failed",
    );
    let mut bad = witness.clone();
    bad.value += 1;
    check(
        "tampered witness rejected",
        !bad.verify(Some(&witness.root)),
        "tampered accepted",
    );

    // state claim
    let sc_v = state_v.get("state_claim").unwrap();
    let sc = sm.last_state_claim.clone().expect("state claim");
    eq_str(
        "state claim root",
        &hex_encode(&sc.claim_root()),
        sc_v.get("claim_root").unwrap().as_str().unwrap(),
    );

    // ---- 5. netting -------------------------------------------------------
    println!("== netting ==");
    let net_v = doc.get("netting").unwrap();
    let net = netting_claim(&result.executions, batch_id);
    eq_str(
        "netting claim root",
        &hex_encode(&net.claim_root()),
        net_v.get("claim_root").unwrap().as_str().unwrap(),
    );
    if let ClaimBody::Netting {
        obligation_root,
        netting_ratio_bps,
        residual_count,
        gross_volume,
    } = &net.body
    {
        eq_str(
            "obligation root",
            &hex_encode(obligation_root),
            net_v.get("obligation_root").unwrap().as_str().unwrap(),
        );
        eq_u128(
            "netting ratio bps",
            u128::from(*netting_ratio_bps),
            net_v.get("netting_ratio_bps").unwrap().as_u128().unwrap(),
        );
        eq_u128(
            "residual count",
            u128::from(*residual_count),
            net_v.get("residual_count").unwrap().as_u128().unwrap(),
        );
        eq_u128(
            "gross volume",
            *gross_volume,
            net_v.get("gross_volume").unwrap().as_u128().unwrap(),
        );
    }

    // ---- 6. certificate ---------------------------------------------------
    println!("== certificate ==");
    let cert_v = doc.get("certificate").unwrap();
    let state_root = sm.state_root.clone();
    let mut state_root_arr = [0u8; 32];
    state_root_arr.copy_from_slice(&state_root);
    let netting_root = match &net.body {
        ClaimBody::Netting {
            obligation_root, ..
        } => *obligation_root,
        _ => [0u8; 32],
    };
    let cert = build_certificate(
        &result,
        batch.intent_root(),
        state_root_arr,
        netting_root,
        None,
        None,
    );
    eq_str(
        "certificate merkle_root",
        &hex_encode(&cert.merkle_root),
        cert_v.get("merkle_root").unwrap().as_str().unwrap(),
    );
    eq_str(
        "certificate_root",
        &hex_encode(&cert.certificate_root()),
        cert_v.get("certificate_root").unwrap().as_str().unwrap(),
    );
    eq_str(
        "certificate claim_root",
        &hex_encode(&cert.claim_root),
        cert_v.get("claim_root").unwrap().as_str().unwrap(),
    );
    check(
        "verify_certificate",
        verify_certificate(&cert, Some(batch.intent_root()), Some(state_root_arr)).is_ok(),
        "failed",
    );
    check(
        "verify_clearing_certificate",
        verify_clearing_certificate(&cert, &result, &batch, Some(state_root_arr)).is_ok(),
        "failed",
    );
    for seal_v in cert_v.get("seals").unwrap().as_arr().unwrap() {
        let seal = PriceSeal::from_json(seal_v).expect("seal");
        check(
            "price seal opens",
            seal.opens_for(seal.price_fp),
            "does not open",
        );
    }

    // ---- 7. attestation ---------------------------------------------------
    println!("== attestation ==");
    let att_v = doc.get("attestation").unwrap();
    let claims_v = att_v.get("claims").unwrap().as_arr().unwrap();
    let mut claims: Vec<Claim> = Vec::new();
    for cv in claims_v {
        let kind = cv.get("kind").unwrap().as_str().unwrap();
        let payload_str = cv.get("payload").unwrap().as_str().unwrap();
        let payload_doc = apex_protocol::json::parse(payload_str).expect("claim payload json");
        let body = payload_doc.get("body").expect("body in payload");
        let batch_id_c = payload_doc.get("batch_id").unwrap().as_i64().unwrap();
        let claim_body = match kind {
            "SLOT" => ClaimBody::Slot {
                l1_height: body.get("l1_height").unwrap().as_i64().unwrap(),
                l1_hash: body.get("l1_hash").unwrap().as_str().unwrap().to_string(),
                slot_id: body.get("slot_id").unwrap().as_u128().unwrap() as u64,
                committee_seed: body.get("committee_seed").unwrap().as_u128().unwrap() as u64,
                window_ms: body.get("window_ms").unwrap().as_u128().unwrap() as u64,
            },
            "INTENT" => ClaimBody::Intent {
                intent_hash: hex_decode(body.get("intent_hash").unwrap().as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                trader: body.get("trader").unwrap().as_str().unwrap().to_string(),
                intent_signature: body
                    .get("intent_signature")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
            },
            "CLEARING" => {
                let pair = body.get("asset_pair").unwrap().as_arr().unwrap();
                ClaimBody::Clearing {
                    asset_pair: Some((
                        pair[0].as_str().unwrap().to_string(),
                        pair[1].as_str().unwrap().to_string(),
                    )),
                    clearing_price_fp: body.get("clearing_price_fp").unwrap().as_u128().unwrap(),
                    total_base_volume: body.get("total_base_volume").unwrap().as_u128().unwrap(),
                    total_quote_volume: body.get("total_quote_volume").unwrap().as_u128().unwrap(),
                    intent_root: hex_decode(body.get("intent_root").unwrap().as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    state_root: hex_decode(body.get("state_root").unwrap().as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                }
            }
            "NETTING" => ClaimBody::Netting {
                obligation_root: hex_decode(body.get("obligation_root").unwrap().as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                netting_ratio_bps: body.get("netting_ratio_bps").unwrap().as_u128().unwrap() as u64,
                residual_count: body.get("residual_count").unwrap().as_u128().unwrap() as u64,
                gross_volume: body.get("gross_volume").unwrap().as_u128().unwrap(),
            },
            "STATE" => {
                let prev = body.get("previous_root").unwrap().as_str().unwrap();
                let previous_root = if prev.is_empty() {
                    None
                } else {
                    Some(hex_decode(prev).unwrap().try_into().unwrap())
                };
                ClaimBody::State {
                    previous_root,
                    new_root: hex_decode(body.get("new_root").unwrap().as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    delta_hash: hex_decode(body.get("delta_hash").unwrap().as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    merkle_root: hex_decode(body.get("merkle_root").unwrap().as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                }
            }
            "RECEIPT" => {
                let roots: Vec<[u8; 32]> = body
                    .get("component_roots")
                    .unwrap()
                    .as_arr()
                    .unwrap()
                    .iter()
                    .map(|r| hex_decode(r.as_str().unwrap()).unwrap().try_into().unwrap())
                    .collect();
                ClaimBody::Receipt {
                    component_roots: roots,
                }
            }
            other => panic!("unhandled claim kind {other}"),
        };
        claims.push(Claim {
            batch_id: batch_id_c,
            body: claim_body,
        });
    }

    // Rebuild the same claim chain from the *recomputed* components and
    // compare roots; then verify the vector's chain as-is.
    let mut all_roots_match = true;
    for (got, want) in claims.iter().zip(claims_v.iter()) {
        let want_root = want.get("claim_root").unwrap().as_str().unwrap();
        if hex_encode(&got.claim_root()) != want_root {
            all_roots_match = false;
        }
    }
    check(
        "claim roots match vectors",
        all_roots_match,
        "root mismatch",
    );

    let chain_head = BatchAttestation::chain_head_for(&claims);
    eq_str(
        "chain_head",
        &hex_encode(&chain_head),
        att_v.get("chain_head").unwrap().as_str().unwrap(),
    );
    let attest_root = BatchAttestation::root_for(&claims, chain_head);
    eq_str(
        "attest_root",
        &hex_encode(&attest_root),
        att_v.get("attest_root").unwrap().as_str().unwrap(),
    );

    let att = BatchAttestation {
        batch_id: att_v.get("batch_id").unwrap().as_i64().unwrap(),
        claims,
        certificate: Some(cert.clone()),
        chain_head,
        attest_root,
    };
    check(
        "attestation verifies",
        att.verify().is_ok(),
        "verify failed",
    );

    // Independently build the expected chain from our own recomputed pieces
    // and check the attestation root matches (full end-to-end agreement).
    let intent_claims: Vec<Claim> = intents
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
    let clearing_claims: Vec<Claim> =
        vec![cert.claim_for_pair(&("ETH".to_string(), "USDC".to_string()))];
    let state_claim = sm.last_state_claim.clone();
    let inputs = AttestationInputs {
        slot_claim,
        envelope_claims: vec![],
        intent_claims,
        clearing_claims,
        netting_claim: Some(net),
        solver_claim: None,
        state_claim,
        certificate: Some(cert),
    };
    let rebuilt = build_attestation(&inputs, batch_id);
    eq_str(
        "rebuilt chain_head",
        &hex_encode(&rebuilt.chain_head),
        att_v.get("chain_head").unwrap().as_str().unwrap(),
    );
    eq_str(
        "rebuilt attest_root",
        &hex_encode(&rebuilt.attest_root),
        att_v.get("attest_root").unwrap().as_str().unwrap(),
    );

    // ---- 8. receipt checker ------------------------------------------------
    println!("== receipt ==");
    let receipt = build_receipt(&result, state_root_arr, None);
    let mut intents_by_id: BTreeMap<i64, TradingIntent> = BTreeMap::new();
    for i in &intents {
        intents_by_id.insert(i.intent_id, i.clone());
    }
    let vr = verify_receipt(&receipt, &result, &intents_by_id, &state_root);
    check("verify_receipt", vr.valid, &vr.errors.join("; "));

    // ---- 9. envelope (self-contained vector) ------------------------------
    println!("== envelope ==");
    let env_v = doc.get("envelope");
    if let Some(ev) = env_v {
        let secret: [u8; 32] = hex_decode(ev.get("slot_secret").unwrap().as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let nonce = hex_decode(ev.get("nonce").unwrap().as_str().unwrap()).unwrap();
        let slot_id = u64::try_from(ev.get("slot_id").unwrap().as_u128().unwrap())
            .expect("slot_id fits in u64");
        let plaintext = hex_decode(ev.get("plaintext").unwrap().as_str().unwrap()).unwrap();
        let env = seal_intent(&plaintext, slot_id, &secret, &nonce).expect("seal");
        eq_str(
            "envelope commitment",
            &hex_encode(&env.commitment),
            ev.get("commitment").unwrap().as_str().unwrap(),
        );
        eq_str(
            "envelope ciphertext",
            &hex_encode(&env.ciphertext),
            ev.get("ciphertext").unwrap().as_str().unwrap(),
        );
        let opened = apex_protocol::envelope::open_intent(&env, slot_id, &secret).expect("open");
        check("envelope opens", opened == plaintext, "plaintext mismatch");
        let _ = EncryptedIntentEnvelope::from_json(&env.to_json()).expect("round trip");
    } else {
        println!("  (no envelope vector in this file)");
    }

    let failures = FAILURES.with(Cell::get);
    println!();
    if failures == 0 {
        println!("ALL CONFORMANCE CHECKS PASSED");
        ExitCode::SUCCESS
    } else {
        println!("{failures} CONFORMANCE CHECK(S) FAILED");
        ExitCode::from(1)
    }
}
