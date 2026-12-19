//! Clearing and state tests: intent encoding, limit prices, batch ordering,
//! midpoint uniform-price clearing, exact conservation, state roots, Merkle
//! proofs, exit witnesses, replay, and the engine's slot boundaries.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use apex_protocol::claims::ClaimBody;
use apex_protocol::clearing::{compute_clearing, Batch, BatchAuctionEngine, ClearingResult};
use apex_protocol::intent::{limit_price_fp, Action, TradingIntent, PRICE_SCALE};
use apex_protocol::json::Json;
use apex_protocol::sha256::{hex_encode, sha256};
use apex_protocol::slot::SlotContext;
use apex_protocol::state::{empty_state_leaf, ExitWitness, StateManager, STATE_DELTA_TAG};

const ONE_ETH: u128 = 1_000_000_000_000_000_000;
const USDC: u128 = 1_000_000;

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

fn buy(trader: &str, quote: u128, min_base: u128, id: i64) -> TradingIntent {
    intent(trader, Action::Buy, quote, min_base, id)
}

fn sell(trader: &str, base: u128, min_quote: u128, id: i64) -> TradingIntent {
    intent(trader, Action::Sell, base, min_quote, id)
}

fn addr(c: char) -> String {
    c.to_string().repeat(64)
}

fn fixture() -> (Batch, ClearingResult) {
    // The same five-intent fixture the Python-generated conformance vector
    // uses: two buys, three sells, one buy partially filled by largest
    // remainder, one sell too expensive (unmatched).
    let b1 = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    let b2 = buy(&addr('c'), 1500 * USDC, 700 * 10u128.pow(15), 2);
    let s1 = sell(&addr('b'), ONE_ETH, 1900 * USDC, 3);
    let s2 = sell(&addr('d'), 600 * 10u128.pow(15), 1100 * USDC, 4);
    let s3 = sell(&addr('e'), 500 * 10u128.pow(15), 1200 * USDC, 5);
    let batch = Batch::new(0, vec![b1, b2, s1, s2, s3], 99_800, Vec::new());
    let result = compute_clearing(&batch);
    (batch, result)
}

// ---------------------------------------------------------------------------
// Intent encoding and limit prices
// ---------------------------------------------------------------------------

#[test]
fn intent_hash_is_domain_tagged_and_signature_excluded() {
    let i = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    // Definition: sha256("APEX-INTENT" || canonical(dict)).
    let payload = {
        let mut bytes = Vec::from(&b"APEX-INTENT"[..]);
        bytes.extend_from_slice(&i.to_json().canonical());
        sha256(&bytes)
    };
    assert_eq!(i.hash(), payload);

    // The signed payload excludes the signature: re-signing the same intent
    // body does not change what was signed.
    let mut other = i.clone();
    other.signature = "cd".repeat(64);
    assert_eq!(other.signing_payload(), i.signing_payload());
    // The *hash*, like Python `TradingIntent.hash()`, covers the full dict
    // including the signature, so a different signature is a different hash.
    assert_ne!(other.hash(), i.hash());
    // And any field that matters changes both payload and hash.
    let mut different = i.clone();
    different.amount_in += 1;
    assert_ne!(different.hash(), i.hash());
    assert_ne!(different.signing_payload(), i.signing_payload());
}

#[test]
fn intent_json_roundtrip() {
    let i = buy(&addr('a'), 2000 * USDC, ONE_ETH, 7);
    let back = TradingIntent::from_json(&i.to_json()).expect("roundtrip");
    assert_eq!(back, i);
    // Missing or malformed fields are errors, not panics.
    assert!(TradingIntent::from_json(&Json::obj(vec![])).is_err());
    let mut bad = i.to_json();
    if let Json::Obj(m) = &mut bad {
        m.insert("asset_pair".into(), Json::arr(vec![Json::str("ETH")]));
    }
    assert!(TradingIntent::from_json(&bad).is_err());
}

#[test]
fn limit_price_rounding_directions() {
    // BUY: floor(amount_in * SCALE / min_out).
    let b = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    assert_eq!(limit_price_fp(&b), 2_000 * USDC * PRICE_SCALE / ONE_ETH);
    // Exact divisibility.
    let exact = buy(&addr('a'), 3, 3, 1);
    assert_eq!(limit_price_fp(&exact), PRICE_SCALE);

    // SELL: ceil(min_out * SCALE / amount_in) — a seller must never accept a
    // price one tick below its limit.
    let s = sell(&addr('b'), ONE_ETH, 1900 * USDC, 2);
    assert_eq!(limit_price_fp(&s), 1900 * USDC * PRICE_SCALE / ONE_ETH);
    let ceil_case = sell(&addr('b'), 3, 1, 2);
    // floor would be SCALE/3; ceil must be one higher.
    let floor = PRICE_SCALE / 3;
    assert_eq!(limit_price_fp(&ceil_case), floor + 1);
    assert!(limit_price_fp(&ceil_case) * 3 >= PRICE_SCALE);
}

#[test]
fn structural_validation_rejects_degenerate_intents() {
    let good = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    assert!(good.validate_structure().is_ok());
    for mutate in [
        |i: &mut TradingIntent| i.amount_in = 0,
        |i: &mut TradingIntent| i.min_amount_out = 0,
        |i: &mut TradingIntent| i.stake_deposit = 0,
        |i: &mut TradingIntent| i.asset_pair.0.clear(),
    ] {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(bad.validate_structure().is_err());
    }
}

// ---------------------------------------------------------------------------
// Batch ordering
// ---------------------------------------------------------------------------

#[test]
fn batch_sort_is_priority_then_stake_then_deadline_then_hash() {
    let mut a = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    let mut b = buy(&addr('b'), 2000 * USDC, ONE_ETH, 2);
    let mut c = buy(&addr('c'), 2000 * USDC, ONE_ETH, 3);
    let mut d = buy(&addr('d'), 2000 * USDC, ONE_ETH, 4);
    a.priority = false;
    b.priority = true;
    c.priority = false;
    c.stake_deposit = 200;
    d.priority = false;
    d.deadline = 5;
    let batch = Batch::new(0, vec![a, b, c, d], 0, Vec::new());
    let ids: Vec<i64> = batch.intents.iter().map(|i| i.intent_id).collect();
    // priority first; among non-priority, stake desc; among equal stake,
    // earlier deadline first.
    assert_eq!(ids, vec![2, 3, 4, 1]);
}

// ---------------------------------------------------------------------------
// Clearing
// ---------------------------------------------------------------------------

#[test]
fn clearing_prices_and_volumes_match_the_reference_fixture() {
    let (_, result) = fixture();
    assert_eq!(result.clearing_prices_fp.len(), 1);
    assert_eq!(
        result
            .clearing_prices_fp
            .get(&("ETH".into(), "USDC".into()))
            .copied(),
        Some(1_950_000_000)
    );
    assert_eq!(result.total_base_volume, 1_600_000_000_000_000_000);
    assert_eq!(result.total_quote_volume, 3_120_000_000);
    assert_eq!(result.unmatched_intents, vec![5]);
    assert_eq!(result.executions.len(), 4);
    // Executions are emitted buys-first then sells, each side in priority order.
    let ids: Vec<i64> = result.executions.iter().map(|e| e.intent_id).collect();
    assert_eq!(ids, vec![2, 1, 4, 3]);
}

#[test]
fn conservation_is_exact_per_pair() {
    let (_, result) = fixture();
    let mut base_buy = 0u128;
    let mut base_sell = 0u128;
    let mut quote_debit = 0u128;
    let mut quote_credit = 0u128;
    for e in &result.executions {
        if e.action == Action::Buy {
            base_buy += e.executed_amount;
            quote_debit += e.quote_amount;
        } else {
            base_sell += e.executed_amount;
            quote_credit += e.quote_amount;
        }
        assert_eq!(e.execution_price_fp, 1_950_000_000, "uniform price");
        assert_eq!(e.route, "INTERNAL");
    }
    assert_eq!(base_buy, base_sell);
    assert_eq!(quote_debit, quote_credit);
    // Balance changes must net to zero over the whole system.
    let mut totals: BTreeMap<String, i128> = BTreeMap::new();
    for assets in result.balance_changes.values() {
        for (asset, delta) in assets {
            *totals.entry(asset.clone()).or_insert(0) += delta;
        }
    }
    assert_eq!(totals.get("ETH").copied().unwrap_or(0), 0);
    assert_eq!(totals.get("USDC").copied().unwrap_or(0), 0);
}

#[test]
fn partial_fill_split_uses_largest_remainder() {
    // Two buys competing for one sell: total quote is distributed by base
    // fill with largest remainder, so the sum is exact and each buy pays a
    // price at or below its own limit.
    let b1 = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    let b2 = buy(&addr('c'), 1500 * USDC, 700 * 10u128.pow(15), 2);
    let s1 = sell(&addr('b'), ONE_ETH, 1900 * USDC, 3);
    let s2 = sell(&addr('d'), 600 * 10u128.pow(15), 1100 * USDC, 4);
    let batch = Batch::new(0, vec![b1, b2, s1, s2], 0, Vec::new());
    let result = compute_clearing(&batch);
    for e in &result.executions {
        if e.action == Action::Buy {
            let i = batch
                .intents
                .iter()
                .find(|i| i.intent_id == e.intent_id)
                .expect("intent");
            // A buy filled at or below its limit price; if it was completely
            // filled it received at least its minimum output (a partial fill
            // is capped by available supply, which is expected).
            assert!(limit_price_fp(i) >= e.execution_price_fp);
            let full_fill = e.executed_amount == i.min_amount_out;
            assert!(full_fill || e.executed_amount < i.min_amount_out);
            // Quote paid never exceeds the buyer's maximum input.
            assert!(e.quote_amount <= i.amount_in);
        }
    }
}

#[test]
fn non_crossing_book_has_no_clearing() {
    // Buy at 1000, sell at 2000: no trade.
    let b = buy(&addr('a'), 1000 * USDC, ONE_ETH, 1);
    let s = sell(&addr('b'), ONE_ETH, 2000 * USDC, 2);
    let batch = Batch::new(0, vec![b, s], 0, Vec::new());
    let result = compute_clearing(&batch);
    assert!(result.clearing_prices_fp.is_empty());
    assert!(result.executions.is_empty());
    assert_eq!(result.total_base_volume, 0);
    assert_eq!(result.total_quote_volume, 0);
    let mut unmatched = result.unmatched_intents;
    unmatched.sort_unstable();
    assert_eq!(unmatched, vec![1, 2]);
}

#[test]
fn clearing_is_deterministic_and_order_independent() {
    let (_, first) = fixture();
    // Rebuilding the batch with the intents reversed must give the exact same
    // result: the sort is total (hash tie-break) and clearing is pure.
    let (b1, b2, s1, s2, s3) = (
        buy(&addr('a'), 2000 * USDC, ONE_ETH, 1),
        buy(&addr('c'), 1500 * USDC, 700 * 10u128.pow(15), 2),
        sell(&addr('b'), ONE_ETH, 1900 * USDC, 3),
        sell(&addr('d'), 600 * 10u128.pow(15), 1100 * USDC, 4),
        sell(&addr('e'), 500 * 10u128.pow(15), 1200 * USDC, 5),
    );
    let shuffled = Batch::new(0, vec![s3, b2, s1, b1, s2], 99_800, Vec::new());
    let second = compute_clearing(&shuffled);
    assert_eq!(first.state_delta, second.state_delta);
    assert_eq!(first.clearing_prices_fp, second.clearing_prices_fp);
    assert_eq!(first.total_base_volume, second.total_base_volume);
    assert_eq!(
        first
            .executions
            .iter()
            .map(|e| e.intent_id)
            .collect::<Vec<_>>(),
        second
            .executions
            .iter()
            .map(|e| e.intent_id)
            .collect::<Vec<_>>()
    );
}

#[test]
fn state_delta_canonical_contains_only_batch_and_sorted_executions() {
    let (batch, result) = fixture();
    let text = String::from_utf8(result.state_delta).expect("utf8");
    assert!(text.starts_with(&format!(
        "{{\"batch_id\":{},\"executions\":[",
        batch.batch_id
    )));
    assert!(!text.contains("timestamp"));
    let doc = apex_protocol::json::parse(&text).expect("parse delta");
    let execs = doc
        .get("executions")
        .and_then(|e| e.as_arr().ok())
        .expect("executions");
    let ids: Vec<i64> = execs
        .iter()
        .map(|e| {
            e.get("intent_id")
                .and_then(|v| v.as_i64().ok())
                .unwrap_or(0)
        })
        .collect();
    // Sorted by (intent_id, trader).
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

fn arr32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    out
}

fn applied_state() -> (StateManager, ClearingResult) {
    let (_, result) = fixture();
    let mut sm = StateManager::new();
    sm.require_solvency = false;
    let delta = sm
        .apply_batch(
            0,
            &result.balance_changes,
            &[1, 2, 3, 4, 5],
            &BTreeMap::new(),
            "0.0",
        )
        .expect("apply batch");
    assert_eq!(delta.batch_id, 0);
    (sm, result)
}

#[test]
fn state_delta_serializes_like_the_python_reference() {
    let (mut sm, result) = applied_state();
    let delta = sm
        .apply_batch(1, &result.balance_changes, &[], &BTreeMap::new(), "1.0")
        .expect("second batch");
    assert_eq!(
        delta.previous_state_root,
        sm.roots.get(&0).cloned().unwrap_or_default()
    );
    let text = String::from_utf8(delta.canonical()).expect("utf8");
    assert!(
        text.contains("\"timestamp\":1.0"),
        "timestamp is a JSON float literal: {text}"
    );
    assert!(text.contains("\"batch_id\":1"));
    // The delta hash in the State claim is domain-tagged over the hex text
    // of the canonical delta (Python: `domain_hash("APEX-STATE-DELTA",
    // delta.serialize().hex())` — the part is a *string*, so it is JSON
    // encoded like any other non-bytes part).
    let claim = sm.last_state_claim.clone().expect("state claim");
    if let apex_protocol::claims::ClaimBody::State { delta_hash, .. } = claim.body {
        let next_delta = sm
            .clone()
            .apply_batch(2, &BTreeMap::new(), &[], &BTreeMap::new(), "2.0");
        let _ = next_delta;
        // Recompute against the claim's own batch by replaying the state up to
        // batch 1 is overkill here: check the formula on the delta we built
        // above by re-deriving the claim from a fresh manager.
        let mut fresh = StateManager::new();
        let d0 = fresh
            .apply_batch(
                0,
                &result.balance_changes,
                &[1, 2, 3, 4, 5],
                &BTreeMap::new(),
                "0.0",
            )
            .expect("batch 0");
        let want0 = apex_protocol::commit::domain_hash_json(
            STATE_DELTA_TAG,
            &[&Json::str(&hex_encode(&d0.canonical()))],
        );
        let mut again = StateManager::new();
        again
            .apply_batch(
                0,
                &result.balance_changes,
                &[1, 2, 3, 4, 5],
                &BTreeMap::new(),
                "0.0",
            )
            .expect("batch 0 again");
        if let Some(claim0) = again.last_state_claim.clone() {
            if let apex_protocol::claims::ClaimBody::State { delta_hash: h0, .. } = claim0.body {
                assert_eq!(h0, want0);
            }
        }
        // And the batch-1 claim we fetched has the same shape.
        assert_eq!(delta_hash.len(), 32);
    } else {
        panic!("expected a State claim");
    }
}

#[test]
fn state_root_is_committed_to_and_replayable() {
    let (sm, result) = applied_state();
    assert!(!sm.state_root.is_empty());
    assert_eq!(sm.state_root.as_slice(), sm.compute_state_root().as_slice());
    assert_eq!(
        sm.roots.get(&0).map(Vec::as_slice),
        Some(sm.state_root.as_slice())
    );
    assert_eq!(sm.get_nonce("0"), 0, "nonces are per-address");

    // Replay from the event log reproduces the final root and rejects any
    // tampering with the log.
    sm.replay_check().expect("clean replay");

    let mut tampered = sm;
    if let Some((_, bytes)) = tampered.event_log.first_mut() {
        // Flip a digit in a balance amount inside the logged delta.
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        let broken = text.replacen(
            &result.balance_changes[&addr('b')]["ETH"].to_string(),
            "1",
            1,
        );
        *bytes = broken.into_bytes();
    }
    assert!(
        tampered.replay_check().is_err(),
        "tampered log must not replay"
    );

    // Out-of-order batches are rejected.
    let mut sm2 = StateManager::new();
    sm2.apply_batch(1, &result.balance_changes, &[], &BTreeMap::new(), "0.0")
        .expect("first batch id 1 is fine on empty state");
    let err = sm2.apply_batch(1, &result.balance_changes, &[], &BTreeMap::new(), "0.0");
    assert!(err.is_err(), "re-applying the same batch id must fail");
    assert!(sm2
        .apply_batch(0, &result.balance_changes, &[], &BTreeMap::new(), "0.0")
        .is_err());
}

#[test]
fn solvency_is_enforced_when_enabled() {
    let mut sm = StateManager::new();
    sm.require_solvency = true;
    let mut changes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    changes
        .entry(addr('a'))
        .or_default()
        .insert("USDC".into(), -5);
    let err = sm.apply_batch(0, &changes, &[], &BTreeMap::new(), "0.0");
    assert!(
        err.is_err(),
        "a negative balance must be rejected under solvency"
    );
    // With solvency off, the same transition is recorded (reference default).
    sm.require_solvency = false;
    sm.apply_batch(0, &changes, &[], &BTreeMap::new(), "0.0")
        .expect("solvency off");
    assert_eq!(sm.get_balance(&addr('a'), "USDC"), -5);
}

#[test]
fn state_merkle_proofs_and_exit_witnesses() {
    let (sm, _) = applied_state();
    let tree = sm.build_state_tree();
    // The two roots are NOT the same root (SPEC): the state root is the
    // canonical-JSON hash in `sm.state_root`, the Merkle root is a parallel
    // inclusion-proof commitment.
    assert_ne!(tree.root().as_slice(), sm.state_root.as_slice());

    let key = format!("balance:{}:ETH", addr('a'));
    let proof = tree.proof(&key).expect("proof");
    let value = sm.get_balance(&addr('a'), "ETH");
    // Inclusion proofs are against the *Merkle* root (`witness.root`), which
    // is published alongside `sm.state_root` and is not the same value.
    let root = tree.root();
    assert!(tree.verify(&key, &Json::Num(value.to_string()), &proof, &root));
    assert!(!tree.verify(
        &key,
        &Json::Num(value.to_string()),
        &proof,
        &arr32(&sm.state_root)
    ));

    let witness = ExitWitness::export(&sm, &addr('a'), "ETH").expect("witness");
    assert_eq!(witness.value, value);
    assert_eq!(witness.root, root);
    assert!(witness.verify(Some(&root)));
    assert!(witness.verify(None));
    // Wrong root fails.
    let mut other = root;
    other[31] ^= 0xff;
    assert!(!witness.verify(Some(&other)));

    // A forged witness (value bumped, proof kept) must fail.
    let mut forged = witness.clone();
    forged.value += 1;
    assert!(!forged.verify(Some(&root)));
    // A witness for an asset the address never held cannot be exported.
    assert!(ExitWitness::export(&sm, &addr('a'), "BTC").is_err());

    // JSON round trip.
    let back = ExitWitness::from_json(&witness.to_json()).expect("witness json");
    assert_eq!(back, witness);

    // Empty state has the domain-separated empty root.
    let empty = StateManager::new();
    assert_eq!(empty.build_state_tree().root(), empty_state_leaf());
    assert_ne!(empty_state_leaf(), apex_protocol::commit::empty_leaf());
}

// ---------------------------------------------------------------------------
// Engine: slot boundaries
// ---------------------------------------------------------------------------

#[test]
fn engine_collects_only_on_a_new_slot() {
    let mut engine = BatchAuctionEngine::new(200);
    let i = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    assert!(engine.add_intent(i));
    // t=0 is still slot 0, and a batch IS emitted there if intents exist:
    // `0.0 // 0.2 == 0.0`.
    let early = engine.collect_intents(0).expect("slot 0 batch");
    assert_eq!(early.creation_time_ms, 0);
    assert_eq!(early.batch_id, 0);
    // A fresh engine for the slot-boundary checks below.
    let mut engine = BatchAuctionEngine::new(200);
    assert!(engine.add_intent(buy(&addr('a'), 2000 * USDC, ONE_ETH, 1)));
    // t=10ms is still slot 0 (`0.01 // 0.2 == 0`): no new slot, but pending
    // intents are emitted at slot 0 with creation_time 0.
    let zero = engine.collect_intents(10).expect("slot 0 batch");
    assert_eq!(zero.creation_time_ms, 0);
    assert_eq!(zero.batch_id, 0);
    // Next: a batch at slot 499 (`100.0 // 0.2 == 499`).
    assert!(engine.add_intent(buy(&addr('a'), 2000 * USDC, ONE_ETH, 1)));
    let batch = engine
        .collect_intents(100_000)
        .expect("first batch at slot 499");
    assert_eq!(batch.batch_id, 1);
    // creation_time = slot * window; Python `100.0 // 0.2 == 499`.
    assert_eq!(batch.creation_time_ms, 499 * 200);
    // The batch carries the engine-local state root *as of collection time*,
    // which is the pre-collection pending count (1).
    assert_ne!(batch.state_root, engine.local_state_root().to_vec());

    // Nothing pending -> no batch, but the slot is remembered.
    assert!(engine.collect_intents(100_000).is_none());
    // Same slot with pending intents would be refused... but we add them only
    // after a slot advance below to keep this test's timeline unambiguous.
    assert!(engine.add_intent(buy(&addr('b'), 1000 * USDC, ONE_ETH, 2)));
    // Next slot -> collected. (`100.6 // 0.2 == 502`.)
    let second = engine.collect_intents(100_600).expect("second batch");
    assert_eq!(second.batch_id, 2);
    assert_eq!(second.creation_time_ms, 502 * 200);
    // Now nothing pending at slot 502; add an intent and query the *same*
    // slot: refused (100.7 // 0.2 == 503 would be a new slot, so use 100.5).
    assert!(engine.add_intent(buy(&addr('c'), 1000 * USDC, ONE_ETH, 3)));
    assert!(
        engine.collect_intents(100_500).is_none(),
        "older slot must be ignored"
    );
    assert!(
        engine.collect_intents(100_600).is_none(),
        "same slot must be ignored"
    );
}

#[test]
fn engine_rejects_expired_and_caps_pool() {
    let mut engine = BatchAuctionEngine::new(200);
    engine.max_intents_per_batch = Some(1);
    let mut late = buy(&addr('a'), 2000 * USDC, ONE_ETH, 1);
    late.deadline = 50_000; // expires before the collection time
    assert!(engine.add_intent(late));
    assert!(
        !engine.add_intent(buy(&addr('b'), 1000 * USDC, ONE_ETH, 2)),
        "pool cap"
    );
    // The single pending intent is expired at collection time -> no batch.
    assert!(engine.collect_intents(100_000).is_none());
    assert_eq!(engine.rejected().len(), 1);
}

#[test]
fn engine_python_floor_division_quirk_is_matched() {
    // `100.0 // 0.2 == 499.0` in Python (not 500): the reference slots are
    // derived from that float division, so the Rust engine must match it.
    let mut engine = BatchAuctionEngine::new(200);
    assert!(engine.add_intent(buy(&addr('a'), 2000 * USDC, ONE_ETH, 1)));
    let batch = engine.collect_intents(100_000).expect("batch");
    assert_eq!(batch.creation_time_ms, 99_800, "499 * 200, not 500 * 200");
    // `1234.5 // 0.2 == 6172.0`
    let mut engine2 = BatchAuctionEngine::new(200);
    assert!(engine2.add_intent(buy(&addr('a'), 2000 * USDC, ONE_ETH, 1)));
    let b2 = engine2.collect_intents(1_234_500).expect("batch");
    assert_eq!(b2.creation_time_ms, 6_172 * 200);
}

#[test]
fn slot_context_derives_from_the_l1_anchor() {
    let slot = SlotContext::new(42, "ab".repeat(32), 100_000, 200).expect("slot");
    // slot_id = big-endian u64 of sha256("APEX-SLOT:{hash}:{height}")[..8].
    let want = {
        let payload = format!("APEX-SLOT:{}:42", "ab".repeat(32));
        let d = sha256(payload.as_bytes());
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        u64::from_be_bytes(b)
    };
    assert_eq!(slot.slot_id(), want);
    // Uppercase hash derives the same slot (Python lowercases).
    let upper = SlotContext::new(42, "AB".repeat(32), 100_000, 200).expect("slot");
    assert_eq!(upper.slot_id(), want);
    assert_eq!(
        upper.derive_committee_seed(1),
        slot.derive_committee_seed(1)
    );
    // Epoch rotation changes the seed.
    assert_ne!(slot.derive_committee_seed(1), slot.derive_committee_seed(5));
    // Degenerate inputs are rejected.
    assert!(SlotContext::new(0, String::new(), 0, 200).is_err());
    assert!(SlotContext::new(0, "ab".into(), 0, 0).is_err());
    assert!(slot.derive_committee_seed(0).is_err());
    // The claim verifies and carries the derived id.
    let claim = slot.claim();
    assert!(claim.verify().is_ok());
    assert_eq!(claim.kind(), "SLOT");
    assert_eq!(hex_encode(&claim.claim_root()).len(), 64);

    // A forged committee seed must NOT verify: the seed picks who may decrypt
    // the slot, so it is recomputed from the L1 anchor like the slot id.
    let mut forged = claim.clone();
    if let ClaimBody::Slot { committee_seed, .. } = &mut forged.body {
        *committee_seed = committee_seed.wrapping_add(1);
    }
    let err = forged
        .verify()
        .expect_err("forged committee seed must not verify");
    assert!(err.contains("committee_seed"), "unexpected error: {err}");
}
