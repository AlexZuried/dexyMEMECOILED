//! Deterministic batch clearing: the midpoint-of-max-volume uniform price.
//!
//! Byte-compatible with `apex_protocol.core.batch.auction.BatchAuctionEngine`.
//! All arithmetic is integer (`u128`) — the protocol has no floating point
//! anywhere in consensus-critical code.

use std::collections::BTreeMap;

use crate::commit::{beacon, MerkleTree};
use crate::intent::{limit_price_fp, Action, TradingIntent};
use crate::json::Json;
use crate::sha256::{sha256_parts, Sha256};

/// A signed intent plus its precomputed limit price (fixed point).
#[derive(Clone, Debug)]
pub struct PricedIntent {
    /// Limit price in fixed point.
    pub limit_fp: u128,
    /// The signed intent.
    pub intent: TradingIntent,
}

/// One execution produced by clearing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Execution {
    /// Intent that was filled.
    pub intent_id: i64,
    /// Trader address.
    pub trader: String,
    /// Pair the fill belongs to.
    pub asset_pair: (String, String),
    /// The intent's side.
    pub action: Action,
    /// Base units filled.
    pub executed_amount: u128,
    /// Uniform price used.
    pub execution_price_fp: u128,
    /// Quote units paid (BUY) or received (SELL).
    pub quote_amount: u128,
    /// Always `INTERNAL` for a batch clearing.
    pub route: String,
    /// Batch creation time in milliseconds.
    pub timestamp_ms: u128,
}

/// The result of clearing one batch.
#[derive(Clone, Debug)]
pub struct ClearingResult {
    /// Batch id.
    pub batch_id: i64,
    /// Batch creation time in milliseconds.
    pub creation_time_ms: u128,
    /// Fills.
    pub executions: Vec<Execution>,
    /// pair -> clearing price (fixed point).
    pub clearing_prices_fp: BTreeMap<(String, String), u128>,
    /// Intent ids that could not be matched.
    pub unmatched_intents: Vec<i64>,
    /// Total base volume.
    pub total_base_volume: u128,
    /// Total quote volume.
    pub total_quote_volume: u128,
    /// Canonical state-delta bytes (hash of this goes on the receipt).
    pub state_delta: Vec<u8>,
    /// Per-address asset balance deltas.
    pub balance_changes: BTreeMap<String, BTreeMap<String, i128>>,
    /// Intent Merkle root for the batch (so a receipt can bind it).
    pub intent_root: [u8; 32],
    /// Batch hash (deterministic over batch id, time, state root, intents).
    pub batch_hash: [u8; 32],
    /// Draw beacon derived from `batch_hash`.
    pub draw_beacon: [u8; 32],
}

/// A batch: intents fixed at a deterministic slot boundary.
#[derive(Clone, Debug)]
pub struct Batch {
    /// Sequential batch id.
    pub batch_id: i64,
    /// Intents in deterministic order.
    pub intents: Vec<TradingIntent>,
    /// Creation time in milliseconds (consensus time, never wall clock).
    pub creation_time_ms: u128,
    /// State root before the batch (empty vector allowed, matches Python `b""`).
    pub state_root: Vec<u8>,
}

impl Batch {
    /// Build a batch, sorting intents deterministically.
    ///
    /// Sort key (matches Python `Batch.__post_init__`):
    /// `(not priority, -stake_deposit, deadline, intent.hash())`.
    #[must_use]
    pub fn new(
        batch_id: i64,
        mut intents: Vec<TradingIntent>,
        creation_time_ms: u128,
        state_root: Vec<u8>,
    ) -> Self {
        intents.sort_by(|a, b| {
            (
                !a.priority,
                u128::MAX - a.stake_deposit,
                a.deadline,
                a.hash(),
            )
                .cmp(&(
                    !b.priority,
                    u128::MAX - b.stake_deposit,
                    b.deadline,
                    b.hash(),
                ))
        });
        Self {
            batch_id,
            intents,
            creation_time_ms,
            state_root,
        }
    }

    /// Deterministic batch hash.
    ///
    /// Python: `sha256(canonical({"batch_id", "creation_time_fp":
    /// round(t*1000), "state_root", "intent_hashes"}))`.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let payload = Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            ("creation_time_fp", Json::u128(self.creation_time_ms)),
            (
                "state_root",
                Json::str(&crate::sha256::hex_encode(&self.state_root)),
            ),
            (
                "intent_hashes",
                Json::arr(
                    self.intents
                        .iter()
                        .map(|i| Json::str(&crate::sha256::hex_encode(&i.hash())))
                        .collect(),
                ),
            ),
        ]);
        crate::sha256::sha256(&payload.canonical())
    }

    /// Merkle root over `intent_hash -> intent dict` (`APEX-BATCH-LEAF:`).
    #[must_use]
    pub fn intent_root(&self) -> [u8; 32] {
        let leaves: Vec<(String, Json)> = self
            .intents
            .iter()
            .map(|i| (crate::sha256::hex_encode(&i.hash()), i.to_json()))
            .collect();
        let empty = crate::sha256::sha256_parts(&[b"APEX-CRYPTO-EMPTY-LEAF:"]);
        MerkleTree::new(&leaves, "APEX-BATCH-LEAF:", "APEX-BATCH-NODE:", empty).root()
    }

    /// Draw beacon: `beacon("APEX-BATCH-DRAW", batch_hash)`.
    #[must_use]
    pub fn draw_beacon(&self) -> [u8; 32] {
        beacon("APEX-BATCH-DRAW", &self.hash())
    }
}

/// Largest-remainder split of an integer total across weights.
#[must_use]
pub fn distribute(total: u128, weights: &[u128]) -> Vec<u128> {
    let weight_sum: u128 = weights.iter().fold(0u128, |a, &b| a.saturating_add(b));
    if weight_sum == 0 {
        return vec![0; weights.len()];
    }
    let mut shares: Vec<u128> = weights
        .iter()
        .map(|&w| total.saturating_mul(w) / weight_sum)
        .collect();
    let mut remainders: Vec<(u128, usize)> = weights
        .iter()
        .enumerate()
        .map(|(i, &w)| ((total.saturating_mul(w)) % weight_sum, i))
        .collect();
    // Sort by remainder desc, then index asc.
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let sum_shares: u128 = shares.iter().fold(0u128, |a, &b| a.saturating_add(b));
    let mut leftover = total.saturating_sub(sum_shares);
    for (_, idx) in remainders {
        if leftover == 0 {
            break;
        }
        if let Some(slot) = shares.get_mut(idx) {
            *slot = slot.saturating_add(1);
            leftover = leftover.saturating_sub(1);
        }
    }
    shares
}

/// Base units a buyer can receive at `price_fp`.
#[must_use]
pub fn buy_capacity(intent: &TradingIntent, price_fp: u128) -> u128 {
    if price_fp == 0 {
        return 0;
    }
    let affordable = intent.amount_in.saturating_mul(crate::intent::PRICE_SCALE) / price_fp;
    intent.min_amount_out.min(affordable)
}

/// The uniform clearing price: midpoint of the max-volume interval.
///
/// Returns `None` when the two sides never cross at a positive volume.
///
/// Algorithm (identical to the Python reference):
/// * build per-limit demand/supply aggregates and prefix sums;
/// * for each candidate price (a buy limit or a sell limit), compute
///   `demand(P) = sum of min_amount_out of buys with limit >= P` and
///   `supply(P) = sum of amount_in of sells with limit <= P`;
/// * `volume(P) = min(demand, supply)`;
/// * take the maximum volume and return `(min(P) + max(P)) // 2` over the
///   prices achieving it.
#[must_use]
pub fn find_clearing_price(buys: &[PricedIntent], sells: &[PricedIntent]) -> Option<u128> {
    if buys.is_empty() || sells.is_empty() {
        return None;
    }
    let mut buys_by_limit: BTreeMap<u128, u128> = BTreeMap::new();
    for b in buys {
        let e = buys_by_limit.entry(b.limit_fp).or_insert(0);
        *e = e.saturating_add(b.intent.min_amount_out);
    }
    let mut sells_by_limit: BTreeMap<u128, u128> = BTreeMap::new();
    for s in sells {
        let e = sells_by_limit.entry(s.limit_fp).or_insert(0);
        *e = e.saturating_add(s.intent.amount_in);
    }

    let buy_limits: Vec<u128> = buys_by_limit.keys().copied().collect();
    let sell_limits: Vec<u128> = sells_by_limit.keys().copied().collect();

    // Prefix sums (length n+1).
    let mut buy_prefix: Vec<u128> = Vec::with_capacity(buy_limits.len() + 1);
    buy_prefix.push(0);
    for l in &buy_limits {
        let prev = buy_prefix.last().copied().unwrap_or(0);
        buy_prefix.push(prev.saturating_add(*buys_by_limit.get(l).unwrap_or(&0)));
    }
    let total_buy = buy_prefix.last().copied().unwrap_or(0);

    let mut sell_prefix: Vec<u128> = Vec::with_capacity(sell_limits.len() + 1);
    sell_prefix.push(0);
    for l in &sell_limits {
        let prev = sell_prefix.last().copied().unwrap_or(0);
        sell_prefix.push(prev.saturating_add(*sells_by_limit.get(l).unwrap_or(&0)));
    }

    // Candidate list: sorted union.
    let mut candidates: Vec<u128> = buy_limits.clone();
    candidates.extend(sell_limits.iter().copied());
    candidates.sort_unstable();
    candidates.dedup();

    let mut best_volume: u128 = 0;
    let mut volumes: BTreeMap<u128, u128> = BTreeMap::new();
    for &price in &candidates {
        // bisect_left(buy_limits, price): first index with limit >= price.
        let b_idx = buy_limits.partition_point(|&l| l < price);
        // bisect_right(sell_limits, price): first index with limit > price.
        let s_idx = sell_limits.partition_point(|&l| l <= price);
        let demand = total_buy.saturating_sub(buy_prefix.get(b_idx).copied().unwrap_or(0));
        let supply = sell_prefix.get(s_idx).copied().unwrap_or(0);
        let volume = demand.min(supply);
        volumes.insert(price, volume);
        if volume > best_volume {
            best_volume = volume;
        }
    }
    if best_volume == 0 {
        return None;
    }
    let max_candidates: Vec<u128> = candidates
        .iter()
        .copied()
        .filter(|p| volumes.get(p).copied().unwrap_or(0) == best_volume)
        .collect();
    let p_low = *max_candidates.first()?;
    let p_high = *max_candidates.last()?;
    Some(p_low.saturating_add(p_high) / 2)
}

fn allocate_fills(
    orders: &[PricedIntent],
    price_fp: u128,
    matched_volume: u128,
    is_buy: bool,
) -> (Vec<(TradingIntent, u128)>, Vec<i64>) {
    let mut fills: Vec<(TradingIntent, u128)> = Vec::new();
    let mut unmatched: Vec<i64> = Vec::new();
    let mut remaining = matched_volume;
    for order in orders {
        let eligible = if is_buy {
            order.limit_fp >= price_fp
        } else {
            order.limit_fp <= price_fp
        };
        if !eligible {
            unmatched.push(order.intent.intent_id);
            continue;
        }
        let cap = if is_buy {
            buy_capacity(&order.intent, price_fp)
        } else {
            order.intent.amount_in
        };
        let fill = cap.min(remaining);
        if fill > 0 {
            fills.push((order.intent.clone(), fill));
            remaining = remaining.saturating_sub(fill);
        }
        if fill < cap && fill == 0 {
            unmatched.push(order.intent.intent_id);
        }
    }
    (fills, unmatched)
}

/// Compute the clearing of a batch.
///
/// Matches Python `BatchAuctionEngine.compute_clearing_prices`:
/// * pairs are handled independently, in sorted order;
/// * buys sorted by `(-limit, not priority, hash)`, sells by `(limit, not priority, hash)`;
/// * price priority allocation up to `matched = min(demand, supply)`;
/// * seller credits `floor(fill * price / SCALE)`, buyer debits split by
///   largest remainder over the same total (exact conservation);
/// * the state delta is the canonical JSON of the sorted executions.
#[must_use]
pub fn compute_clearing(batch: &Batch) -> ClearingResult {
    let mut pair_books: BTreeMap<(String, String), (Vec<PricedIntent>, Vec<PricedIntent>)> =
        BTreeMap::new();
    for intent in &batch.intents {
        let key = intent.asset_pair.clone();
        let entry = pair_books
            .entry(key)
            .or_insert_with(|| (Vec::new(), Vec::new()));
        let priced = PricedIntent {
            limit_fp: limit_price_fp(intent),
            intent: intent.clone(),
        };
        if intent.action == Action::Buy {
            entry.0.push(priced);
        } else {
            entry.1.push(priced);
        }
    }

    let mut clearing_prices_fp: BTreeMap<(String, String), u128> = BTreeMap::new();
    let mut executions: Vec<Execution> = Vec::new();
    let mut unmatched_intents: Vec<i64> = Vec::new();
    let mut total_base_volume: u128 = 0;
    let mut total_quote_volume: u128 = 0;

    for (pair, (mut buys, mut sells)) in pair_books {
        buys.sort_by(|a, b| {
            (u128::MAX - a.limit_fp, !a.intent.priority, a.intent.hash()).cmp(&(
                u128::MAX - b.limit_fp,
                !b.intent.priority,
                b.intent.hash(),
            ))
        });
        sells.sort_by(|a, b| {
            (a.limit_fp, !a.intent.priority, a.intent.hash()).cmp(&(
                b.limit_fp,
                !b.intent.priority,
                b.intent.hash(),
            ))
        });

        let Some(clearing_price) = find_clearing_price(&buys, &sells) else {
            for b in &buys {
                unmatched_intents.push(b.intent.intent_id);
            }
            for s in &sells {
                unmatched_intents.push(s.intent.intent_id);
            }
            continue;
        };
        if clearing_price == 0 {
            // Dust guard (min_price_fp = 1 in the reference engine).
            for b in &buys {
                unmatched_intents.push(b.intent.intent_id);
            }
            for s in &sells {
                unmatched_intents.push(s.intent.intent_id);
            }
            continue;
        }
        clearing_prices_fp.insert(pair.clone(), clearing_price);

        let buy_demand: u128 = buys
            .iter()
            .filter(|b| b.limit_fp >= clearing_price)
            .map(|b| buy_capacity(&b.intent, clearing_price))
            .fold(0u128, u128::saturating_add);
        let sell_supply: u128 = sells
            .iter()
            .filter(|s| s.limit_fp <= clearing_price)
            .map(|s| s.intent.amount_in)
            .fold(0u128, u128::saturating_add);
        let matched_volume = buy_demand.min(sell_supply);

        let (buy_fills, unmatched_buys) =
            allocate_fills(&buys, clearing_price, matched_volume, true);
        let (sell_fills, unmatched_sells) =
            allocate_fills(&sells, clearing_price, matched_volume, false);
        unmatched_intents.extend(unmatched_buys);
        unmatched_intents.extend(unmatched_sells);

        let base_volume: u128 = buy_fills
            .iter()
            .map(|(_, f)| *f)
            .fold(0u128, u128::saturating_add);

        let quote_credits: Vec<u128> = sell_fills
            .iter()
            .map(|(_, fill)| fill.saturating_mul(clearing_price) / crate::intent::PRICE_SCALE)
            .collect();
        let quote_volume: u128 = quote_credits
            .iter()
            .fold(0u128, |a, &b| a.saturating_add(b));

        let buy_weights: Vec<u128> = buy_fills.iter().map(|(_, f)| *f).collect();
        let quote_debits = distribute(quote_volume, &buy_weights);

        for ((intent, base_fill), quote) in buy_fills.iter().zip(quote_debits.iter()) {
            executions.push(Execution {
                intent_id: intent.intent_id,
                trader: intent.trader.clone(),
                asset_pair: pair.clone(),
                action: intent.action,
                executed_amount: *base_fill,
                execution_price_fp: clearing_price,
                quote_amount: *quote,
                route: "INTERNAL".to_string(),
                timestamp_ms: batch.creation_time_ms,
            });
        }
        for ((intent, base_fill), quote) in sell_fills.iter().zip(quote_credits.iter()) {
            executions.push(Execution {
                intent_id: intent.intent_id,
                trader: intent.trader.clone(),
                asset_pair: pair.clone(),
                action: intent.action,
                executed_amount: *base_fill,
                execution_price_fp: clearing_price,
                quote_amount: *quote,
                route: "INTERNAL".to_string(),
                timestamp_ms: batch.creation_time_ms,
            });
        }
        total_base_volume = total_base_volume.saturating_add(base_volume);
        total_quote_volume = total_quote_volume.saturating_add(quote_volume);
    }

    // Balance changes (signed deltas in i128; amounts fit comfortably).
    let mut balance_changes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    for ex in &executions {
        let addr = ex.trader.clone();
        let entry = balance_changes.entry(addr).or_default();
        let (base, quote) = ex.asset_pair.clone();
        let amount = i128::try_from(ex.executed_amount).unwrap_or(i128::MAX);
        let q = i128::try_from(ex.quote_amount).unwrap_or(i128::MAX);
        if ex.action == Action::Buy {
            *entry.entry(base).or_insert(0) += amount;
            *entry.entry(quote).or_insert(0) -= q;
        } else {
            *entry.entry(base).or_insert(0) -= amount;
            *entry.entry(quote).or_insert(0) += q;
        }
    }

    // State delta: canonical JSON of executions sorted by (intent_id, trader).
    let mut sorted_execs: Vec<&Execution> = executions.iter().collect();
    sorted_execs.sort_by(|a, b| (a.intent_id, &a.trader).cmp(&(b.intent_id, &b.trader)));
    let delta_json = Json::obj(vec![
        ("batch_id", Json::i64(batch.batch_id)),
        (
            "executions",
            Json::arr(
                sorted_execs
                    .iter()
                    .map(|e| {
                        Json::obj(vec![
                            ("intent_id", Json::i64(e.intent_id)),
                            ("trader", Json::str(&e.trader)),
                            (
                                "asset_pair",
                                Json::arr(vec![
                                    Json::str(&e.asset_pair.0),
                                    Json::str(&e.asset_pair.1),
                                ]),
                            ),
                            ("action", Json::str(e.action.as_str())),
                            ("executed_amount", Json::u128(e.executed_amount)),
                            ("execution_price_fp", Json::u128(e.execution_price_fp)),
                            ("quote_amount", Json::u128(e.quote_amount)),
                            ("route", Json::str(&e.route)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);

    ClearingResult {
        batch_id: batch.batch_id,
        creation_time_ms: batch.creation_time_ms,
        executions,
        clearing_prices_fp,
        unmatched_intents,
        total_base_volume,
        total_quote_volume,
        state_delta: delta_json.canonical(),
        balance_changes,
        intent_root: batch.intent_root(),
        batch_hash: batch.hash(),
        draw_beacon: batch.draw_beacon(),
    }
}

/// A slot-derived batch engine: collects intents, emits batches at boundaries.
///
/// Mirrors the Python `BatchAuctionEngine` scheduling (including the
/// `int(current_time // batch_window)` slot computation over `f64`, which is
/// why times are carried as integer milliseconds and converted exactly).
#[derive(Clone, Debug)]
pub struct BatchAuctionEngine {
    /// Window length in milliseconds.
    pub batch_window_ms: u64,
    /// Maximum pending intents (optional cap).
    pub max_intents_per_batch: Option<usize>,
    /// Minimum clearing price (dust guard).
    pub min_price_fp: u128,
    pending: Vec<TradingIntent>,
    rejected: Vec<(i64, String)>,
    current_batch_id: i64,
    last_batch_slot: Option<i64>,
}

/// Convert milliseconds to the Python float seconds value (`ms / 1000.0`).
#[must_use]
fn ms_to_pyfloat(ms: u128) -> f64 {
    ms as f64 / 1000.0
}

/// Python's `a // b` for positive floats (`CPython` `float_divmod`).
///
/// `CPython` computes `mod = fmod(a, b)`, snaps `div = (a - mod) / b`, and then
/// *snaps the quotient to the nearest integral value* when the remainder is
/// non-zero.  That final snap is why `100.0 // 0.2 == 499.0` in Python and
/// `499.0` here, while the naive `floor(100.0 / 0.2)` is `500.0`.
#[allow(clippy::float_cmp, clippy::arithmetic_side_effects)]
#[must_use]
fn py_floor_div(a: f64, b: f64) -> f64 {
    let modulo = a % b; // Rust f64 `%` is fmod (truncated), like CPython
    let div = (a - modulo) / b;
    let mut floordiv = div.floor();
    if div - floordiv >= 1.0 {
        floordiv += 1.0;
    }
    floordiv
}

impl BatchAuctionEngine {
    /// Create an engine with the reference defaults.
    #[must_use]
    pub const fn new(batch_window_ms: u64) -> Self {
        Self {
            batch_window_ms,
            max_intents_per_batch: None,
            min_price_fp: 1,
            pending: Vec::new(),
            rejected: Vec::new(),
            current_batch_id: 0,
            last_batch_slot: None,
        }
    }

    /// Pending intents (in arrival order).
    #[must_use]
    pub fn pending(&self) -> &[TradingIntent] {
        &self.pending
    }

    /// Rejected intents with reasons.
    #[must_use]
    pub fn rejected(&self) -> &[(i64, String)] {
        &self.rejected
    }

    /// Add an intent; `false` if the pool is full.
    pub fn add_intent(&mut self, intent: TradingIntent) -> bool {
        if let Some(cap) = self.max_intents_per_batch {
            if self.pending.len() >= cap {
                return false;
            }
        }
        self.pending.push(intent);
        true
    }

    /// Python's `t // w` for floats: `floor((t - fmod(t, w)) / w)` with the
    /// `divmod` fix-ups `CPython` applies.  Matching `CPython` bit-for-bit matters
    /// because the reference derives slots from the float `l1_timestamp`.
    #[must_use]
    // The float→int cast is bounded by the clamp immediately below; this is
    // the one place a float becomes an integer in the crate, and the value is
    // a Python-style floor quotient (an exact integer-valued f64).
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )]
    fn slot_for(&self, current_time_ms: u128) -> i64 {
        let t = ms_to_pyfloat(current_time_ms);
        let w = self.batch_window_ms as f64 / 1000.0;
        // The window is positive and the consensus time fits in i64 slots;
        // clamping (not wrapping) keeps a hostile timestamp from flipping sign.
        let raw = py_floor_div(t, w);
        // `raw` is an exact integer-valued f64 after the floor; cast via i128.
        let x = raw as i128;
        i64::try_from(x).unwrap_or(i64::MAX)
    }

    /// The engine-local state root (fallback when no provider is wired).
    ///
    /// Python: `sha256(canonical({"batch_id": current_batch_id, "pending": len(pending)}))`.
    #[must_use]
    pub fn local_state_root(&self) -> [u8; 32] {
        let doc = Json::obj(vec![
            ("batch_id", Json::i64(self.current_batch_id)),
            (
                "pending",
                Json::u64(u64::try_from(self.pending.len()).unwrap_or(u64::MAX)),
            ),
        ]);
        crate::sha256::sha256(&doc.canonical())
    }

    /// Collect a batch at a slot boundary (None if same/earlier slot or empty).
    ///
    /// Mirrors Python `collect_intents`, including the Python `//` floor
    /// semantics on the float time / window.  The batch carries the engine's
    /// local state root unless a provider supplies one.
    pub fn collect_intents(&mut self, current_time_ms: u128) -> Option<Batch> {
        let slot = self.slot_for(current_time_ms);
        if let Some(last) = self.last_batch_slot {
            if slot <= last {
                return None;
            }
        }
        if self.pending.is_empty() {
            self.last_batch_slot = Some(slot);
            return None;
        }
        let deadline_ms_bound = current_time_ms;
        // The engine-local root is taken *before* the pending pool is drained
        // (Python: `_get_current_state_root()` runs before `pending_intents = []`).
        let state_root = self.local_state_root().to_vec();
        let mut admitted: Vec<TradingIntent> = Vec::new();
        for intent in self.pending.drain(..) {
            if i128::from(intent.deadline) < i128::try_from(deadline_ms_bound).unwrap_or(i128::MAX)
            {
                self.rejected
                    .push((intent.intent_id, "deadline expired".into()));
                continue;
            }
            admitted.push(intent);
        }
        if admitted.is_empty() {
            self.last_batch_slot = Some(slot);
            return None;
        }
        let creation_time_ms =
            u128::from(slot.unsigned_abs()).saturating_mul(u128::from(self.batch_window_ms));
        let batch = Batch::new(
            self.current_batch_id,
            admitted,
            creation_time_ms,
            state_root,
        );
        self.current_batch_id = self.current_batch_id.saturating_add(1);
        self.last_batch_slot = Some(slot);
        Some(batch)
    }
}

/// Hash of a state-delta byte string (the receipt's `clearing_hash`).
#[must_use]
pub fn clearing_hash(state_delta: &[u8]) -> [u8; 32] {
    sha256_parts(&[state_delta])
}

/// Convenience: SHA-256 of an arbitrary byte slice via the streaming hasher.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}
