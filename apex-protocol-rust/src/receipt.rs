//! Clearing receipts and the reference receipt checker (SPEC §9).
//!
//! Byte-compatible with `apex_protocol.core.clearing.proof` and
//! `apex_protocol.core.receipts`.  This is the *recomputation* path: the
//! reference check that a clearing receipt's claims match a supplied result,
//! the intent set, and the expected state root.

use std::collections::BTreeMap;

use crate::clearing::ClearingResult;
use crate::intent::{limit_price_fp, Action, TradingIntent};
use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode, sha256};

/// A verifiable summary of one batch clearing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearingReceipt {
    /// Batch id.
    pub batch_id: i64,
    /// pair -> price.
    pub clearing_prices_fp: BTreeMap<(String, String), u128>,
    /// Total base volume.
    pub total_base_volume: u128,
    /// Total quote volume.
    pub total_quote_volume: u128,
    /// Post-batch state root.
    pub state_root: Vec<u8>,
    /// `sha256(canonical(state_delta))`.
    pub clearing_hash: Vec<u8>,
    /// Winning solver, if any.
    pub solver: Option<String>,
}

impl ClearingReceipt {
    /// Canonical dict (matches Python `to_dict`).
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            (
                "clearing_prices",
                Json::arr(
                    self.clearing_prices_fp
                        .iter()
                        .map(|(pair, price)| {
                            Json::obj(vec![
                                (
                                    "pair",
                                    Json::arr(vec![Json::str(&pair.0), Json::str(&pair.1)]),
                                ),
                                ("price_fp", Json::u128(*price)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("total_base_volume", Json::u128(self.total_base_volume)),
            ("total_quote_volume", Json::u128(self.total_quote_volume)),
            ("state_root", Json::str(&hex_encode(&self.state_root))),
            ("clearing_hash", Json::str(&hex_encode(&self.clearing_hash))),
            (
                "solver",
                match &self.solver {
                    Some(s) => Json::str(s),
                    None => Json::Null,
                },
            ),
        ])
    }

    /// Deterministic receipt digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.to_json().canonical())
    }

    /// Parse from dict.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let g = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        let mut prices: BTreeMap<(String, String), u128> = BTreeMap::new();
        for item in g("clearing_prices")?.as_arr()? {
            let pair = item.get("pair").ok_or("missing pair")?.as_arr()?;
            prices.insert(
                (
                    pair.first().ok_or("pair[0]")?.as_str()?.to_string(),
                    pair.get(1).ok_or("pair[1]")?.as_str()?.to_string(),
                ),
                item.get("price_fp").ok_or("missing price_fp")?.as_u128()?,
            );
        }
        Ok(Self {
            batch_id: g("batch_id")?.as_i64()?,
            clearing_prices_fp: prices,
            total_base_volume: g("total_base_volume")?.as_u128()?,
            total_quote_volume: g("total_quote_volume")?.as_u128()?,
            state_root: hex_decode(g("state_root")?.as_str()?)?,
            clearing_hash: hex_decode(g("clearing_hash")?.as_str()?)?,
            solver: match v.get("solver") {
                Some(Json::Str(s)) => Some(s.clone()),
                _ => None,
            },
        })
    }
}

/// Construct a receipt for a completed clearing.
#[must_use]
pub fn build_receipt(
    result: &ClearingResult,
    state_root: [u8; 32],
    solver: Option<String>,
) -> ClearingReceipt {
    ClearingReceipt {
        batch_id: result.batch_id,
        clearing_prices_fp: result.clearing_prices_fp.clone(),
        total_base_volume: result.total_base_volume,
        total_quote_volume: result.total_quote_volume,
        state_root: state_root.to_vec(),
        clearing_hash: sha256(&result.state_delta).to_vec(),
        solver,
    }
}

/// Result of a receipt check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationResult {
    /// True when there are no errors.
    pub valid: bool,
    /// Every error found (empty when valid).
    pub errors: Vec<String>,
}

impl VerificationResult {
    fn from_errors(errors: Vec<String>) -> Self {
        Self {
            valid: errors.is_empty(),
            errors,
        }
    }
}

/// Reference checker for clearing claims (SPEC §9).
///
/// Enforces the six rules: linkage, uniform price, limit compliance,
/// conservation, *optimality* (the claimed price must be the volume-maximizing
/// midpoint over the supplied intent set) and *completeness*.
#[must_use]
pub fn verify_receipt(
    receipt: &ClearingReceipt,
    result: &ClearingResult,
    intents_by_id: &BTreeMap<i64, TradingIntent>,
    expected_state_root: &[u8],
) -> VerificationResult {
    let mut errors: Vec<String> = Vec::new();

    if receipt.batch_id != result.batch_id {
        errors.push("batch_id mismatch".into());
    }
    if receipt.clearing_prices_fp != result.clearing_prices_fp {
        errors.push("clearing price mismatch".into());
    }
    if receipt.state_root.as_slice() != expected_state_root {
        errors.push("state root mismatch".into());
    }
    if sha256(&result.state_delta).to_vec() != receipt.clearing_hash {
        errors.push("clearing hash mismatch".into());
    }
    if receipt.total_base_volume != result.total_base_volume {
        errors.push(format!(
            "base volume mismatch: receipt={} result={}",
            receipt.total_base_volume, result.total_base_volume
        ));
    }
    if receipt.total_quote_volume != result.total_quote_volume {
        errors.push(format!(
            "quote volume mismatch: receipt={} result={}",
            receipt.total_quote_volume, result.total_quote_volume
        ));
    }

    // ---- per-execution checks --------------------------------------------
    let mut per_pair_base: BTreeMap<(String, String), (u128, u128)> = BTreeMap::new();
    let mut per_pair_quote: BTreeMap<(String, String), (u128, u128)> = BTreeMap::new();
    let mut filled: BTreeMap<(String, String), Vec<i64>> = BTreeMap::new();

    for ex in &result.executions {
        let pair = ex.asset_pair.clone();
        let Some(&price) = receipt.clearing_prices_fp.get(&pair) else {
            errors.push(format!("execution for {pair:?} has no clearing price"));
            continue;
        };
        if ex.execution_price_fp != price {
            errors.push(format!(
                "non-uniform price on {pair:?}: {} != {price}",
                ex.execution_price_fp
            ));
        }
        match intents_by_id.get(&ex.intent_id) {
            None => {
                // Fail closed: without the intent there is nothing to check the
                // fill's limit against, so an execution for an unknown intent
                // must not pass. (An empty map previously skipped every limit
                // check.)
                errors.push(format!("execution for unknown intent {}", ex.intent_id));
            }
            Some(intent) => {
                if ex.executed_amount == 0 {
                    errors.push(format!("non-positive fill on intent {}", ex.intent_id));
                }
                let limit = limit_price_fp(intent);
                if ex.action == Action::Buy {
                    if price > limit {
                        errors.push(format!("buy intent {} filled above limit", ex.intent_id));
                    }
                } else if price < limit {
                    errors.push(format!("sell intent {} filled below limit", ex.intent_id));
                }
            }
        }
        let base_entry = per_pair_base.entry(pair.clone()).or_insert((0, 0));
        let quote_entry = per_pair_quote.entry(pair.clone()).or_insert((0, 0));
        if ex.action == Action::Buy {
            base_entry.0 = base_entry.0.saturating_add(ex.executed_amount);
            quote_entry.0 = quote_entry.0.saturating_add(ex.quote_amount);
        } else {
            base_entry.1 = base_entry.1.saturating_add(ex.executed_amount);
            quote_entry.1 = quote_entry.1.saturating_add(ex.quote_amount);
        }
        filled.entry(pair).or_default().push(ex.intent_id);
    }

    for (pair, (buys, sells)) in &per_pair_base {
        if buys != sells {
            errors.push(format!(
                "base imbalance on {pair:?}: buys={buys} sells={sells}"
            ));
        }
    }
    for (pair, (debits, credits)) in &per_pair_quote {
        if debits != credits {
            errors.push(format!(
                "quote imbalance on {pair:?}: debits={debits} credits={credits}"
            ));
        }
    }

    // Volume totals must equal what the executions actually add up to.
    let sum_base: u128 = per_pair_base
        .values()
        .map(|(buys, _)| *buys)
        .fold(0u128, u128::saturating_add);
    let sum_quote: u128 = per_pair_quote
        .values()
        .map(|(debits, _)| *debits)
        .fold(0u128, u128::saturating_add);
    if receipt.total_base_volume != sum_base {
        errors.push(format!(
            "base volume total {} != executions {sum_base}",
            receipt.total_base_volume
        ));
    }
    if receipt.total_quote_volume != sum_quote {
        errors.push(format!(
            "quote volume total {} != executions {sum_quote}",
            receipt.total_quote_volume
        ));
    }

    // ---- optimality + completeness ---------------------------------------
    let mut all_pairs: std::collections::BTreeSet<(String, String)> =
        receipt.clearing_prices_fp.keys().cloned().collect();
    all_pairs.extend(per_pair_base.keys().cloned());
    for intent in intents_by_id.values() {
        all_pairs.insert(intent.asset_pair.clone());
    }

    for pair in &all_pairs {
        let claimed = receipt.clearing_prices_fp.get(pair).copied();
        let buys: Vec<(u128, &TradingIntent)> = intents_by_id
            .values()
            .filter(|i| &i.asset_pair == pair && i.action == Action::Buy)
            .map(|i| (limit_price_fp(i), i))
            .collect();
        let sells: Vec<(u128, &TradingIntent)> = intents_by_id
            .values()
            .filter(|i| &i.asset_pair == pair && i.action != Action::Buy)
            .map(|i| (limit_price_fp(i), i))
            .collect();
        if buys.is_empty() || sells.is_empty() {
            continue;
        }
        let best_price = best_price(&buys, &sells);
        match (best_price, claimed) {
            (None, Some(_)) => {
                errors.push(format!(
                    "clearing price on {pair:?} claimed for non-crossing book"
                ));
            }
            (None, None) => {}
            (Some(_), None) => {
                errors.push(format!("crossing book on {pair:?} has no clearing price"));
            }
            (Some(best), Some(claimed_price)) => {
                if claimed_price != best {
                    errors.push(format!(
                        "clearing price on {pair:?} is not volume-maximizing: \
                         claimed={claimed_price} best={best}"
                    ));
                }
                // completeness
                let matched = per_pair_base.get(pair).map_or(0, |(_, s)| *s);
                let min_sell = sells.iter().map(|(l, _)| *l).min().unwrap_or(u128::MAX);
                let crossing_buy = buys.iter().any(|(l, _)| *l >= min_sell);
                if matched == 0 && crossing_buy {
                    errors.push(format!("crossing book on {pair:?} produced no executions"));
                }
                let buy_vol: u128 = buys
                    .iter()
                    .filter(|(l, _)| *l > claimed_price)
                    .map(|(_, i)| i.min_amount_out)
                    .fold(0u128, u128::saturating_add);
                if let Some(filled_ids) = filled.get(pair) {
                    for (limit, i) in &buys {
                        if !filled_ids.contains(&i.intent_id)
                            && *limit > claimed_price
                            && buy_vol > matched
                        {
                            errors.push(format!(
                                "buy intent {} with limit above clearing price left unfilled",
                                i.intent_id
                            ));
                        }
                    }
                }
            }
        }
    }

    VerificationResult::from_errors(errors)
}

/// Reference volume-maximizing price (same rule as `clearing::find_clearing_price`).
#[must_use]
pub fn best_price(
    buys: &[(u128, &TradingIntent)],
    sells: &[(u128, &TradingIntent)],
) -> Option<u128> {
    use crate::clearing::PricedIntent;
    let priced_buys: Vec<PricedIntent> = buys
        .iter()
        .map(|(limit, i)| PricedIntent {
            limit_fp: *limit,
            intent: (*i).clone(),
        })
        .collect();
    let priced_sells: Vec<PricedIntent> = sells
        .iter()
        .map(|(limit, i)| PricedIntent {
            limit_fp: *limit,
            intent: (*i).clone(),
        })
        .collect();
    crate::clearing::find_clearing_price(&priced_buys, &priced_sells)
}
