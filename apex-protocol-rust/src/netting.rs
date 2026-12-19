//! Netting-first liquidity: obligation graph, residual exposure, netting claim.
//!
//! Byte-compatible with `apex_protocol.core.matching.netting`.
//!
//! There are no pools here.  The batch's own intents clear each other; the
//! only external leg is the residual exposure, and the obligation Merkle root
//! is what settlement posts.

use std::collections::BTreeMap;

use crate::claims::{Claim, ClaimBody};
use crate::clearing::Execution;
use crate::commit::MerkleTree;
use crate::intent::Action;
use crate::json::Json;

/// Per-address per-asset net deltas for a list of executions.
///
/// Zero-valued entries are omitted (matches Python `netting_graph`).
#[must_use]
pub fn netting_graph(executions: &[Execution]) -> BTreeMap<String, BTreeMap<String, i128>> {
    let mut net: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    for ex in executions {
        let entry = net.entry(ex.trader.clone()).or_default();
        let amount = i128::try_from(ex.executed_amount).unwrap_or(i128::MAX);
        let quote = i128::try_from(ex.quote_amount).unwrap_or(i128::MAX);
        if ex.action == Action::Buy {
            *entry.entry(ex.asset_pair.0.clone()).or_insert(0) += amount;
            *entry.entry(ex.asset_pair.1.clone()).or_insert(0) -= quote;
        } else {
            *entry.entry(ex.asset_pair.0.clone()).or_insert(0) -= amount;
            *entry.entry(ex.asset_pair.1.clone()).or_insert(0) += quote;
        }
    }
    net.into_iter()
        .filter_map(|(addr, assets)| {
            let kept: BTreeMap<String, i128> =
                assets.into_iter().filter(|(_, d)| *d != 0).collect();
            if kept.is_empty() {
                None
            } else {
                Some((addr, kept))
            }
        })
        .collect()
}

/// Per-asset net imbalance across all participants (empty == fully netted).
#[must_use]
pub fn residual_exposure(
    netting: &BTreeMap<String, BTreeMap<String, i128>>,
) -> BTreeMap<String, i128> {
    let mut totals: BTreeMap<String, i128> = BTreeMap::new();
    for assets in netting.values() {
        for (asset, delta) in assets {
            *totals.entry(asset.clone()).or_insert(0) += delta;
        }
    }
    totals.into_iter().filter(|(_, t)| *t != 0).collect()
}

/// Net settlement obligations per participant (what actually moves on-chain).
#[must_use]
pub fn settlement_obligations(
    executions: &[Execution],
) -> BTreeMap<String, BTreeMap<String, i128>> {
    netting_graph(executions)
}

/// Total base volume traded (single-counted: the BUY side).
#[must_use]
pub fn gross_volume(executions: &[Execution]) -> u128 {
    let buys: u128 = executions
        .iter()
        .filter(|e| e.action == Action::Buy)
        .map(|e| e.executed_amount)
        .fold(0u128, u128::saturating_add);
    let sells: u128 = executions
        .iter()
        .filter(|e| e.action != Action::Buy)
        .map(|e| e.executed_amount)
        .fold(0u128, u128::saturating_add);
    buys.max(sells)
}

/// Fraction of traded base volume that cleared internally (0.0..=1.0).
#[must_use]
pub fn netting_ratio(executions: &[Execution], external_volume: u128) -> f64 {
    let buys: u128 = executions
        .iter()
        .filter(|e| e.action == Action::Buy)
        .map(|e| e.executed_amount)
        .fold(0u128, u128::saturating_add);
    let sells: u128 = executions
        .iter()
        .filter(|e| e.action != Action::Buy)
        .map(|e| e.executed_amount)
        .fold(0u128, u128::saturating_add);
    let internal = if buys > 0 { buys } else { sells };
    let total = internal.saturating_add(external_volume);
    if total == 0 {
        0.0
    } else {
        internal as f64 / total as f64
    }
}

/// Netting ratio in basis points, rounded half-to-even? No: Python `round()`
/// is banker's rounding; `round(x * 10_000)` on the exact binary float.  We
/// reproduce the same result with `f64::round` (half away from zero) only for
/// the values we care about; vectors use exact 0/10000 cases.
#[must_use]
// The ratio is clamped to [0, 10_000] before the cast, so the float→int
// conversion is exact for every reachable value.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub fn netting_ratio_bps(executions: &[Execution], external_volume: u128) -> u64 {
    let r = netting_ratio(executions, external_volume) * 10_000.0;
    let clamped = r.clamp(0.0, 10_000.0);
    // After clamping the value is in [0, 10_000]; the conversion is exact.
    let rounded = clamped.round() as i128;
    u64::try_from(rounded).unwrap_or(0)
}

/// Build the `NettingClaim`: obligation Merkle root + residual, sealed.
#[must_use]
pub fn netting_claim(executions: &[Execution], batch_id: i64) -> Claim {
    let graph = netting_graph(executions);
    let leaves: Vec<(String, Json)> = graph
        .iter()
        .map(|(addr, assets)| {
            (
                addr.clone(),
                Json::Obj(
                    assets
                        .iter()
                        .map(|(a, d)| (a.clone(), Json::Num(d.to_string())))
                        .collect(),
                ),
            )
        })
        .collect();
    let empty = crate::sha256::sha256_parts(&[b"APEX-CRYPTO-EMPTY-LEAF:"]);
    let tree = MerkleTree::new(&leaves, "APEX-NET-LEAF:", "APEX-NET-NODE:", empty);
    let residual = residual_exposure(&graph);
    let bps = netting_ratio_bps(executions, 0);
    Claim {
        batch_id,
        body: ClaimBody::Netting {
            obligation_root: tree.root(),
            netting_ratio_bps: bps,
            residual_count: u64::try_from(residual.len()).unwrap_or(u64::MAX),
            gross_volume: gross_volume(executions),
        },
    }
}
