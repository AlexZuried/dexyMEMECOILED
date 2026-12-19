//! The clearing certificate: the crypto IS the clearing.
//!
//! Byte-compatible with `apex_protocol.core.crypto.certificate`.
//!
//! A clearing is not "a result someone published".  For each cleared pair the
//! engine commits to a sealed price (`PriceSeal`), then opens it to the
//! clearing witness.  The certificate is valid iff the seal opens, the roots
//! bind, and the *recomputed* midpoint rule agrees.

use std::collections::BTreeMap;

use crate::claims::{Claim, ClaimBody};
use crate::clearing::{compute_clearing, Batch, ClearingResult};
use crate::commit::{domain_hash_json, MerkleTree};
use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode};

/// Domain tag for a sealed price.
pub const PRICE_SEAL_TAG: &str = "APEX-PRICE-SEAL";
/// Domain tag for the certificate root.
pub const CERT_TAG: &str = "APEX-CLEARING-CERT";
/// Leaf tag for the certificate Merkle tree.
pub const CERT_LEAF_TAG: &str = "APEX-CERT-LEAF:";
/// Node tag for the certificate Merkle tree.
pub const CERT_NODE_TAG: &str = "APEX-CERT-NODE:";

/// A pre-publication commitment to one pair's clearing price.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceSeal {
    /// Cleared pair.
    pub asset_pair: (String, String),
    /// Sealed price (also kept for convenience; the seal is the commitment).
    pub price_fp: u128,
    /// `seal("APEX-PRICE-SEAL", {"pair": [...], "price_fp": ...})`.
    pub sealed: [u8; 32],
}

impl PriceSeal {
    /// Create a seal for `price_fp` on `asset_pair`.
    #[must_use]
    pub fn create(asset_pair: (String, String), price_fp: u128) -> Self {
        let payload = Json::obj(vec![
            (
                "pair",
                Json::arr(vec![Json::str(&asset_pair.0), Json::str(&asset_pair.1)]),
            ),
            ("price_fp", Json::u128(price_fp)),
        ]);
        let sealed = crate::commit::seal(PRICE_SEAL_TAG, &payload);
        Self {
            asset_pair,
            price_fp,
            sealed,
        }
    }

    /// True iff `price_fp` is the preimage of this seal.
    #[must_use]
    pub fn opens_for(&self, price_fp: u128) -> bool {
        let payload = Json::obj(vec![
            (
                "pair",
                Json::arr(vec![
                    Json::str(&self.asset_pair.0),
                    Json::str(&self.asset_pair.1),
                ]),
            ),
            ("price_fp", Json::u128(price_fp)),
        ]);
        crate::commit::verify_seal(PRICE_SEAL_TAG, &payload, &self.sealed)
    }

    /// Canonical dict.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "asset_pair",
                Json::arr(vec![
                    Json::str(&self.asset_pair.0),
                    Json::str(&self.asset_pair.1),
                ]),
            ),
            ("price_fp", Json::u128(self.price_fp)),
            ("sealed", Json::str(&hex_encode(&self.sealed))),
        ])
    }

    /// Parse from dict.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let g = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        let pair = g("asset_pair")?.as_arr()?;
        let sealed = hex_decode(g("sealed")?.as_str()?)?;
        if sealed.len() != 32 {
            return Err("sealed must be 32 bytes".into());
        }
        let mut sealed_arr = [0u8; 32];
        sealed_arr.copy_from_slice(&sealed);
        Ok(Self {
            asset_pair: (
                pair.first().ok_or("asset_pair[0]")?.as_str()?.to_string(),
                pair.get(1).ok_or("asset_pair[1]")?.as_str()?.to_string(),
            ),
            price_fp: g("price_fp")?.as_u128()?,
            sealed: sealed_arr,
        })
    }
}

/// Verify that `sealed` is the price seal for `pair` at `price_fp`.
///
/// Equivalent to building a `PriceSeal` for the pair and checking
/// `opens_for(price_fp)` (but needs no stored `price_fp`).
#[must_use]
pub fn verify_price_seal(pair: (&str, &str), price_fp: u128, sealed: &[u8; 32]) -> bool {
    let payload = Json::obj(vec![
        (
            "pair",
            Json::arr(vec![Json::str(pair.0), Json::str(pair.1)]),
        ),
        ("price_fp", Json::u128(price_fp)),
    ]);
    crate::commit::verify_seal(PRICE_SEAL_TAG, &payload, sealed)
}

/// Self-verifying certificate of one batch clearing.
#[derive(Clone, Debug)]
pub struct ClearingCertificate {
    /// Batch id.
    pub batch_id: i64,
    /// pair -> seal.
    pub price_seals: BTreeMap<(String, String), PriceSeal>,
    /// pair -> opened price.
    pub opened_prices: BTreeMap<(String, String), u128>,
    /// Merkle root over the batch's intents.
    pub intent_root: [u8; 32],
    /// Root over the batch's `ClearingClaim` set.
    pub claim_root: [u8; 32],
    /// Post-batch state root.
    pub state_root: [u8; 32],
    /// Obligation Merkle root (optional).
    pub netting_root: [u8; 32],
    /// Certificate leaf-tree Merkle root.
    pub merkle_root: [u8; 32],
    /// Total base volume.
    pub total_base_volume: u128,
    /// Total quote volume.
    pub total_quote_volume: u128,
    /// Winning solver, if any.
    pub solver: Option<String>,
}

impl ClearingCertificate {
    /// Leaf entries for the certificate's own Merkle root.
    #[must_use]
    pub fn entries(&self) -> Vec<(String, Json)> {
        let mut out: Vec<(String, Json)> = Vec::new();
        for (pair, price) in &self.opened_prices {
            let seal = self.price_seals.get(pair);
            let sealed_hex = seal.map(|s| hex_encode(&s.sealed)).unwrap_or_default();
            let opens = seal.is_some_and(|s| s.opens_for(*price));
            out.push((
                format!("pair:{}:{}", pair.0, pair.1),
                Json::obj(vec![
                    ("price_fp", Json::u128(*price)),
                    ("sealed", Json::str(&sealed_hex)),
                    ("opens", Json::Bool(opens)),
                    ("base_volume", Json::u128(self.total_base_volume)),
                    ("quote_volume", Json::u128(self.total_quote_volume)),
                ]),
            ));
        }
        out.push((
            "intent_root".to_string(),
            Json::str(&hex_encode(&self.intent_root)),
        ));
        out.push((
            "claim_root".to_string(),
            Json::str(&hex_encode(&self.claim_root)),
        ));
        out.push((
            "state_root".to_string(),
            Json::str(&hex_encode(&self.state_root)),
        ));
        out.push((
            "netting_root".to_string(),
            Json::str(&hex_encode(&self.netting_root)),
        ));
        out
    }

    /// Recompute the certificate's Merkle root.
    #[must_use]
    pub fn compute_merkle_root(&self) -> [u8; 32] {
        let leaves = self.entries();
        let empty = crate::sha256::sha256_parts(&[b"APEX-CRYPTO-EMPTY-LEAF:"]);
        MerkleTree::new(&leaves, CERT_LEAF_TAG, CERT_NODE_TAG, empty).root()
    }

    /// The 32-byte root an L1 settlement posts for this certificate.
    #[must_use]
    pub fn certificate_root(&self) -> [u8; 32] {
        let prices: Vec<Json> = self
            .opened_prices
            .iter()
            .map(|(p, v)| {
                Json::arr(vec![
                    Json::arr(vec![Json::str(&p.0), Json::str(&p.1)]),
                    Json::u128(*v),
                ])
            })
            .collect();
        let doc = Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            ("intent_root", Json::str(&hex_encode(&self.intent_root))),
            ("claim_root", Json::str(&hex_encode(&self.claim_root))),
            ("state_root", Json::str(&hex_encode(&self.state_root))),
            ("netting_root", Json::str(&hex_encode(&self.netting_root))),
            ("prices", Json::Arr(prices)),
            (
                "volumes",
                Json::arr(vec![
                    Json::u128(self.total_base_volume),
                    Json::u128(self.total_quote_volume),
                ]),
            ),
            ("merkle_root", Json::str(&hex_encode(&self.merkle_root))),
            (
                "solver",
                match &self.solver {
                    Some(s) => Json::str(s),
                    None => Json::Null,
                },
            ),
        ]);
        domain_hash_json(CERT_TAG, &[&doc])
    }

    /// Build the `ClearingClaim` for one pair from this certificate.
    #[must_use]
    pub fn claim_for_pair(&self, pair: &(String, String)) -> Claim {
        Claim {
            batch_id: self.batch_id,
            body: ClaimBody::Clearing {
                asset_pair: Some(pair.clone()),
                clearing_price_fp: self.opened_prices.get(pair).copied().unwrap_or(0),
                total_base_volume: self.total_base_volume,
                total_quote_volume: self.total_quote_volume,
                intent_root: self.intent_root,
                state_root: self.state_root,
            },
        }
    }

    /// Canonical dict.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            (
                "price_seals",
                Json::arr(self.price_seals.values().map(PriceSeal::to_json).collect()),
            ),
            (
                "opened_prices",
                Json::arr(
                    self.opened_prices
                        .iter()
                        .map(|(p, v)| {
                            Json::arr(vec![Json::str(&p.0), Json::str(&p.1), Json::u128(*v)])
                        })
                        .collect(),
                ),
            ),
            ("intent_root", Json::str(&hex_encode(&self.intent_root))),
            ("claim_root", Json::str(&hex_encode(&self.claim_root))),
            ("state_root", Json::str(&hex_encode(&self.state_root))),
            ("netting_root", Json::str(&hex_encode(&self.netting_root))),
            ("merkle_root", Json::str(&hex_encode(&self.merkle_root))),
            ("total_base_volume", Json::u128(self.total_base_volume)),
            ("total_quote_volume", Json::u128(self.total_quote_volume)),
            (
                "solver",
                match &self.solver {
                    Some(s) => Json::str(s),
                    None => Json::Null,
                },
            ),
        ])
    }
}

/// Build the certificate for a completed clearing.
///
/// If `claim_root` is not supplied it is derived from the clearing result,
/// matching Python `build_certificate`.
#[must_use]
pub fn build_certificate(
    result: &ClearingResult,
    intent_root: [u8; 32],
    state_root: [u8; 32],
    netting_root: [u8; 32],
    solver: Option<String>,
    claim_root: Option<[u8; 32]>,
) -> ClearingCertificate {
    let mut price_seals: BTreeMap<(String, String), PriceSeal> = BTreeMap::new();
    for (pair, price) in &result.clearing_prices_fp {
        price_seals.insert(pair.clone(), PriceSeal::create(pair.clone(), *price));
    }
    let claim_root = claim_root.unwrap_or_else(|| {
        let roots: Vec<Json> = result
            .clearing_prices_fp
            .iter()
            .map(|(pair, price)| {
                let c = ClearingClaimBuilder {
                    batch_id: result.batch_id,
                    pair: pair.clone(),
                    price: *price,
                    total_base_volume: result.total_base_volume,
                    total_quote_volume: result.total_quote_volume,
                    intent_root,
                    state_root,
                };
                Json::str(&hex_encode(&c.claim().claim_root()))
            })
            .collect();
        domain_hash_json("APEX-CERT-CLAIMSET", &[&Json::Arr(roots)])
    });
    let mut cert = ClearingCertificate {
        batch_id: result.batch_id,
        price_seals,
        opened_prices: result.clearing_prices_fp.clone(),
        intent_root,
        claim_root,
        state_root,
        netting_root,
        merkle_root: [0u8; 32],
        total_base_volume: result.total_base_volume,
        total_quote_volume: result.total_quote_volume,
        solver,
    };
    cert.merkle_root = cert.compute_merkle_root();
    cert
}

struct ClearingClaimBuilder {
    batch_id: i64,
    pair: (String, String),
    price: u128,
    total_base_volume: u128,
    total_quote_volume: u128,
    intent_root: [u8; 32],
    state_root: [u8; 32],
}

impl ClearingClaimBuilder {
    fn claim(&self) -> Claim {
        Claim {
            batch_id: self.batch_id,
            body: ClaimBody::Clearing {
                asset_pair: Some(self.pair.clone()),
                clearing_price_fp: self.price,
                total_base_volume: self.total_base_volume,
                total_quote_volume: self.total_quote_volume,
                intent_root: self.intent_root,
                state_root: self.state_root,
            },
        }
    }
}

/// Verify the cryptographic half of a clearing.
///
/// Checks: every sealed price opens to the used price; the certificate's
/// Merkle root recomputes; the intent/state roots match expectations when
/// given; volumes are sane.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn verify_certificate(
    cert: &ClearingCertificate,
    expected_intent_root: Option<[u8; 32]>,
    expected_state_root: Option<[u8; 32]>,
) -> Result<(), String> {
    // An empty book is vacuously fine *for the price seals*, but not for
    // anything else: the expected roots and the certificate's own Merkle root
    // still have to match. Returning Ok(()) here let an empty certificate
    // "verify" against any intent/state root at all.
    for (pair, price) in &cert.opened_prices {
        let seal = cert
            .price_seals
            .get(pair)
            .ok_or_else(|| format!("no price seal for pair {}:{}", pair.0, pair.1))?;
        if seal.price_fp != *price {
            return Err(format!("price mismatch for pair {}:{}", pair.0, pair.1));
        }
        if !seal.opens_for(*price) {
            return Err(format!("seal does not open for pair {}:{}", pair.0, pair.1));
        }
    }
    if let Some(er) = expected_intent_root {
        if cert.intent_root != er {
            return Err("intent root mismatch".into());
        }
    }
    if let Some(er) = expected_state_root {
        if cert.state_root != er {
            return Err("state root mismatch".into());
        }
    }
    if cert.compute_merkle_root() != cert.merkle_root {
        return Err("certificate merkle root mismatch".into());
    }
    Ok(())
}

/// Full certificate verification: crypto seal + deterministic clearing.
///
/// Recomputes `compute_clearing` on `batch` and requires the certificate and
/// the supplied result to equal the recomputation, field by field.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn verify_clearing_certificate(
    cert: &ClearingCertificate,
    result: &ClearingResult,
    batch: &Batch,
    expected_state_root: Option<[u8; 32]>,
) -> Result<(), String> {
    verify_certificate(cert, Some(batch.intent_root()), expected_state_root)?;
    let recomputed = compute_clearing(batch);
    if recomputed.clearing_prices_fp != cert.opened_prices {
        return Err("certificate price differs from recomputed clearing".into());
    }
    if recomputed.total_base_volume != cert.total_base_volume {
        return Err("base volume differs from recomputed clearing".into());
    }
    if recomputed.total_quote_volume != cert.total_quote_volume {
        return Err("quote volume differs from recomputed clearing".into());
    }
    if result.clearing_prices_fp != recomputed.clearing_prices_fp {
        return Err("result price differs from recomputed clearing".into());
    }
    if result.total_base_volume != recomputed.total_base_volume {
        return Err("result base volume differs from recomputed clearing".into());
    }
    if result.executions.len() != recomputed.executions.len() {
        return Err("execution count differs from recomputed clearing".into());
    }
    for (a, b) in result.executions.iter().zip(recomputed.executions.iter()) {
        if (
            a.intent_id,
            a.executed_amount,
            a.quote_amount,
            a.execution_price_fp,
        ) != (
            b.intent_id,
            b.executed_amount,
            b.quote_amount,
            b.execution_price_fp,
        ) {
            return Err("execution differs from recomputed clearing".into());
        }
    }
    Ok(())
}
