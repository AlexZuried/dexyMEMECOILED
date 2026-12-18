//! Clearing capabilities: the right to clear one batch, at one sealed price.
//!
//! Byte-compatible with the pure-hash parts of
//! `apex_protocol/core/crypto/capability.py`: the payload encoding, the
//! `-ID` commitment, the price-seal binding, and the one-shot registry
//! bookkeeping.
//!
//! Signature production/verification (Ed25519) is deliberately **not** in this
//! crate yet: it is the one primitive that would need a dependency or a large
//! in-tree implementation.  The signature field is carried and committed to,
//! so a capability minted on the Python side verifies its *structure* here
//! and the signature check plugs in without touching any digest.

use std::collections::BTreeMap;

use crate::certificate::verify_price_seal;
use crate::commit::domain_hash_raw;
use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode};

/// Domain tag for the capability payload and its id commitment.
pub const CAPABILITY_TAG: &str = "APEX-CLEARING-CAP";

/// A bearer capability to clear one batch at one sealed price.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearingCapability {
    /// Batch this capability clears.
    pub batch_id: i64,
    /// Batch root it binds (`Batch.hash()` or the attestation root).
    pub batch_root: Vec<u8>,
    /// The asset pair (base, quote).
    pub asset_pair: (String, String),
    /// Fixed-point clearing price.
    pub price_fp: u128,
    /// `seal(PRICE_SEAL_TAG, {"pair": [...], "price_fp": ...})`.
    pub price_seal: Vec<u8>,
    /// Solver address that won the right.
    pub winner: String,
    /// Draw beacon that selected the winner.
    pub draw_beacon: Vec<u8>,
    /// Last batch id at which the capability may be consumed.
    pub expiry_batch: i64,
    /// Hex Ed25519 signature over `payload()`, by `winner`.
    pub signature: String,
}

impl ClearingCapability {
    /// Canonical signing payload (matches Python `payload()`).
    ///
    /// `{"domain": "APEX-CLEARING-CAP", "batch_id", "batch_root" (hex),
    /// "asset_pair", "price_fp", "price_seal" (hex), "winner",
    /// "draw_beacon" (hex), "expiry_batch"}`.
    #[must_use]
    pub fn payload(&self) -> Vec<u8> {
        let doc = Json::obj(vec![
            ("domain", Json::str(CAPABILITY_TAG)),
            ("batch_id", Json::i64(self.batch_id)),
            ("batch_root", Json::str(&hex_encode(&self.batch_root))),
            (
                "asset_pair",
                Json::arr(vec![
                    Json::str(&self.asset_pair.0),
                    Json::str(&self.asset_pair.1),
                ]),
            ),
            ("price_fp", Json::u128(self.price_fp)),
            ("price_seal", Json::str(&hex_encode(&self.price_seal))),
            ("winner", Json::str(&self.winner)),
            ("draw_beacon", Json::str(&hex_encode(&self.draw_beacon))),
            ("expiry_batch", Json::i64(self.expiry_batch)),
        ]);
        doc.canonical()
    }

    /// The capability id: `domain_hash("APEX-CLEARING-CAP-ID", payload)`.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        domain_hash_raw(&format!("{CAPABILITY_TAG}-ID"), &[&self.payload()])
    }

    /// Price-seal half of capability verification (the signature half is the
    /// caller's Ed25519 layer).
    ///
    /// Returns `Ok(())` when `price_seal` is the seal of
    /// `{"pair": [base, quote], "price_fp": price_fp}` under the price-seal
    /// tag.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the seal is malformed or does not bind this pair
    /// and price.
    pub fn verify_price_seal(&self) -> Result<(), String> {
        if self.price_seal.len() != 32 {
            return Err("price_seal must be 32 bytes".into());
        }
        let mut seal = [0u8; 32];
        seal.copy_from_slice(&self.price_seal);
        if verify_price_seal(
            (&self.asset_pair.0, &self.asset_pair.1),
            self.price_fp,
            &seal,
        ) {
            Ok(())
        } else {
            Err("price seal does not open for this pair and price".into())
        }
    }

    /// True when `batch_id` is past the expiry batch.
    #[must_use]
    pub fn is_expired(&self, batch_id: i64) -> bool {
        batch_id > self.expiry_batch
    }

    /// Canonical dict (matches Python `to_dict`).
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            ("batch_root", Json::str(&hex_encode(&self.batch_root))),
            (
                "asset_pair",
                Json::arr(vec![
                    Json::str(&self.asset_pair.0),
                    Json::str(&self.asset_pair.1),
                ]),
            ),
            ("price_fp", Json::u128(self.price_fp)),
            ("price_seal", Json::str(&hex_encode(&self.price_seal))),
            ("winner", Json::str(&self.winner)),
            ("draw_beacon", Json::str(&hex_encode(&self.draw_beacon))),
            ("expiry_batch", Json::i64(self.expiry_batch)),
            ("signature", Json::str(&self.signature)),
        ])
    }

    /// Parse from the canonical dict.
    ///
    /// # Errors
    ///
    /// Returns `Err` on a missing field, a malformed hex string, or a
    /// wrong-length asset pair.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let g = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        let pair = g("asset_pair")?.as_arr()?;
        if pair.len() != 2 {
            return Err("asset_pair must have two entries".into());
        }
        let signature = match v.get("signature") {
            Some(Json::Str(s)) => s.clone(),
            _ => String::new(),
        };
        Ok(Self {
            batch_id: g("batch_id")?.as_i64()?,
            batch_root: hex_decode(g("batch_root")?.as_str()?)?,
            asset_pair: (
                pair.first().ok_or("asset_pair[0]")?.as_str()?.to_string(),
                pair.get(1).ok_or("asset_pair[1]")?.as_str()?.to_string(),
            ),
            price_fp: g("price_fp")?.as_u128()?,
            price_seal: hex_decode(g("price_seal")?.as_str()?)?,
            winner: g("winner")?.as_str()?.to_string(),
            draw_beacon: hex_decode(g("draw_beacon")?.as_str()?)?,
            expiry_batch: g("expiry_batch")?.as_i64()?,
            signature,
        })
    }
}

/// In-memory registry: minted -> consumed, exactly once.
///
/// Mirrors Python `CapabilityRegistry`: a capability is consumed by the first
/// clearing witness presented with it.  One-shotness is the whole liveness
/// rule of the clearing market — no challenge window, no watcher.
#[derive(Clone, Debug, Default)]
pub struct CapabilityRegistry {
    issued: BTreeMap<[u8; 32], ClearingCapability>,
    consumed: BTreeMap<[u8; 32], Vec<u8>>,
}

impl CapabilityRegistry {
    /// New empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a capability.  `Err` on an invalid seal or a duplicate.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the capability's price seal does not verify, or
    /// when the same capability id is already registered.
    pub fn register(&mut self, cap: ClearingCapability) -> Result<(), String> {
        cap.verify_price_seal()?;
        let cid = cap.commitment();
        if self.issued.contains_key(&cid) {
            return Err("duplicate capability".into());
        }
        self.issued.insert(cid, cap);
        Ok(())
    }

    /// Consume a capability with a witness.  One-shot: a second call fails.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the capability is invalid, unknown, already
    /// consumed, or the witness is empty.
    pub fn consume(&mut self, cap: &ClearingCapability, witness: &[u8]) -> Result<(), String> {
        cap.verify_price_seal()?;
        let cid = cap.commitment();
        if !self.issued.contains_key(&cid) {
            return Err("unknown capability".into());
        }
        if self.consumed.contains_key(&cid) {
            return Err("capability already consumed".into());
        }
        if witness.is_empty() {
            return Err("empty witness".into());
        }
        self.consumed.insert(cid, witness.to_vec());
        Ok(())
    }

    /// Whether the capability has been consumed.
    #[must_use]
    pub fn is_consumed(&self, cap: &ClearingCapability) -> bool {
        self.consumed.contains_key(&cap.commitment())
    }

    /// The witness a consumed capability was spent with, if any.
    #[must_use]
    pub fn witness_for(&self, cap: &ClearingCapability) -> Option<&[u8]> {
        self.consumed.get(&cap.commitment()).map(Vec::as_slice)
    }
}
