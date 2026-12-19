//! Claims: the self-verifying proof-of-behaviour object, one per core function.
//!
//! Byte-compatible with `apex_protocol.core.crypto.claims`.  A claim's
//! `claim_root` is `domain_hash("APEX-CLAIM-ROOT", signing_payload)` where
//! `signing_payload = canonical({"domain": "APEX-CLAIM", "kind", "batch_id", "body"})`.

use crate::commit::{domain_hash_json, verify_seal};
use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode};

/// Domain tag for the claim payload.
pub const CLAIM_TAG: &str = "APEX-CLAIM";
/// Domain tag for a claim root.
pub const CLAIM_ROOT_TAG: &str = "APEX-CLAIM-ROOT";

/// Structural claim body variants (one per core function).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimBody {
    /// Ordering: the L1 anchor + committee draw for one slot.
    Slot {
        /// L1 block height.
        l1_height: i64,
        /// L1 block hash (hex).
        l1_hash: String,
        /// Derived slot id.
        slot_id: u64,
        /// Committee rotation seed.
        committee_seed: u64,
        /// Batch window length in milliseconds.
        window_ms: u64,
    },
    /// Encryption: commitment to one sealed envelope.
    Envelope {
        /// Slot the envelope is sealed for.
        slot_id: u64,
        /// SHA-256 of the plaintext payload.
        commitment: [u8; 32],
        /// Nonce (hex, >= 16 bytes).
        nonce_hex: String,
        /// Submitter address.
        trader: String,
    },
    /// Intent: the signed intent, hashed.
    Intent {
        /// `TradingIntent::hash()`.
        intent_hash: [u8; 32],
        /// Trader address.
        trader: String,
        /// Trader's signature over the intent.
        intent_signature: String,
    },
    /// Clearing: uniform price + volumes + roots.
    Clearing {
        /// Cleared asset pair (empty for none).
        asset_pair: Option<(String, String)>,
        /// Uniform clearing price (fixed point).
        clearing_price_fp: u128,
        /// Base volume across the batch.
        total_base_volume: u128,
        /// Quote volume across the batch.
        total_quote_volume: u128,
        /// Merkle root over the batch's intents.
        intent_root: [u8; 32],
        /// Post-batch state root.
        state_root: [u8; 32],
    },
    /// Netting: obligation root + residual exposure.
    Netting {
        /// Merkle root over settlement obligations.
        obligation_root: [u8; 32],
        /// Internal netting ratio in basis points (0..=10000).
        netting_ratio_bps: u64,
        /// Number of assets with residual exposure.
        residual_count: u64,
        /// Gross base volume traded.
        gross_volume: u128,
    },
    /// Solver competition: capability id + draw beacon + payment.
    Solver {
        /// `ClearingCapability::commitment()`.
        capability_id: [u8; 32],
        /// Draw beacon for tie-breaking/rotation.
        draw_beacon: [u8; 32],
        /// Winning solver address (also the signer).
        winner: String,
        /// Payment in fixed point.
        payment_fp: u128,
    },
    /// State: a batch transition between two roots.
    State {
        /// Pre-batch state root (may be empty for the first batch).
        previous_root: Option<[u8; 32]>,
        /// Post-batch state root.
        new_root: [u8; 32],
        /// Domain hash of the serialized delta.
        delta_hash: [u8; 32],
        /// State Merkle root after the batch.
        merkle_root: [u8; 32],
    },
    /// Receipt: binds every earlier claim root in the chain.
    Receipt {
        /// Ordered component claim roots.
        component_roots: Vec<[u8; 32]>,
    },
}

/// A claim: immutable, hashable, attributable statement of fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// `batch_id` the claim belongs to (`-1` for slot/envelope claims).
    pub batch_id: i64,
    /// Claim body.
    pub body: ClaimBody,
}

impl Claim {
    /// Claim kind string (`SLOT`, `ENVELOPE`, ...).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self.body {
            ClaimBody::Slot { .. } => "SLOT",
            ClaimBody::Envelope { .. } => "ENVELOPE",
            ClaimBody::Intent { .. } => "INTENT",
            ClaimBody::Clearing { .. } => "CLEARING",
            ClaimBody::Netting { .. } => "NETTING",
            ClaimBody::Solver { .. } => "SOLVER",
            ClaimBody::State { .. } => "STATE",
            ClaimBody::Receipt { .. } => "RECEIPT",
        }
    }

    /// Canonical JSON body.
    #[must_use]
    pub fn body_json(&self) -> Json {
        match &self.body {
            ClaimBody::Slot {
                l1_height,
                l1_hash,
                slot_id,
                committee_seed,
                window_ms,
            } => Json::obj(vec![
                ("l1_height", Json::i64(*l1_height)),
                ("l1_hash", Json::str(l1_hash)),
                ("slot_id", Json::u64(*slot_id)),
                ("committee_seed", Json::u64(*committee_seed)),
                ("window_ms", Json::u64(*window_ms)),
            ]),
            ClaimBody::Envelope {
                slot_id,
                commitment,
                nonce_hex,
                trader,
            } => Json::obj(vec![
                ("slot_id", Json::u64(*slot_id)),
                ("commitment", Json::str(&hex_encode(commitment))),
                ("nonce", Json::str(nonce_hex)),
                ("trader", Json::str(trader)),
            ]),
            ClaimBody::Intent {
                intent_hash,
                trader,
                intent_signature,
            } => Json::obj(vec![
                ("intent_hash", Json::str(&hex_encode(intent_hash))),
                ("trader", Json::str(trader)),
                ("intent_signature", Json::str(intent_signature)),
            ]),
            ClaimBody::Clearing {
                asset_pair,
                clearing_price_fp,
                total_base_volume,
                total_quote_volume,
                intent_root,
                state_root,
            } => Json::obj(vec![
                (
                    "asset_pair",
                    match asset_pair {
                        Some((b, q)) => Json::arr(vec![Json::str(b), Json::str(q)]),
                        None => Json::arr(vec![]),
                    },
                ),
                ("clearing_price_fp", Json::u128(*clearing_price_fp)),
                ("total_base_volume", Json::u128(*total_base_volume)),
                ("total_quote_volume", Json::u128(*total_quote_volume)),
                ("intent_root", Json::str(&hex_encode(intent_root))),
                ("state_root", Json::str(&hex_encode(state_root))),
            ]),
            ClaimBody::Netting {
                obligation_root,
                netting_ratio_bps,
                residual_count,
                gross_volume,
            } => Json::obj(vec![
                ("obligation_root", Json::str(&hex_encode(obligation_root))),
                ("netting_ratio_bps", Json::u64(*netting_ratio_bps)),
                ("residual_count", Json::u64(*residual_count)),
                ("gross_volume", Json::u128(*gross_volume)),
            ]),
            ClaimBody::Solver {
                capability_id,
                draw_beacon,
                winner,
                payment_fp,
            } => Json::obj(vec![
                ("capability_id", Json::str(&hex_encode(capability_id))),
                ("draw_beacon", Json::str(&hex_encode(draw_beacon))),
                ("winner", Json::str(winner)),
                ("payment_fp", Json::u128(*payment_fp)),
            ]),
            ClaimBody::State {
                previous_root,
                new_root,
                delta_hash,
                merkle_root,
            } => Json::obj(vec![
                (
                    "previous_root",
                    match previous_root {
                        Some(r) => Json::str(&hex_encode(r)),
                        None => Json::str(""),
                    },
                ),
                ("new_root", Json::str(&hex_encode(new_root))),
                ("delta_hash", Json::str(&hex_encode(delta_hash))),
                ("merkle_root", Json::str(&hex_encode(merkle_root))),
            ]),
            ClaimBody::Receipt { component_roots } => Json::obj(vec![(
                "component_roots",
                Json::arr(
                    component_roots
                        .iter()
                        .map(|r| Json::str(&hex_encode(r)))
                        .collect(),
                ),
            )]),
        }
    }

    /// Canonical signing payload: `{"domain":"APEX-CLAIM","kind","batch_id","body"}`.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        Json::obj(vec![
            ("domain", Json::str(CLAIM_TAG)),
            ("kind", Json::str(self.kind())),
            ("batch_id", Json::i64(self.batch_id)),
            ("body", self.body_json()),
        ])
        .canonical()
    }

    /// 32-byte claim root.
    #[must_use]
    pub fn claim_root(&self) -> [u8; 32] {
        crate::sha256::sha256_parts(&[CLAIM_ROOT_TAG.as_bytes(), &self.signing_payload()])
    }

    /// Commitment under the claim's own kind.
    #[must_use]
    pub fn claim_seal(&self) -> [u8; 32] {
        // Python: seal(kind + "-SEAL", signing_payload_bytes) -> domain_hash
        // hashes a bytes part verbatim (not JSON-encoded).
        let tag = format!("{}-SEAL", self.kind());
        crate::commit::domain_hash_raw(&tag, &[&self.signing_payload()])
    }

    /// Structural verification (`Err(reason)` on failure).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn verify_body(&self) -> Result<(), String> {
        match &self.body {
            ClaimBody::Slot {
                l1_height,
                l1_hash,
                slot_id,
                committee_seed,
                ..
            } => {
                if *l1_height < 0 || l1_hash.is_empty() {
                    return Err("invalid l1 anchor".into());
                }
                let payload = format!("APEX-SLOT:{}:{}", l1_hash.to_lowercase(), l1_height);
                let d = crate::sha256::sha256(payload.as_bytes());
                let mut first8 = [0u8; 8];
                first8.copy_from_slice(&d[..8]);
                let derived = u64::from_be_bytes(first8);
                if *slot_id != derived {
                    return Err("slot_id does not match l1 anchor".into());
                }
                // The committee seed picks who may decrypt the slot, so it is
                // as load-bearing as the slot id: recompute it from the anchor
                // instead of trusting the claimed value.
                let seed_doc = Json::obj(vec![
                    ("domain", Json::str("APEX-COMMITTEE")),
                    ("epoch", Json::i64(*l1_height)),
                    ("l1_hash", Json::str(&l1_hash.to_lowercase())),
                ]);
                let seed_digest = crate::sha256::sha256(&seed_doc.canonical());
                let mut seed8 = [0u8; 8];
                seed8.copy_from_slice(&seed_digest[..8]);
                if *committee_seed != u64::from_be_bytes(seed8) {
                    return Err("committee_seed does not match l1 anchor".into());
                }
                Ok(())
            }
            ClaimBody::Envelope {
                commitment,
                nonce_hex,
                ..
            } => {
                let _ = commitment;
                if nonce_hex.len() < 32 {
                    return Err("nonce too short".into());
                }
                Ok(())
            }
            ClaimBody::Intent {
                intent_signature, ..
            } => {
                if intent_signature.is_empty() {
                    return Err("missing intent signature".into());
                }
                Ok(())
            }
            ClaimBody::Clearing { asset_pair, .. } => {
                if let Some((b, q)) = asset_pair {
                    if b.is_empty() || q.is_empty() {
                        return Err("bad asset pair".into());
                    }
                }
                Ok(())
            }
            ClaimBody::Netting {
                netting_ratio_bps, ..
            } => {
                if *netting_ratio_bps > 10_000 {
                    return Err("netting ratio out of range".into());
                }
                Ok(())
            }
            ClaimBody::Solver { payment_fp, .. } => {
                let _ = payment_fp;
                Ok(())
            }
            ClaimBody::State { previous_root, .. } => {
                let _ = previous_root;
                Ok(())
            }
            ClaimBody::Receipt { component_roots } => {
                if component_roots.is_empty() {
                    return Err("receipt has no component claims".into());
                }
                Ok(())
            }
        }
    }

    /// Full verification (structure; signature checks live in the signature layer).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn verify(&self) -> Result<(), String> {
        self.verify_body()
    }

    /// Canonical dict `{kind, batch_id, body, claim_root}`.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("kind", Json::str(self.kind())),
            ("batch_id", Json::i64(self.batch_id)),
            ("body", self.body_json()),
            ("claim_root", Json::str(&hex_encode(&self.claim_root()))),
        ])
    }
}

/// Root over an ordered set of claim roots (`APEX-CLAIM-ROOT-SET`).
#[must_use]
pub fn digest_claims(claims: &[Claim]) -> [u8; 32] {
    let roots: Vec<Json> = claims
        .iter()
        .map(|c| Json::str(&hex_encode(&c.claim_root())))
        .collect();
    domain_hash_json(&format!("{CLAIM_ROOT_TAG}-SET"), &[&Json::Arr(roots)])
}

/// Verify every claim and that the chain is contiguous where required.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn verify_claim_chain(claims: &[Claim]) -> Result<(), String> {
    let mut seen: Vec<[u8; 32]> = Vec::with_capacity(claims.len());
    let mut last_state_root: Option<[u8; 32]> = None;
    for c in claims {
        c.verify().map_err(|r| format!("{}: {r}", c.kind()))?;
        if let ClaimBody::State {
            previous_root,
            new_root,
            ..
        } = &c.body
        {
            if let Some(last) = last_state_root {
                if previous_root.unwrap_or([0u8; 32]) != last {
                    return Err("discontiguous state transition".into());
                }
            }
            last_state_root = Some(*new_root);
        }
        if let ClaimBody::Receipt { component_roots } = &c.body {
            for r in component_roots {
                if !seen.contains(r) {
                    return Err("receipt references unknown component claim".into());
                }
            }
        }
        seen.push(c.claim_root());
    }
    Ok(())
}

/// Parse a state root that may be empty (first batch) from hex.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn parse_optional_root(hex: &str) -> Result<Option<[u8; 32]>, String> {
    if hex.is_empty() {
        return Ok(None);
    }
    let bytes = hex_decode(hex)?;
    if bytes.len() != 32 {
        return Err("root must be 32 bytes".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(Some(out))
}

/// Recompute a seal check (helper re-export used by certificate code).
#[must_use]
pub fn check_seal(tag: &str, value: &Json, sealed_hex: &str) -> bool {
    match hex_decode(sealed_hex) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            verify_seal(tag, value, &arr)
        }
        _ => false,
    }
}
