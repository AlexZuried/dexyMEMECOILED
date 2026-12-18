//! L1-anchored deterministic slots.
//!
//! APEX has no consensus of its own: a batch slot *is* an existing L1 block
//! whose hash anchors it.  `slot_id = first 8 bytes (big-endian) of
//! sha256("APEX-SLOT:{lowercase l1_hash}:{l1_height}")`, so the slot inherits
//! ordering, reorg resistance, and data availability from a chain APEX does
//! not pay for.  The committee seed rotates per epoch as
//! `APEX-COMMITTEE{epoch, l1_hash}`, giving an unpredictable-but-verifiable
//! draw with no leader.
//!
//! Mirrors `apex_protocol/core/ordering/slots.py`.

use crate::claims::{Claim, ClaimBody};
use crate::json::Json;
use crate::sha256::sha256;

/// Domain tag for the slot identifier.
pub const SLOT_TAG: &str = "APEX-SLOT:";
/// Domain tag for the per-epoch committee seed.
pub const COMMITTEE_TAG: &str = "APEX-COMMITTEE";

/// Consensus context for one batch slot, anchored to an L1 block.
///
/// `l1_timestamp_ms` is the L1 block timestamp in **milliseconds**; the Python
/// reference stores it as float seconds (`l1_timestamp`), and the engine
/// receives `slot_time = l1_timestamp`.  Keeping milliseconds as an integer
/// here removes the only float from the consensus path; the engine converts
/// back to the exact same Python float before `//`-flooring it, so slot
/// boundaries still agree with the Python engine bit-for-bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotContext {
    /// L1 block height anchoring the slot.
    pub l1_height: u64,
    /// Hex string of the L1 block hash (lower/upper case both accepted; the
    /// derivation lowercases it, like Python `l1_hash.lower()`).
    pub l1_hash: String,
    /// L1 block timestamp in milliseconds.
    pub l1_timestamp_ms: u128,
    /// Batch window length in milliseconds.
    pub window_ms: u64,
}

impl SlotContext {
    /// Build a slot context, rejecting the same degenerate inputs Python does.
    ///
    /// # Errors
    /// `l1_hash` empty, or `window_ms == 0`.
    pub fn new(
        l1_height: u64,
        l1_hash: String,
        l1_timestamp_ms: u128,
        window_ms: u64,
    ) -> Result<Self, String> {
        if l1_hash.is_empty() {
            return Err("l1_hash must be a non-empty hex string".into());
        }
        if window_ms == 0 {
            return Err("window_ms must be positive".into());
        }
        Ok(Self {
            l1_height,
            l1_hash,
            l1_timestamp_ms,
            window_ms,
        })
    }

    /// Deterministic slot identifier:
    /// `int.from_bytes(sha256("APEX-SLOT:{hash}:{height}")[:8], "big")`.
    #[must_use]
    pub fn slot_id(&self) -> u64 {
        slot_id_for(&self.l1_hash, self.l1_height)
    }

    /// Consensus timestamp passed to the batch engine, in milliseconds
    /// (Python: `slot_time == l1_timestamp`, float seconds).
    #[must_use]
    pub const fn slot_time_ms(&self) -> u128 {
        self.l1_timestamp_ms
    }

    /// Chain-derived seed for threshold-committee rotation.
    ///
    /// Python: `int.from_bytes(sha256(canonical({
    /// "domain": "APEX-COMMITTEE", "epoch": l1_height // epoch_size,
    /// "l1_hash": l1_hash.lower()}))[:8], "big")`.
    ///
    /// # Errors
    /// `epoch_size == 0`.
    pub fn derive_committee_seed(&self, epoch_size: u64) -> Result<u64, String> {
        if epoch_size == 0 {
            return Err("epoch_size must be positive".into());
        }
        let epoch = self.l1_height / epoch_size;
        let doc = Json::obj(vec![
            ("domain", Json::str(COMMITTEE_TAG)),
            ("epoch", Json::u64(epoch)),
            ("l1_hash", Json::str(&self.l1_hash.to_lowercase())),
        ]);
        let digest = sha256(&doc.canonical());
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&digest[..8]);
        Ok(u64::from_be_bytes(first8))
    }

    /// The `SLOT` claim for this anchor (default epoch size 1).
    ///
    /// Verification recomputes `slot_id` and `committee_seed` from the L1
    /// anchor, so a slot cannot be claimed against a different block.
    #[must_use]
    pub fn claim(&self) -> Claim {
        Claim {
            batch_id: -1,
            body: ClaimBody::Slot {
                l1_height: i64::try_from(self.l1_height).unwrap_or(i64::MAX),
                l1_hash: self.l1_hash.clone(),
                slot_id: self.slot_id(),
                committee_seed: self.derive_committee_seed(1).unwrap_or_default(),
                window_ms: self.window_ms,
            },
        }
    }
}

/// Slot identifier helper for callers that only hold the anchor fields.
///
/// `slot_id = big_endian_u64(sha256("APEX-SLOT:{l1_hash_lower}:{l1_height}")[..8])`.
#[must_use]
pub fn slot_id_for(l1_hash: &str, l1_height: u64) -> u64 {
    let payload = format!("{SLOT_TAG}{}:{}", l1_hash.to_lowercase(), l1_height);
    let digest = sha256(payload.as_bytes());
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first8)
}
