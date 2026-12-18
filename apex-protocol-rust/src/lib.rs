//! # APEX Protocol — Rust reference implementation
//!
//! A second, memory-safe, zero-dependency implementation of the APEX Protocol.
//! It is **byte-compatible** with the Python reference: the same canonical
//! JSON encoding, the same domain tags, the same hashes, the same midpoint
//! clearing rule.  `vectors/conformance.json` (produced by
//! `apex-protocol/scripts/gen_rust_vectors.py`) pins the two together.
//!
//! ## Why a second implementation at all
//!
//! A protocol that claims "the crypto *is* the clearing" is only as strong as
//! its weakest implementation of the rule.  Two independent implementations
//! agreeing on the same vectors is the cheapest available check that the rule
//! is a *specification* and not an artifact of one codebase.  The Rust side
//! adds three properties the Python side cannot:
//!
//! 1. **Memory safety.** `#![forbid(unsafe_code)]`; the library contains no
//!    `unwrap`, `expect`, or `panic!` (denied by lint) and all parsing is
//!    fallible.  Overflow checks are on in release as well as debug, and the
//!    consensus quantities go through explicit `saturating_*` arithmetic.
//! 2. **Deterministic integers only.** Every consensus quantity is `u128`
//!    (or `i128` for signed deltas); there is no floating point anywhere in
//!    the clearing, state, or claim path.
//! 3. **The same code as the zkVM guest.** A guest program built for a zkVM
//!    is Rust `no_std`; keeping the core crate dependency-free is the first
//!    step to compiling it as the proof of `docs/design/CLEARING_PROOF.md`.
//!
//! ## Layout
//!
//! | module | responsibility |
//! |---|---|
//! | [`json`] | canonical JSON + parser (Python `canonical_bytes` compatible) |
//! | [`sha256`] | SHA-256 (FIPS 180-4), hex codec |
//! | [`commit`] | domain hashing, seals, beacons, Merkle trees, hash chains, point seals |
//! | [`intent`] | `TradingIntent`, limit price, domain-tagged hash |
//! | [`envelope`] | envelope sealing, slot-secret committee (Shamir over secp256k1 field) |
//! | [`clearing`] | batch, midpoint uniform-price clearing, fills, state delta |
//! | [`state`] | event-sourced state, roots, Merkle proofs, exit witnesses |
//! | [`netting`] | obligation graph, residual exposure, netting claim |
//! | [`claims`] | the self-verifying proof-of-behaviour object, one per core function |
//! | [`capability`] | the right to clear one batch, one-shot consumption registry |
//! | [`attest`] | the ordered claim chain + one attestation root per batch |
//! | [`receipt`] | clearing receipts + the SPEC §9 reference checker |
//!
//! ## Quick start
//!
//! ```rust
//! use apex_protocol::clearing::{compute_clearing, Batch};
//! use apex_protocol::intent::{Action, TradingIntent};
//!
//! let buy = TradingIntent {
//!     trader: "a".repeat(64), intent_id: 1, action: Action::Buy,
//!     asset_pair: ("ETH".into(), "USDC".into()),
//!     amount_in: 2_000_000_000, min_amount_out: 1_000_000_000_000_000_000,
//!     deadline: 1_000_000_000, stake_deposit: 100, signature: String::new(),
//!     nonce: 1, priority: false,
//! };
//! let sell = TradingIntent {
//!     trader: "b".repeat(64), intent_id: 2, action: Action::Sell,
//!     asset_pair: ("ETH".into(), "USDC".into()),
//!     amount_in: 1_000_000_000_000_000_000, min_amount_out: 1_900_000_000,
//!     deadline: 1_000_000_000, stake_deposit: 100, signature: String::new(),
//!     nonce: 2, priority: false,
//! };
//! let batch = Batch::new(0, vec![buy, sell], 0, Vec::new());
//! let result = compute_clearing(&batch);
//! assert_eq!(result.clearing_prices_fp.values().next().copied(), Some(1_950_000_000));
//!
//! // The clearing is exact: buyer debit == seller credit, base in == base out.
//! assert_eq!(result.total_base_volume, 1_000_000_000_000_000_000);
//! assert_eq!(result.total_quote_volume, 1_950_000_000);
//! ```
//!
//! The doc example's `deadline` is an integer timestamp; in production the
//! batch engine rejects intents whose deadline precedes the slot time.
//!
//! ## The adversarial path
//!
//! Verification never trusts a proof object.  `verify_receipt` recomputes the
//! clearing from the intent set, `verify_clearing_certificate` re-runs
//! `compute_clearing`, `verify_certificate` re-derives every price seal and
//! the certificate's Merkle root, and `BatchAttestation::verify_bound` replays
//! the whole claim chain and binds it to the intent/state roots you already
//! trust.  See `tests/proof_objects.rs` for the negative cases (lying receipt,
//! re-sealed price, stripped claim, reordered chain, forged witness).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attest;
pub mod capability;
pub mod certificate;
pub mod claims;
pub mod clearing;
pub mod commit;
pub mod envelope;
pub mod intent;
pub mod json;
pub mod netting;
pub mod receipt;
pub mod sha256;
pub mod slot;
pub mod state;

pub use certificate::{
    build_certificate, verify_certificate, verify_clearing_certificate, ClearingCertificate,
    PriceSeal,
};
pub use claims::{Claim, ClaimBody};
pub use clearing::{
    compute_clearing, find_clearing_price, Batch, BatchAuctionEngine, ClearingResult, Execution,
};
pub use commit::{domain_hash_json, domain_hash_raw, seal, verify_seal, HashChain, MerkleTree};
pub use intent::{limit_price_fp, Action, TradingIntent, PRICE_SCALE};
pub use receipt::{build_receipt, verify_receipt, ClearingReceipt};
pub use state::{ExitWitness, StateManager};
