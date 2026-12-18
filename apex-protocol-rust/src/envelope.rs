//! Envelopes: sealing an intent for one slot, and the slot-secret committee.
//!
//! Byte-compatible with `apex_protocol.network.encryption.threshold` and
//! `apex_protocol.core.intent.envelope`:
//!
//! * envelope key  = `sha256("APEX-ENVELOPE-KEY" || slot_secret || nonce || slot_id_be64 || commitment)`
//! * keystream     = `sha256(key || slot_id_be64 || counter_be64)` blocks
//! * ciphertext    = plaintext XOR keystream (reference primitive; AEAD swaps
//!   in over the same envelope shape and the same Shamir layer)
//! * commitment    = `sha256(plaintext)`
//!
//! Threshold cryptography: a dealer splits a 32-byte slot secret into Shamir
//! shares over the secp256k1 field prime `2^256 - 2^32 - 977`; any `threshold`
//! shares reconstruct via Lagrange interpolation at zero.  A member's share is
//! bound to its address and slot by construction (x = index + 1).
//!
//! Numbers here are 256-bit: the crate has no bignum dependency, so the
//! field arithmetic is implemented in `u256` below.  It is deliberately
//! simple and fully checked (no overflow is possible on a 256-bit modulus
//! because every intermediate is reduced after every multiply-add).

use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode, sha256, sha256_parts, Sha256};

/// secp256k1 field prime `2^256 - 2^32 - 977`
/// (`0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f`),
/// little-endian 64-bit limbs.
pub const FIELD_PRIME: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// `2^256 - FIELD_PRIME` (the secp256k1 reduction constant `0x1000003D1`).
pub const FIELD_CARRY_CONST: u64 = 0x1_0000_03D1;

/// Minimum nonce length in bytes (SPEC: 16).
pub const MIN_NONCE_LEN: usize = 16;

/// Envelope key derivation (matches Python `_envelope_key`).
#[must_use]
pub fn envelope_key(
    slot_secret: &[u8; 32],
    nonce: &[u8],
    slot_id: u64,
    commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"APEX-ENVELOPE-KEY");
    h.update(slot_secret);
    h.update(nonce);
    h.update(&slot_id.to_be_bytes());
    h.update(commitment);
    h.finalize()
}

/// Keystream: `sha256(secret || slot_id_be64 || counter_be64)` blocks.
#[must_use]
pub fn keystream(secret: &[u8; 32], slot_id: u64, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut counter: u64 = 0;
    while out.len() < length {
        let mut h = Sha256::new();
        h.update(secret);
        h.update(&slot_id.to_be_bytes());
        h.update(&counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn xor(data: &[u8], stream: &[u8]) -> Vec<u8> {
    data.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect()
}

/// A sealed envelope (ciphertext + commitment + nonce + slot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedIntentEnvelope {
    /// Slot id this envelope is sealed for.
    pub slot_id: u64,
    /// `sha256(plaintext)`.
    pub commitment: [u8; 32],
    /// Ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// Nonce bytes (>= 16).
    pub nonce: Vec<u8>,
}

impl EncryptedIntentEnvelope {
    /// Canonical dict (matches Python `to_dict`).
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("slot_id", Json::u64(self.slot_id)),
            ("commitment", Json::str(&hex_encode(&self.commitment))),
            ("ciphertext", Json::str(&hex_encode(&self.ciphertext))),
            ("nonce", Json::str(&hex_encode(&self.nonce))),
        ])
    }

    /// Parse from the canonical dict.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let g = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        // `slot_id` is a full unsigned 64-bit value (Python derives it as
        // `int.from_bytes(...[:8], "big")`, which exceeds i64::MAX half the
        // time), so it must be parsed unsigned.
        let slot_id =
            u64::try_from(g("slot_id")?.as_u128()?).map_err(|_| "slot_id out of range")?;
        let commitment = to_32(&hex_decode(g("commitment")?.as_str()?)?)?;
        Ok(Self {
            slot_id,
            commitment,
            ciphertext: hex_decode(g("ciphertext")?.as_str()?)?,
            nonce: hex_decode(g("nonce")?.as_str()?)?,
        })
    }
}

/// Seal plaintext bytes for one slot.
///
/// `nonce` is REQUIRED and must be at least 16 bytes; `SlotEnvelopePool`
/// enforces uniqueness.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn seal_intent(
    intent_bytes: &[u8],
    slot_id: u64,
    slot_secret: &[u8; 32],
    nonce: &[u8],
) -> Result<EncryptedIntentEnvelope, String> {
    if nonce.len() < MIN_NONCE_LEN {
        return Err("nonce must be at least 16 bytes".into());
    }
    let commitment = sha256(intent_bytes);
    let key = envelope_key(slot_secret, nonce, slot_id, &commitment);
    let stream = keystream(&key, slot_id, intent_bytes.len());
    let ciphertext = xor(intent_bytes, &stream);
    Ok(EncryptedIntentEnvelope {
        slot_id,
        commitment,
        ciphertext,
        nonce: nonce.to_vec(),
    })
}

/// Open an envelope (key holder only).  Verifies the commitment before returning.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn open_intent(
    envelope: &EncryptedIntentEnvelope,
    slot_id: u64,
    slot_secret: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if envelope.slot_id != slot_id {
        return Err("Envelope slot mismatch".into());
    }
    let key = envelope_key(slot_secret, &envelope.nonce, slot_id, &envelope.commitment);
    let stream = keystream(&key, slot_id, envelope.ciphertext.len());
    let plaintext = xor(&envelope.ciphertext, &stream);
    if sha256(&plaintext) != envelope.commitment {
        return Err("Envelope commitment mismatch".into());
    }
    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// 256-bit field arithmetic (little-endian limbs: [lo, ..., hi])
// ---------------------------------------------------------------------------

/// A 256-bit unsigned integer as four little-endian 64-bit limbs.
pub type U256 = [u64; 4];

/// Reduce a 512-bit product modulo the field prime.
///
/// Simple shift-and-add reduction: for each of the 512 bits of the product
/// (most-significant first), double the accumulator modulo p and add the bit.
/// Every step stays below `2p < 2^257`, so the limbs never overflow.
#[must_use]
pub fn fp_reduce(product: &[u64; 8]) -> U256 {
    let mut acc: U256 = [0u64; 4];
    // Iterate bits from the most significant (index 511) to 0, Horner-style.
    for bit_index in (0..512).rev() {
        acc = fp_double(acc);
        let limb = product[bit_index / 64];
        let bit = (limb >> (bit_index % 64)) & 1;
        if bit == 1 {
            acc = fp_add_small(acc, 1);
        }
    }
    acc
}

/// Reduce `carry * 2^256 + a`, knowing the value is `< 2p`.
///
/// If bit 256 carried, the value is `2^256 + a`; subtracting `p` is the same
/// as adding `2^256 - p = 0x1000003D1` to `a` (which cannot carry again,
/// since `a < 2p - 2^256 = 2^32 + 2*977`).  Otherwise, subtract `p` if needed.
#[inline]
#[must_use]
fn reduce_carry(a: U256, carry: bool) -> U256 {
    if carry {
        fp_add_small(a, FIELD_CARRY_CONST)
    } else if fp_ge(&a, &FIELD_PRIME) {
        fp_sub(&a, &FIELD_PRIME)
    } else {
        a
    }
}

fn fp_ge(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

fn fp_sub(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let ai = u128::from(a[i]);
        let bi = u128::from(b[i]) + borrow;
        if ai >= bi {
            out[i] = u64::try_from(ai - bi).unwrap_or(u64::MAX);
            borrow = 0;
        } else {
            out[i] = u64::try_from(((1u128 << 64) + ai - bi) & 0xffff_ffff_ffff_ffff)
                .unwrap_or(u64::MAX);
            borrow = 1;
        }
    }
    out
}

fn fp_double(a: U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry: u64 = 0;
    for i in 0..4 {
        let v = (u128::from(a[i]) << 1) + u128::from(carry);
        out[i] = u64::try_from(v & 0xffff_ffff_ffff_ffff).unwrap_or(u64::MAX);
        carry = u64::try_from(v >> 64).unwrap_or(u64::MAX);
    }
    reduce_carry(out, carry != 0)
}

fn fp_add_small(a: U256, small: u64) -> U256 {
    let mut out = a;
    let mut carry = u128::from(small);
    for limb in &mut out {
        let v = u128::from(*limb) + carry;
        *limb = u64::try_from(v & 0xffff_ffff_ffff_ffff).unwrap_or(u64::MAX);
        carry = v >> 64;
    }
    reduce_carry(out, carry != 0)
}

/// Multiply two field elements (inputs < p) modulo p.
#[must_use]
pub fn fp_mul(a: &U256, b: &U256) -> U256 {
    let mut product = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let cur = u128::from(product[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            product[i + j] = u64::try_from(cur & 0xffff_ffff_ffff_ffff).unwrap_or(u64::MAX);
            carry = cur >> 64;
        }
        let mut k = i + 4;
        while carry > 0 && k < 8 {
            let cur = u128::from(product[k]) + carry;
            product[k] = u64::try_from(cur & 0xffff_ffff_ffff_ffff).unwrap_or(u64::MAX);
            carry = cur >> 64;
            k += 1;
        }
    }
    fp_reduce(&product)
}

/// `a + b` mod p (both < p).
#[must_use]
pub fn fp_add(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = u64::try_from(v & 0xffff_ffff_ffff_ffff).unwrap_or(u64::MAX);
        carry = v >> 64;
    }
    reduce_carry(out, carry > 0)
}

/// `a - b` mod p (both < p).
#[must_use]
pub fn fp_sub_mod(a: &U256, b: &U256) -> U256 {
    if fp_ge(a, b) {
        fp_sub(a, b)
    } else {
        let mut tmp = fp_sub(b, a);
        tmp = fp_sub(&FIELD_PRIME, &tmp);
        tmp
    }
}

/// `-a` mod p.
#[must_use]
pub fn fp_neg(a: &U256) -> U256 {
    if a == &[0u64; 4] {
        [0u64; 4]
    } else {
        fp_sub(&FIELD_PRIME, a)
    }
}

/// Modular inverse via Fermat: `a^(p-2) mod p`.
#[must_use]
pub fn fp_inv(a: &U256) -> U256 {
    // p - 2 = 0xFFFFFFFF...FF2E... with low limb FC2D.
    let mut exp = FIELD_PRIME;
    exp[0] = exp[0].wrapping_sub(2);
    fp_pow(a, &exp)
}

/// `base^exp mod p` (square-and-multiply, left-to-right).
#[must_use]
pub fn fp_pow(base: &U256, exp: &U256) -> U256 {
    let mut acc: U256 = [1, 0, 0, 0];
    for bit_index in (0..256).rev() {
        acc = fp_mul(&acc, &acc);
        let bit = (exp[bit_index / 64] >> (bit_index % 64)) & 1;
        if bit == 1 {
            acc = fp_mul(&acc, base);
        }
    }
    acc
}

/// Convert 32 big-endian bytes to a field element (value mod p).
#[must_use]
pub fn bytes_to_fp(bytes: &[u8; 32]) -> U256 {
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        let off = (3 - i) * 8;
        limbs[i] = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
    }
    while fp_ge(&limbs, &FIELD_PRIME) {
        limbs = fp_sub(&limbs, &FIELD_PRIME);
    }
    limbs
}

/// Convert a field element to 32 big-endian bytes.
#[must_use]
pub fn fp_to_bytes(v: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let off = (3 - i) * 8;
        out[off..off + 8].copy_from_slice(&v[i].to_be_bytes());
    }
    out
}

/// Evaluate a polynomial (ascending coefficients) at `x` modulo p.
#[must_use]
pub fn eval_poly(coefficients: &[U256], x: &U256) -> U256 {
    let mut result: U256 = [0u64; 4];
    for coeff in coefficients.iter().rev() {
        result = fp_add(&fp_mul(&result, x), coeff);
    }
    result
}

/// Interpolate a polynomial's value at zero from `(x, y)` shares.
#[must_use]
pub fn lagrange_at_zero(shares: &[(U256, U256)]) -> U256 {
    let mut secret: U256 = [0u64; 4];
    for (i, (x_i, y_i)) in shares.iter().enumerate() {
        let mut numerator: U256 = [1, 0, 0, 0];
        let mut denominator: U256 = [1, 0, 0, 0];
        for (j, (x_j, _)) in shares.iter().enumerate() {
            if i == j {
                continue;
            }
            numerator = fp_mul(&numerator, &fp_neg(x_j));
            denominator = fp_mul(&denominator, &fp_sub_mod(x_i, x_j));
        }
        let term = fp_mul(y_i, &fp_mul(&numerator, &fp_inv(&denominator)));
        secret = fp_add(&secret, &term);
    }
    secret
}

/// Dealer: split a 32-byte secret into Shamir shares.
///
/// `coefficients` must have `threshold` entries (ascending), with
/// `coefficients[0]` equal to the secret; the remaining `threshold - 1`
/// entries are the dealer's random coefficients.  Passing them in makes the
/// dealer deterministic for tests; production draws them from a CSPRNG or a DKG.
///
/// Returns `(x, y)` shares for `x = 1..=member_count`.
#[must_use]
pub fn split_secret(
    secret: &[u8; 32],
    coefficients: &[U256],
    member_count: usize,
) -> Vec<(U256, U256)> {
    let mut coeffs = coefficients.to_vec();
    coeffs[0] = bytes_to_fp(secret);
    (1..=member_count)
        .map(|i| {
            let x: U256 = [u64::try_from(i).unwrap_or(u64::MAX), 0, 0, 0];
            (x, eval_poly(&coeffs, &x))
        })
        .collect()
}

/// One committee member: address (hex), share `(x, y)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeMember {
    /// Hex address derived from `sha256("member-{slot_id}-{i}")[:40]`.
    pub address: String,
    /// Shamir share y-coordinate (32-byte big-endian hex).
    pub share_hex: String,
    /// Shamir x-coordinate.
    pub x: u64,
}

/// Deterministic member address (matches Python).
#[must_use]
pub fn member_address(slot_id: u64, index: usize) -> String {
    let h = sha256(format!("member-{slot_id}-{index}").as_bytes());
    hex_encode(&h)[..40].to_string()
}

/// A committee that can release shares and reconstruct one slot secret.
#[derive(Clone, Debug)]
pub struct ThresholdCommittee {
    /// Slot this committee serves.
    pub slot_id: u64,
    /// Threshold `t` of `n`.
    pub threshold: usize,
    members: Vec<CommitteeMember>,
    shares: Vec<U256>,
    released: Vec<bool>,
}

impl ThresholdCommittee {
    /// Create a committee from members and their shares (y-values, little-endian limbs).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn new(
        slot_id: u64,
        threshold: usize,
        members: Vec<CommitteeMember>,
        shares: Vec<U256>,
    ) -> Result<Self, String> {
        if threshold == 0 || threshold > members.len() {
            return Err("threshold must be in [1, member_count]".into());
        }
        if members.len() != shares.len() {
            return Err("members and shares length mismatch".into());
        }
        let released = vec![false; members.len()];
        Ok(Self {
            slot_id,
            threshold,
            members,
            shares,
            released,
        })
    }

    /// Members of the committee.
    #[must_use]
    pub fn members(&self) -> &[CommitteeMember] {
        &self.members
    }

    /// Release one member's share (after slot close).  Returns its index, or
    /// `Err` if the address is not a member.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn release_share(&mut self, address: &str) -> Result<usize, String> {
        let idx = self
            .members
            .iter()
            .position(|m| m.address == address)
            .ok_or_else(|| "unknown committee member".to_string())?;
        self.released[idx] = true;
        Ok(idx)
    }

    /// Release every member's share.
    pub fn release_all(&mut self) {
        for r in &mut self.released {
            *r = true;
        }
    }

    /// Reconstruct the slot secret from the released shares (>= threshold).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn reconstruct_secret(&self) -> Result<[u8; 32], String> {
        let points: Vec<(U256, U256)> = self
            .released
            .iter()
            .enumerate()
            .filter(|(_, &r)| r)
            .map(|(i, _)| {
                let m = &self.members[i];
                ([m.x, 0, 0, 0], self.shares[i])
            })
            .collect();
        if points.len() < self.threshold {
            return Err(format!(
                "need {} shares, have {}",
                self.threshold,
                points.len()
            ));
        }
        let secret = lagrange_at_zero(&points[..self.threshold]);
        Ok(fp_to_bytes(&secret))
    }

    /// Decrypt an envelope once the threshold is met.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn decrypt(&self, envelope: &EncryptedIntentEnvelope) -> Result<Vec<u8>, String> {
        let secret = self.reconstruct_secret()?;
        open_intent(envelope, self.slot_id, &secret)
    }
}

/// Helper: parse a 32-byte slice into a fixed array.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn to_32(bytes: &[u8]) -> Result<[u8; 32], String> {
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Helper: parse a 32-byte hex string into a fixed array.
///
/// # Errors
///
/// Returns `Err` when the input is invalid or verification fails.
pub fn hex32(s: &str) -> Result<[u8; 32], String> {
    to_32(&hex_decode(s)?)
}

/// Envelope claim helper: build the `EnvelopeClaim` body from an envelope.
#[must_use]
pub fn envelope_claim(envelope: &EncryptedIntentEnvelope, trader: &str) -> crate::claims::Claim {
    crate::claims::Claim {
        batch_id: -1,
        body: crate::claims::ClaimBody::Envelope {
            slot_id: envelope.slot_id,
            commitment: envelope.commitment,
            nonce_hex: hex_encode(&envelope.nonce),
            trader: trader.to_string(),
        },
    }
}

/// Hash a slot secret for use as a `sha256` of a value (helper for tests).
#[must_use]
pub fn sha256_of(data: &[u8]) -> [u8; 32] {
    sha256_parts(&[data])
}
