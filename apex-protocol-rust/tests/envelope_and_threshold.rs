//! Envelope sealing/opening and threshold (Shamir) slot-secret committee.
//!
//! These tests hammer the parts of the Rust port that have no Python-vector
//! coverage: 256-bit field arithmetic.  Every field identity is checked
//! against the definition (`2^256 - 2^32 - 977`, Fermat inverse, Lagrange at
//! zero), so a limb slip like a wrong prime low word fails immediately.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use apex_protocol::envelope::{
    bytes_to_fp, envelope_claim, envelope_key, fp_add, fp_inv, fp_mul, fp_neg, fp_pow, fp_sub_mod,
    fp_to_bytes, lagrange_at_zero, member_address, open_intent, seal_intent, split_secret,
    CommitteeMember, EncryptedIntentEnvelope, ThresholdCommittee, FIELD_PRIME, MIN_NONCE_LEN,
};
use apex_protocol::sha256::{hex_decode, hex_encode, sha256};

fn from_hex(h: &str) -> [u64; 4] {
    let b = hex_decode(h).expect("hex");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&b);
    bytes_to_fp(&arr)
}

fn to_hex(v: &[u64; 4]) -> String {
    hex_encode(&fp_to_bytes(v))
}

const P_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";

#[test]
fn field_prime_is_the_secp256k1_prime() {
    // 2^256 - 2^32 - 977
    assert_eq!(FIELD_PRIME[0], 0xFFFF_FFFE_FFFF_FC2F);
    assert_eq!(FIELD_PRIME[1], u64::MAX);
    assert_eq!(FIELD_PRIME[2], u64::MAX);
    assert_eq!(FIELD_PRIME[3], u64::MAX);
    assert_eq!(to_hex(&FIELD_PRIME), P_HEX);
}

#[test]
fn field_additive_and_multiplicative_identities() {
    let p = FIELD_PRIME;
    let zero = [0u64; 4];
    let one = [1u64, 0, 0, 0];
    let pm1 = from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e");
    let a = from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let b = from_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");

    // x + 0 = x, x * 1 = x
    assert_eq!(fp_add(&a, &zero), a);
    assert_eq!(fp_mul(&a, &one), a);
    // x + (-x) = 0
    assert_eq!(fp_add(&a, &fp_neg(&a)), zero);
    // (p-1) + (p-1) = p-2 mod p
    assert_eq!(
        fp_add(&pm1, &pm1),
        from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d")
    );
    // (p-1)^2 = 1
    assert_eq!(fp_mul(&pm1, &pm1), one);
    // a * inv(a) = 1
    let ainv = fp_inv(&a);
    assert_eq!(fp_mul(&a, &ainv), one);
    assert_eq!(fp_inv(&one), one);
    // (a + b) - b = a
    assert_eq!(fp_sub_mod(&fp_add(&a, &b), &b), a);
    // a - b = a + (-b)
    assert_eq!(fp_sub_mod(&a, &b), fp_add(&a, &fp_neg(&b)));
    // commutativity + associativity + distributivity on these values
    assert_eq!(fp_mul(&a, &b), fp_mul(&b, &a));
    assert_eq!(fp_add(&a, &b), fp_add(&b, &a));
    assert_eq!(
        fp_mul(&a, &fp_add(&b, &one)),
        fp_add(&fp_mul(&a, &b), &a),
        "distributivity"
    );
    // 2^10 = 1024
    assert_eq!(
        to_hex(&fp_pow(&[2, 0, 0, 0], &[10, 0, 0, 0])),
        format!("{:064x}", 1024)
    );
    // Fermat: a^(p-1) = 1 for a != 0
    let pm1_exp = fp_sub_mod(&p, &one);
    assert_eq!(fp_pow(&a, &pm1_exp), one);
    // No value escapes the canonical range.
    assert!(fp_add(&pm1, &pm1) < p);
    assert!(fp_mul(&a, &b) < p);
    assert!(fp_pow(&a, &pm1_exp) < p);
}

#[test]
fn shl_reduction_handles_the_carry_bit() {
    // 2^255 + 2^255 = 2^256 = 2^32 + 977 mod p (a single carry out of bit 256).
    let half = from_hex("8000000000000000000000000000000000000000000000000000000000000000");
    let want = from_hex("00000000000000000000000000000000000000000000000000000001000003d1");
    assert_eq!(fp_add(&half, &half), want);
    // (2^255) * 2 = same thing via multiplication.
    assert_eq!(fp_mul(&half, &[2, 0, 0, 0]), want);
    // (p-1) * (p-1) exercises the full 512-bit reduction.
    let pm1 = from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e");
    assert_eq!(fp_mul(&pm1, &pm1), [1, 0, 0, 0]);
    // Largest product: (p-1)*(p-2) = 2 mod p.
    let pm2 = from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d");
    assert_eq!(fp_mul(&pm1, &pm2), [2, 0, 0, 0]);
}

#[test]
fn envelope_seal_open_roundtrip_and_authentication() {
    let secret = [0x11u8; 32];
    let nonce = [0x22u8; MIN_NONCE_LEN];
    let plaintext = b"the quick brown fox jumps over the lazy dog".repeat(10);

    let env = seal_intent(&plaintext, 42, &secret, &nonce).expect("seal");
    // Commitment = sha256(plaintext) (the key-holder-independent commitment).
    assert_eq!(env.commitment, sha256(&plaintext));
    assert_eq!(env.ciphertext.len(), plaintext.len());
    assert_ne!(env.ciphertext, plaintext);
    // Ciphertext is deterministic for the same (slot, secret, nonce): the
    // protocol relies on that for reproducible conformance.
    let env2 = seal_intent(&plaintext, 42, &secret, &nonce).expect("seal again");
    assert_eq!(env, env2);

    // Only the right slot + secret opens it.
    assert_eq!(open_intent(&env, 42, &secret).expect("open"), plaintext);
    assert!(open_intent(&env, 43, &secret).is_err(), "wrong slot");
    assert!(
        open_intent(&env, 42, &[0x33u8; 32]).is_err(),
        "wrong secret"
    );

    // Tampered ciphertext fails the commitment check.
    let mut tampered = env.clone();
    tampered.ciphertext[0] ^= 1;
    assert!(open_intent(&tampered, 42, &secret).is_err());

    // Tampered commitment fails too.
    let mut bad_commit = env.clone();
    bad_commit.commitment[0] ^= 1;
    assert!(open_intent(&bad_commit, 42, &secret).is_err());

    // Short nonces are rejected (uniqueness requires >= 16 bytes).
    assert!(seal_intent(&plaintext, 42, &secret, &[0u8; 15]).is_err());
    assert!(seal_intent(&plaintext, 42, &secret, &[0u8; MIN_NONCE_LEN]).is_ok());

    // Empty plaintext is fine (still a commitment, still opens).
    let empty = seal_intent(b"", 42, &secret, &nonce).expect("empty seal");
    assert_eq!(
        open_intent(&empty, 42, &secret).expect("empty open"),
        Vec::<u8>::new()
    );

    // Key derivation is exact: sha256("APEX-ENVELOPE-KEY" || secret || nonce ||
    // slot_id_be64 || commitment).
    let key = envelope_key(&secret, &nonce, 42, &env.commitment);
    let mut preimage = Vec::from(&b"APEX-ENVELOPE-KEY"[..]);
    preimage.extend_from_slice(&secret);
    preimage.extend_from_slice(&nonce);
    preimage.extend_from_slice(&42u64.to_be_bytes());
    preimage.extend_from_slice(&env.commitment);
    assert_eq!(key, sha256(&preimage));
}

#[test]
fn envelope_json_roundtrip() {
    let env = seal_intent(b"hello", 7, &[9u8; 32], &[3u8; 16]).expect("seal");
    let back = EncryptedIntentEnvelope::from_json(&env.to_json()).expect("roundtrip");
    assert_eq!(back, env);
    // The EnvelopeClaim commits to slot, commitment, nonce, and the trader.
    let claim = envelope_claim(&env, "");
    assert!(claim.verify().is_ok());
    assert_eq!(claim.kind(), "ENVELOPE");
    // A different nonce is a different claim.
    let env2 = EncryptedIntentEnvelope {
        nonce: vec![4u8; 16],
        ..env
    };
    let claim2 = envelope_claim(&env2, "");
    assert_ne!(claim.claim_root(), claim2.claim_root());
}

#[test]
fn shamir_split_and_lagrange_reconstruct() {
    let secret = sha256(b"slot secret");
    // Degree-2 polynomial (threshold 3) with small deterministic coefficients.
    let coeffs: Vec<[u64; 4]> = vec![
        bytes_to_fp(&secret),
        [0x1234u64, 0, 0, 0],
        [0x5678u64, 0, 0, 0],
    ];
    let shares = split_secret(&secret, &coeffs, 5);
    assert_eq!(shares.len(), 5);
    // x coordinates are 1..=5.
    for (i, (x, _)) in shares.iter().enumerate() {
        assert_eq!(x[0], (i + 1) as u64);
    }
    // Any 3 shares reconstruct (all C(5,3) = 10 subsets).
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                let subset = [shares[a], shares[b], shares[c]];
                let rec = lagrange_at_zero(&subset);
                assert_eq!(fp_to_bytes(&rec), secret, "subset ({a},{b},{c})");
            }
        }
    }
    // Two shares are not enough to reproduce the secret (the interpolation
    // over a degree-2 polynomial gives the wrong value with overwhelming
    // probability; with these small coefficients it is simply different).
    let two = lagrange_at_zero(&shares[..2]);
    assert_ne!(fp_to_bytes(&two), secret);

    // Reconstruct over the field with random-ish large coefficients.
    let big: Vec<[u64; 4]> = vec![
        bytes_to_fp(&secret),
        from_hex("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
        from_hex("cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe"),
    ];
    let shares = split_secret(&secret, &big, 4);
    for combo in [[0usize, 1, 2], [1, 2, 3], [0, 2, 3], [0, 1, 3]] {
        let subset: Vec<([u64; 4], [u64; 4])> = combo.iter().map(|&i| shares[i]).collect();
        assert_eq!(fp_to_bytes(&lagrange_at_zero(&subset)), secret);
    }
}

#[test]
fn committee_threshold_gate_and_member_addresses() {
    let secret = sha256(b"committee slot secret");
    let coeffs: Vec<[u64; 4]> = vec![bytes_to_fp(&secret), [0xabcdu64, 0, 0, 0]];
    let shares = split_secret(&secret, &coeffs, 5);

    let members: Vec<CommitteeMember> = (0..5)
        .map(|i| CommitteeMember {
            address: member_address(99, i),
            share_hex: hex_encode(&fp_to_bytes(&shares[i].1)),
            x: (i as u64) + 1,
        })
        .collect();
    // Member addresses are deterministic and distinct.
    assert_eq!(member_address(99, 0), member_address(99, 0));
    assert_ne!(member_address(99, 0), member_address(99, 1));
    // sha256("member-{slot_id}-{index}")[:40] hex.
    let h = sha256(b"member-99-0");
    assert_eq!(member_address(99, 0), hex_encode(&h)[..40].to_string());

    let mut committee =
        ThresholdCommittee::new(99, 3, members.clone(), shares.iter().map(|s| s.1).collect())
            .expect("committee");
    assert_eq!(committee.members().len(), 5);

    // Below threshold: no secret, no decryption.
    assert!(committee.reconstruct_secret().is_err());
    committee
        .release_share(&members[0].address)
        .expect("release 0");
    committee
        .release_share(&members[1].address)
        .expect("release 1");
    assert!(
        committee.reconstruct_secret().is_err(),
        "2 of 3 is not enough"
    );
    // Unknown member is an error.
    assert!(committee.release_share("not-a-member").is_err());

    // Third share unlocks the secret and the envelope.
    committee
        .release_share(&members[2].address)
        .expect("release 2");
    assert_eq!(committee.reconstruct_secret().expect("secret"), secret);

    let env = seal_intent(b"apex-envelope-conformance", 99, &secret, &[7u8; 16]).expect("seal");
    assert_eq!(
        committee.decrypt(&env).expect("decrypt"),
        b"apex-envelope-conformance"
    );

    // Release-all also works, and a different slot id does not decrypt.
    let mut all =
        ThresholdCommittee::new(99, 3, members.clone(), shares.iter().map(|s| s.1).collect())
            .expect("committee 2");
    all.release_all();
    assert_eq!(all.reconstruct_secret().expect("secret"), secret);
    let other = seal_intent(b"x", 100, &secret, &[7u8; 16]).expect("seal 100");
    assert!(all.decrypt(&other).is_err(), "envelope for another slot");

    // Degenerate thresholds are rejected.
    assert!(
        ThresholdCommittee::new(99, 0, members.clone(), shares.iter().map(|s| s.1).collect())
            .is_err()
    );
    assert!(ThresholdCommittee::new(99, 6, members, shares.iter().map(|s| s.1).collect()).is_err());
}

#[test]
fn envelope_json_codec_roundtrips_arbitrary_bytes() {
    // The envelope dict is part of the wire format: hex round-trips must be
    // lossless for arbitrary ciphertext/nonce bytes (including 0x00/0xff).
    let bytes: Vec<u8> = (0u8..=255).collect();
    let env = EncryptedIntentEnvelope {
        slot_id: u64::MAX,
        commitment: [0xffu8; 32],
        ciphertext: bytes.clone(),
        nonce: vec![0u8; 16],
    };
    let doc = env.to_json();
    assert_eq!(
        doc.get("slot_id").and_then(|v| v.as_u128().ok()),
        Some(u128::from(u64::MAX))
    );
    let back = EncryptedIntentEnvelope::from_json(&doc).expect("codec");
    assert_eq!(back, env);
    // Malformed envelope dicts are errors, not panics.
    assert!(EncryptedIntentEnvelope::from_json(&apex_protocol::json::Json::obj(vec![])).is_err());
    let mut bad = env.to_json();
    if let apex_protocol::json::Json::Obj(m) = &mut bad {
        m.insert("commitment".into(), apex_protocol::json::Json::str("00"));
    }
    assert!(
        EncryptedIntentEnvelope::from_json(&bad).is_err(),
        "short commitment"
    );
}

#[test]
fn envelope_claim_json_shape_matches_the_reference() {
    // Shape: {"kind": "ENVELOPE", "batch_id": -1, "body": {slot_id,
    // commitment, nonce, trader}, "claim_root": ...}.
    let env = seal_intent(b"shape", 5, &[1u8; 32], &[2u8; 16]).expect("seal");
    let claim = envelope_claim(&env, &"a".repeat(64));
    let doc = claim.to_json();
    assert_eq!(
        doc.get("kind").and_then(|v| v.as_str().ok()),
        Some("ENVELOPE")
    );
    let body = doc.get("body").expect("body");
    assert_eq!(body.get("slot_id").and_then(|v| v.as_u128().ok()), Some(5));
    assert_eq!(
        body.get("trader").and_then(|v| v.as_str().ok()),
        Some("a".repeat(64).as_str())
    );
    assert_eq!(claim.batch_id, -1);
}
