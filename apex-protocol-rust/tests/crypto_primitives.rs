//! Crypto primitive tests: SHA-256, canonical JSON, domain hashing, seals,
//! beacons, Merkle trees, hash chains, and point seals.
//!
//! Every expected value here is computed from the *definition* (FIPS 180-4,
//! Python `json.dumps` canonical form) rather than from the crate itself, so
//! the tests fail if the implementation drifts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use apex_protocol::commit::{
    beacon, beacon_index, domain_hash_json, domain_hash_raw, empty_leaf, seal, verify_seal,
    HashChain, MerkleTree, PointSeal,
};
use apex_protocol::json::{parse, Json};
use apex_protocol::sha256::{hex_decode, hex_encode, sha256, sha256_parts, Sha256};

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

#[test]
fn sha256_fips_180_4_vectors() {
    // The three standard NIST test vectors.
    assert_eq!(
        hex_encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex_encode(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha256_one_million_a() {
    // NIST long message: 1,000,000 repetitions of 'a'.
    let data = vec![b'a'; 1_000_000];
    assert_eq!(
        hex_encode(&sha256(&data)),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_streaming_equals_oneshot() {
    // Feed the same message in every chunk size from 1..=64 and at boundaries.
    let message: Vec<u8> = (0u32..2000).map(|i| (i % 251) as u8).collect();
    let expected = sha256(&message);
    for chunk in [1usize, 7, 31, 55, 56, 57, 63, 64, 65, 128, 129, 500] {
        let mut h = Sha256::new();
        for part in message.chunks(chunk) {
            h.update(part);
        }
        assert_eq!(h.finalize(), expected, "chunk size {chunk}");
    }
}

#[test]
fn sha256_parts_matches_concatenation() {
    let a = b"APEX-CLAIM";
    let b = b"{\"k\":\"v\"}";
    let c = b"tail";
    let mut joined = Vec::new();
    joined.extend_from_slice(a);
    joined.extend_from_slice(b);
    joined.extend_from_slice(c);
    assert_eq!(sha256_parts(&[a, b, c]), sha256(&joined));
}

#[test]
fn hex_roundtrip_and_rejection() {
    let bytes: Vec<u8> = (0u8..=255).collect();
    let hex = hex_encode(&bytes);
    assert_eq!(hex.len(), 512);
    assert_eq!(hex_decode(&hex).expect("decode"), bytes);
    // Case-insensitive decode (Python `bytes.fromhex` accepts both).
    assert_eq!(hex_decode("ABcd").expect("upper"), vec![0xab, 0xcd]);
    assert!(hex_decode("abc").is_err(), "odd length must be rejected");
    assert!(hex_decode("zz").is_err(), "non-hex must be rejected");
}

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

#[test]
fn canonical_json_matches_python_dumps_rules() {
    // Keys sorted, no whitespace, exact integers, escapes like Python.
    let v = Json::obj(vec![
        ("b", Json::u128(1_000_000_000_000_000_000)),
        (
            "a",
            Json::arr(vec![Json::i64(-5), Json::Bool(true), Json::Null]),
        ),
        ("c", Json::str("hi \"there\"\n\t\\")),
    ]);
    assert_eq!(
        String::from_utf8(v.canonical()).expect("utf8"),
        "{\"a\":[-5,true,null],\"b\":1000000000000000000,\"c\":\"hi \\\"there\\\"\\n\\t\\\\\"}"
    );
}

#[test]
fn canonical_json_escapes_control_and_non_ascii() {
    // ensure_ascii=True: non-ASCII becomes \uXXXX; control chars are \u00xx.
    let v = Json::str("\u{1}\u{e9}\u{1f600}");
    assert_eq!(
        String::from_utf8(v.canonical()).expect("utf8"),
        "\"\\u0001\\u00e9\\ud83d\\ude00\""
    );
}

#[test]
fn json_parse_roundtrip_and_errors() {
    let src = r#"{"a":[1,-2,true,false,null,"x\n"],"b":{"c":1000000000000000000000000000000}}"#;
    let parsed = parse(src).expect("parse");
    assert_eq!(
        parsed
            .get("a")
            .and_then(|a| a.as_arr().ok())
            .map(<[Json]>::len),
        Some(6)
    );
    assert_eq!(
        parsed
            .get("b")
            .and_then(|b| b.get("c"))
            .and_then(|c| c.as_u128().ok()),
        Some(1_000_000_000_000_000_000_000_000_000_000u128)
    );
    // Byte-for-byte canonical round trip.
    assert_eq!(
        parse(&String::from_utf8(parsed.canonical()).expect("utf8")).expect("reparse"),
        parsed
    );
    // Malformed inputs are errors, not panics.
    assert!(parse("").is_err());
    assert!(parse("{").is_err());
    assert!(parse("[1,]").is_err());
    assert!(parse("{\"a\":1,}").is_err());
    assert!(parse("01").is_err(), "leading zero is not JSON");
    assert!(parse("\"unterminated").is_err());
    assert!(parse("nul").is_err());
}

#[test]
fn json_parser_rejects_deep_nesting_without_overflowing() {
    // A hostile document of nested `[` would recurse until the native stack
    // overflows and aborts the whole process (an unrecoverable crash, not an
    // error). The parser must refuse past its depth limit with an ordinary
    // `Err`, and must still accept documents nested within the limit.
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let err = parse(&deep).expect_err("deep nesting must be rejected");
    assert!(err.contains("nesting"), "unexpected error: {err}");

    // 60 levels is inside the limit and must still parse and round-trip.
    let ok = format!("{}{}", "[".repeat(60), "]".repeat(60));
    let parsed = parse(&ok).expect("60 levels should parse");
    assert_eq!(
        parse(&String::from_utf8(parsed.canonical()).expect("utf8")).expect("reparse"),
        parsed
    );
}

// ---------------------------------------------------------------------------
// Domain hashing, seals, beacons
// ---------------------------------------------------------------------------

#[test]
fn domain_hash_is_tag_prefixed_sha256() {
    let payload = Json::obj(vec![("x", Json::u64(7))]);
    let want = sha256_parts(&[b"APEX-TEST", payload.canonical().as_slice()]);
    assert_eq!(domain_hash_json("APEX-TEST", &[&payload]), want);

    let raw = sha256_parts(&[b"APEX-RAW", b"abc", b"def"]);
    assert_eq!(domain_hash_raw("APEX-RAW", &[b"abc", b"def"]), raw);
}

#[test]
fn seals_are_tag_separated() {
    let value = Json::str("hello");
    let a = seal("APEX-A", &value);
    let b = seal("APEX-B", &value);
    assert_ne!(a, b, "a seal under one tag must not verify under another");
    assert!(verify_seal("APEX-A", &value, &a));
    assert!(!verify_seal("APEX-B", &value, &a));
    assert!(!verify_seal("APEX-A", &Json::str("hello!"), &a));
    // The JSON *type* is part of the sealed bytes: "1" != 1.
    assert_ne!(seal("T", &Json::str("1")), seal("T", &Json::u64(1)));
}

#[test]
fn beacon_is_derived_from_commitment() {
    let seed = sha256(b"pre-commitment");
    let b = beacon("APEX-BATCH-DRAW", &seed);
    assert_eq!(b, domain_hash_raw("APEX-BATCH-DRAW", &[&seed]));
    assert_ne!(b, seed);
    // Index is deterministic and bounded.
    for n in 1u128..=100 {
        let i = beacon_index("APEX-BATCH-DRAW", &seed, n);
        assert!(i < n);
        assert_eq!(i, beacon_index("APEX-BATCH-DRAW", &seed, n));
    }
    assert_eq!(beacon_index("APEX-BATCH-DRAW", &seed, 0), 0);
}

// ---------------------------------------------------------------------------
// Merkle trees
// ---------------------------------------------------------------------------

fn sample_tree() -> MerkleTree {
    let leaves: Vec<(String, Json)> = vec![
        ("k3".to_string(), Json::u64(3)),
        ("k1".to_string(), Json::u64(1)),
        ("k2".to_string(), Json::u64(2)),
        ("k4".to_string(), Json::u64(4)),
        ("k5".to_string(), Json::u64(5)),
    ];
    MerkleTree::new(&leaves, "LEAF:", "NODE:", empty_leaf())
}

#[test]
fn merkle_root_is_order_independent_and_definition_driven() {
    let t1 = sample_tree();
    // Same leaves inserted in a different order -> same root.
    let mut rev: Vec<(String, Json)> = vec![
        ("k5".to_string(), Json::u64(5)),
        ("k4".to_string(), Json::u64(4)),
        ("k3".to_string(), Json::u64(3)),
        ("k2".to_string(), Json::u64(2)),
        ("k1".to_string(), Json::u64(1)),
    ];
    rev.reverse();
    let t2 = MerkleTree::new(&rev, "LEAF:", "NODE:", empty_leaf());
    assert_eq!(t1.root(), t2.root());
    assert_eq!(t1.keys(), ["k1", "k2", "k3", "k4", "k5"]);

    // Recompute the root by hand from the definition.
    let leaf = |k: &str, v: u64| {
        let doc = Json::obj(vec![("k", Json::str(k)), ("v", Json::u64(v))]);
        sha256_parts(&[b"LEAF:", doc.canonical().as_slice()])
    };
    let l1 = leaf("k1", 1);
    let l2 = leaf("k2", 2);
    let l3 = leaf("k3", 3);
    let l4 = leaf("k4", 4);
    let l5 = leaf("k5", 5);
    let node = |l: &[u8; 32], r: &[u8; 32]| sha256_parts(&[b"NODE:", l, r]);
    let n12 = node(&l1, &l2);
    let n34 = node(&l3, &l4);
    // Level 1 has three nodes, so the odd node is paired with the empty leaf
    // at the NEXT level, exactly like the Python reference:
    //   level 1: n12, n34, n55
    //   level 2: node(n12, n34), node(n55, EMPTY)
    //   level 3: node(level2[0], level2[1])
    let n55 = node(&l5, &empty_leaf());
    let n1234 = node(&n12, &n34);
    let n55e = node(&n55, &empty_leaf());
    let root = node(&n1234, &n55e);
    assert_eq!(t1.root(), root);
}

#[test]
fn merkle_proofs_cover_every_leaf_and_reject_tampering() {
    let tree = sample_tree();
    let leaves: [(&str, u64); 5] = [("k1", 1), ("k2", 2), ("k3", 3), ("k4", 4), ("k5", 5)];
    for (k, v) in leaves {
        let proof = tree.proof(k).expect("proof");
        assert!(
            tree.verify(k, &Json::u64(v), &proof, &tree.root()),
            "valid proof for {k}"
        );
        // Wrong value.
        assert!(!tree.verify(k, &Json::u64(v + 100), &proof, &tree.root()));
        // Wrong root.
        let mut other_root = tree.root();
        other_root[0] ^= 0xff;
        assert!(!tree.verify(k, &Json::u64(v), &proof, &other_root));
        // Wrong key.
        assert!(!tree.verify("nope", &Json::u64(v), &proof, &tree.root()));
    }
    // Garbage proof is rejected without panicking.
    assert!(!tree.verify("k1", &Json::u64(1), b"not json", &tree.root()));
    assert!(!tree.verify("k1", &Json::u64(1), b"{}", &tree.root()));
    assert!(tree.proof("missing").is_err());
}

#[test]
fn merkle_empty_tree_and_single_leaf() {
    let empty = MerkleTree::new(&[], "LEAF:", "NODE:", empty_leaf());
    assert_eq!(empty.root(), empty_leaf());
    assert_eq!(empty.size(), 0);
    assert!(empty.proof("anything").is_err());

    let one = MerkleTree::new(
        &[("k".to_string(), Json::u64(1))],
        "LEAF:",
        "NODE:",
        empty_leaf(),
    );
    let doc = Json::obj(vec![("k", Json::str("k")), ("v", Json::u64(1))]);
    let want = sha256_parts(&[b"LEAF:", doc.canonical().as_slice()]);
    assert_eq!(one.root(), want);
    let proof = one.proof("k").expect("proof");
    assert!(one.verify("k", &Json::u64(1), &proof, &want));
}

// ---------------------------------------------------------------------------
// Hash chain and point seals
// ---------------------------------------------------------------------------

#[test]
fn hash_chain_links_are_order_and_history_sensitive() {
    let c1 = sha256(b"one");
    let c2 = sha256(b"two");
    let mut chain = HashChain::new("APEX-TEST-CHAIN");
    let genesis = chain.head();
    assert_eq!(genesis, domain_hash_raw("APEX-TEST-CHAIN", &[b"GENESIS"]));

    let h1 = chain.link(&c1);
    assert_ne!(h1, genesis);
    let h2 = chain.link(&c2);
    assert_ne!(h2, h1);

    // Definition: link = sha256(tag||"-LINK" || head || commitment || canonical(n)).
    let want_h1 = {
        let mut data = Vec::new();
        data.extend_from_slice(b"APEX-TEST-CHAIN-LINK");
        data.extend_from_slice(&genesis);
        data.extend_from_slice(&c1);
        data.extend_from_slice(b"0");
        sha256(&data)
    };
    assert_eq!(h1, want_h1);

    // Replay in the same order succeeds; any other order fails.
    assert!(chain.verify_replay(&[c1, c2]));
    assert!(!chain.verify_replay(&[c2, c1]));
    assert!(!chain.verify_replay(&[c1]));
    assert!(!chain.verify_replay(&[c1, c1]));
}

#[test]
fn point_seal_binds_value_and_position() {
    let v = Json::u64(123);
    let ps = PointSeal::new("APEX-POINT", v.clone(), 42);
    assert!(ps.verify(None), "stored value opens the seal");
    assert!(ps.verify(Some(&Json::u64(123))));
    assert!(
        !ps.verify(Some(&Json::u64(124))),
        "a different value must not open it"
    );
    assert!(
        !ps.verify(Some(&Json::str("123"))),
        "type is part of the value"
    );
    // Position and tag are bound: the same value at another position or under
    // another tag is a different commitment.
    let other_pos = PointSeal::new("APEX-POINT", v.clone(), 43);
    assert_ne!(ps.sealed(), other_pos.sealed());
    let other_tag = PointSeal::new("APEX-OTHER", v, 42);
    assert_ne!(ps.sealed(), other_tag.sealed());
}
