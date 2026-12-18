//! Commitments: domain-separated hashing, seals, beacons, Merkle trees,
//! hash chains and point seals — byte-compatible with the Python reference.
//!
//! Everything here is plain SHA-256 over canonical JSON (or raw bytes). There
//! is no new assumption: the crypto *is* the data structure.

use crate::json::Json;
use crate::sha256::{hex_encode, sha256_parts, Sha256};

/// Empty-leaf domain tag; the empty-tree root.
pub const EMPTY_LEAF_DOMAIN: &str = "APEX-CRYPTO-EMPTY-LEAF:";

/// The root of an empty Merkle tree.
#[must_use]
pub fn empty_leaf() -> [u8; 32] {
    sha256_parts(&[EMPTY_LEAF_DOMAIN.as_bytes()])
}

/// `sha256(tag || canonical(part) || ...)` with a human-readable domain tag.
///
/// Mirrors Python `domain_hash(tag, *parts)`: each non-byte part is encoded
/// with canonical JSON; byte parts are hashed verbatim.
#[must_use]
pub fn domain_hash_json(tag: &str, parts: &[&Json]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    for p in parts {
        h.update(&p.canonical());
    }
    h.finalize()
}

/// `sha256(tag || part0_bytes || part1_bytes || ...)` (raw byte parts).
#[must_use]
pub fn domain_hash_raw(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// Deterministic sealed commitment to a JSON value.
#[must_use]
pub fn seal(tag: &str, value: &Json) -> [u8; 32] {
    domain_hash_json(tag, &[value])
}

/// Verify that `sealed` is the seal of `value` under `tag`.
#[must_use]
pub fn verify_seal(tag: &str, value: &Json, sealed: &[u8; 32]) -> bool {
    &seal(tag, value) == sealed
}

/// Public randomness derived from a commitment that predates it.
#[must_use]
pub fn beacon(tag: &str, seed: &[u8; 32]) -> [u8; 32] {
    domain_hash_raw(tag, &[seed])
}

/// Deterministic index in `[0, n)` from a beacon.
#[must_use]
pub fn beacon_index(tag: &str, seed: &[u8; 32], n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let b = beacon(tag, seed);
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&b[..8]);
    u128::from(u64::from_be_bytes(first8)) % n
}

/// A sorted-leaf binary Merkle tree over `(key, value)` leaves.
///
/// Byte-compatible with `apex_protocol.core.crypto.commit.MerkleTree`:
/// leaf = `sha256(leaf_tag || canonical({"k": key, "v": value}))`,
/// node = `sha256(node_tag || left || right)`.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    leaf_tag: String,
    node_tag: String,
    empty: [u8; 32],
    keys: Vec<String>,
    levels: Vec<Vec<[u8; 32]>>,
    index: std::collections::BTreeMap<String, usize>,
}

impl MerkleTree {
    /// Build a tree from `(key, value)` leaves, sorted by key.
    ///
    /// `empty` is the padding leaf used when a level has an odd number of
    /// nodes (and the root of an empty tree).  Different trees use different
    /// empty leaves so their roots cannot be confused across domains.
    #[must_use]
    pub fn new(leaves: &[(String, Json)], leaf_tag: &str, node_tag: &str, empty: [u8; 32]) -> Self {
        let mut sorted: Vec<&(String, Json)> = leaves.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let keys: Vec<String> = sorted.iter().map(|(k, _)| k.clone()).collect();
        let mut index = std::collections::BTreeMap::new();
        for (i, k) in keys.iter().enumerate() {
            index.insert(k.clone(), i);
        }
        let leaf_hashes: Vec<[u8; 32]> = sorted
            .iter()
            .map(|(k, v)| Self::leaf_hash(leaf_tag, k, v))
            .collect();
        let mut levels: Vec<Vec<[u8; 32]>> = vec![leaf_hashes.clone()];
        let mut level = leaf_hashes;
        while level.len() > 1 {
            let mut nxt: Vec<[u8; 32]> = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                let left = pair[0];
                let right = pair.get(1).copied().unwrap_or(empty);
                nxt.push(Self::node_hash(node_tag, &left, &right));
            }
            levels.push(nxt.clone());
            level = nxt;
        }
        Self {
            leaf_tag: leaf_tag.to_string(),
            node_tag: node_tag.to_string(),
            empty,
            keys,
            levels,
            index,
        }
    }

    fn leaf_hash(leaf_tag: &str, key: &str, value: &Json) -> [u8; 32] {
        let payload = Json::obj(vec![("k", Json::str(key)), ("v", value.clone())]);
        sha256_parts(&[leaf_tag.as_bytes(), &payload.canonical()])
    }

    fn node_hash(node_tag: &str, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        sha256_parts(&[node_tag.as_bytes(), left, right])
    }

    /// The root (empty leaf for an empty tree).
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.levels
            .last()
            .and_then(|l| l.first().copied())
            .unwrap_or(self.empty)
    }

    /// Number of leaves.
    #[must_use]
    pub fn size(&self) -> usize {
        self.keys.len()
    }

    /// Sorted keys.
    #[must_use]
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Inclusion proof for `key` (canonical JSON bytes, same shape as Python).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn proof(&self, key: &str) -> Result<Vec<u8>, String> {
        let &idx0 = self
            .index
            .get(key)
            .ok_or_else(|| format!("key {key:?} not in tree"))?;
        let mut idx = idx0;
        let mut siblings: Vec<Json> = Vec::new();
        let depth = self.levels.len().saturating_sub(1);
        for level in self.levels.iter().take(depth) {
            if idx % 2 == 0 {
                let sib = level.get(idx + 1).copied().unwrap_or(self.empty);
                siblings.push(Json::obj(vec![
                    ("side", Json::str("right")),
                    ("hash", Json::str(&hex_encode(&sib))),
                ]));
            } else {
                let sib = level
                    .get(idx.wrapping_sub(1))
                    .copied()
                    .unwrap_or(self.empty);
                siblings.push(Json::obj(vec![
                    ("side", Json::str("left")),
                    ("hash", Json::str(&hex_encode(&sib))),
                ]));
            }
            idx /= 2;
        }
        let doc = Json::obj(vec![
            ("key", Json::str(key)),
            ("siblings", Json::Arr(siblings)),
            ("root", Json::str(&hex_encode(&self.root()))),
        ]);
        Ok(doc.canonical())
    }

    /// Independently check a proof against `expected_root` for `(key, value)`.
    ///
    /// This is *value-free* verification: it proves `(key, value)` is in the
    /// tree whose root is `expected_root`, without holding the tree.
    #[must_use]
    pub fn verify(&self, key: &str, value: &Json, proof: &[u8], expected_root: &[u8; 32]) -> bool {
        let doc = match crate::json::parse(&String::from_utf8_lossy(proof)) {
            Ok(d) => d,
            Err(_) => return false,
        };
        if doc.get("key").and_then(|k| k.as_str().ok()) != Some(key) {
            return false;
        }
        let mut node = Self::leaf_hash(&self.leaf_tag, key, value);
        let siblings = match doc.get("siblings").map(Json::as_arr) {
            Some(Ok(s)) => s,
            _ => return false,
        };
        for sib in siblings {
            let side = match sib.get("side").map(Json::as_str) {
                Some(Ok(s)) => s,
                _ => return false,
            };
            let hash_hex = match sib.get("hash").map(Json::as_str) {
                Some(Ok(s)) => s,
                _ => return false,
            };
            let bytes = match crate::sha256::hex_decode(hash_hex) {
                Ok(b) => b,
                Err(_) => return false,
            };
            if bytes.len() != 32 {
                return false;
            }
            let mut sibling = [0u8; 32];
            sibling.copy_from_slice(&bytes);
            node = match side {
                "right" => Self::node_hash(&self.node_tag, &node, &sibling),
                "left" => Self::node_hash(&self.node_tag, &sibling, &node),
                _ => return false,
            };
        }
        let claimed_root = match doc.get("root").and_then(|r| r.as_str().ok()) {
            Some(r) => r,
            None => return false,
        };
        let root_bytes = match crate::sha256::hex_decode(claimed_root) {
            Ok(b) if b.len() == 32 => b,
            _ => return false,
        };
        let mut root = [0u8; 32];
        root.copy_from_slice(&root_bytes);
        node == root && &root == expected_root
    }
}

/// Append-only hash chain over commitments.
#[derive(Clone, Debug)]
pub struct HashChain {
    tag: String,
    links: Vec<[u8; 32]>,
}

impl HashChain {
    /// New chain with the given domain tag.
    #[must_use]
    pub fn new(tag: &str) -> Self {
        Self {
            tag: tag.to_string(),
            links: Vec::new(),
        }
    }

    /// The chain's head (genesis hash when empty).
    #[must_use]
    pub fn head(&self) -> [u8; 32] {
        self.links
            .last()
            .copied()
            .unwrap_or_else(|| domain_hash_raw(&self.tag, &[b"GENESIS"]))
    }

    /// All link hashes.
    #[must_use]
    pub fn links(&self) -> &[[u8; 32]] {
        &self.links
    }

    /// Append a commitment; returns the new link hash.
    pub fn link(&mut self, commitment: &[u8; 32]) -> [u8; 32] {
        let n = self.links.len();
        let tag = format!("{}-LINK", self.tag);
        let n_json = Json::u64(u64::try_from(n).unwrap_or(u64::MAX));
        let head = self.head();
        let nxt = {
            let mut h = Sha256::new();
            h.update(tag.as_bytes());
            h.update(&head);
            h.update(commitment);
            h.update(&n_json.canonical());
            h.finalize()
        };
        self.links.push(nxt);
        nxt
    }

    /// Replay `commitments` and check the resulting head matches.
    #[must_use]
    pub fn verify_replay(&self, commitments: &[[u8; 32]]) -> bool {
        let mut check = Self::new(&self.tag);
        for c in commitments {
            check.link(c);
        }
        check.head() == self.head() && check.links.len() == self.links.len()
    }
}

/// A sealed scalar at a position (public half of a commitment).
#[derive(Clone, Debug)]
pub struct PointSeal {
    tag: String,
    position: u64,
    value: Json,
    sealed: [u8; 32],
}

impl PointSeal {
    /// Create a seal for `value` at `position` under `tag`.
    #[must_use]
    pub fn new(tag: &str, value: Json, position: u64) -> Self {
        let payload = Json::obj(vec![
            ("position", Json::u64(position)),
            ("value", value.clone()),
        ]);
        let sealed = seal(tag, &payload);
        Self {
            tag: tag.to_string(),
            position,
            value,
            sealed,
        }
    }

    /// The sealed digest.
    #[must_use]
    pub const fn sealed(&self) -> &[u8; 32] {
        &self.sealed
    }

    /// Check that a candidate value (or the stored one) is the preimage.
    #[must_use]
    pub fn verify(&self, value: Option<&Json>) -> bool {
        let v = value.unwrap_or(&self.value);
        let payload = Json::obj(vec![
            ("position", Json::u64(self.position)),
            ("value", v.clone()),
        ]);
        seal(&self.tag, &payload) == self.sealed
    }
}
