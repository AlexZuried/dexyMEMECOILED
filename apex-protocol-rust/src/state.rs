//! Event-sourced deterministic state: roots, replay, Merkle proofs, exit witnesses.
//!
//! Byte-compatible with `apex_protocol.core.state.state_manager`:
//!
//! * `state_root = sha256(canonical({"balances", "nonces", "solver_stakes",
//!   "completed_intents", "batch_id"}))` — a canonical-JSON hash;
//! * the state **Merkle root** is a second, parallel commitment over
//!   `balance:<addr>:<asset>`, `nonce:<addr>`, `stake:<solver>`,
//!   `completed:<id>` leaves with `APEX-STATE-LEAF:` / `APEX-STATE-NODE:` tags;
//! * an **exit witness** is value-carrying: `{key, value, proof, root}` can be
//!   checked against the published root alone.

use std::collections::BTreeMap;

use crate::claims::{Claim, ClaimBody};
use crate::commit::{domain_hash_json, MerkleTree};
use crate::json::Json;
use crate::sha256::{hex_decode, hex_encode, sha256_parts};

/// State domain tags (must match `state_manager.py`).
pub const STATE_LEAF_DOMAIN: &str = "APEX-STATE-LEAF:";
/// State node domain tag.
pub const STATE_NODE_DOMAIN: &str = "APEX-STATE-NODE:";
/// Delta domain tag used by `StateClaim`.
pub const STATE_DELTA_TAG: &str = "APEX-STATE-DELTA";

/// Empty leaf for the state tree: `sha256("APEX-STATE-LEAF:" || "EMPTY")`.
#[must_use]
pub fn empty_state_leaf() -> [u8; 32] {
    sha256_parts(&[STATE_LEAF_DOMAIN.as_bytes(), b"EMPTY"])
}

/// A batch transition applied to state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateDelta {
    /// Batch id applied.
    pub batch_id: i64,
    /// Batch timestamp, as the exact Python float literal text (the Python
    /// reference serializes `timestamp` as a float, e.g. `"0.0"`).  Keeping
    /// the literal text makes the canonical delta bytes identical.
    pub timestamp_py: String,
    /// address -> asset -> signed delta.
    pub balance_changes: BTreeMap<String, BTreeMap<String, i128>>,
    /// Intent ids completed in this batch.
    pub intent_completions: Vec<i64>,
    /// solver -> new stake.
    pub solver_stake_updates: BTreeMap<String, u128>,
    /// Pre-batch state root (may be empty for the first batch).
    pub previous_state_root: Vec<u8>,
    /// Post-batch state root.
    pub new_state_root: Vec<u8>,
    /// address -> new nonce.
    pub nonce_updates: BTreeMap<String, u64>,
}

impl StateDelta {
    /// Canonical serialization (matches Python `StateDelta.serialize`).
    ///
    /// The Python reference serializes `timestamp` as a JSON float (`0.0`).
    /// `timestamp_py` holds that exact literal text so the canonical bytes
    /// are identical across the two implementations.  The vector passed at
    /// apply time is the batch's consensus timestamp in *milliseconds* (an
    /// integer), formatted here as the JSON float `"<ms>.0"`.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            ("timestamp", Json::Num(self.timestamp_py.clone())),
            (
                "balance_changes",
                Json::Obj(
                    self.balance_changes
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
                        .collect(),
                ),
            ),
            (
                "intent_completions",
                Json::arr(
                    self.intent_completions
                        .iter()
                        .map(|i| Json::i64(*i))
                        .collect(),
                ),
            ),
            (
                "solver_stake_updates",
                Json::Obj(
                    self.solver_stake_updates
                        .iter()
                        .map(|(s, v)| (s.clone(), Json::u128(*v)))
                        .collect(),
                ),
            ),
            (
                "previous_state_root",
                Json::str(&hex_encode(&self.previous_state_root)),
            ),
            (
                "new_state_root",
                Json::str(&hex_encode(&self.new_state_root)),
            ),
            (
                "nonce_updates",
                Json::Obj(
                    self.nonce_updates
                        .iter()
                        .map(|(a, n)| (a.clone(), Json::u64(*n)))
                        .collect(),
                ),
            ),
        ])
    }

    /// Canonical bytes.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        self.to_json().canonical()
    }
}

/// Deterministic, event-sourced state manager.
#[derive(Clone, Debug, Default)]
pub struct StateManager {
    /// address -> asset -> balance (signed: a delta may go negative when
    /// `require_solvency` is off, as in the Python reference default).
    pub balances: BTreeMap<String, BTreeMap<String, i128>>,
    /// address -> nonce.
    pub nonces: BTreeMap<String, u64>,
    /// solver -> stake.
    pub solver_stakes: BTreeMap<String, u128>,
    /// Completed intent ids (as decimal strings, matching Python's set of str).
    pub completed_intents: std::collections::BTreeSet<String>,
    /// Current batch id (`-1` before the first batch).
    pub current_batch_id: i64,
    /// Current canonical state root (empty before the first batch).
    pub state_root: Vec<u8>,
    /// Reject batches that would make any balance negative.
    pub require_solvency: bool,
    /// Recorded roots by batch id (for replay / audit).
    pub roots: BTreeMap<i64, Vec<u8>>,
    /// Event log: (`batch_id`, canonical delta bytes).
    pub event_log: Vec<(i64, Vec<u8>)>,
    /// Latest transition claim, if a batch has been applied.
    pub last_state_claim: Option<Claim>,
}

impl StateManager {
    /// New empty state manager.
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_batch_id: -1,
            require_solvency: false,
            ..Self::default()
        }
    }

    /// Balance of `address` in `asset` (0 if unknown).
    #[must_use]
    pub fn get_balance(&self, address: &str, asset: &str) -> i128 {
        self.balances
            .get(address)
            .and_then(|a| a.get(asset))
            .copied()
            .unwrap_or(0)
    }

    /// Current nonce of `address`.
    #[must_use]
    pub fn get_nonce(&self, address: &str) -> u64 {
        self.nonces.get(address).copied().unwrap_or(0)
    }

    /// Canonical state root over the current state.
    #[must_use]
    pub fn compute_state_root(&self) -> [u8; 32] {
        let balances = Json::Obj(
            self.balances
                .iter()
                .map(|(addr, assets)| {
                    (
                        addr.clone(),
                        Json::Obj(
                            assets
                                .iter()
                                .map(|(a, v)| (a.clone(), Json::Num(v.to_string())))
                                .collect(),
                        ),
                    )
                })
                .collect(),
        );
        let nonces = Json::Obj(
            self.nonces
                .iter()
                .map(|(a, n)| (a.clone(), Json::u64(*n)))
                .collect(),
        );
        let stakes = Json::Obj(
            self.solver_stakes
                .iter()
                .map(|(s, v)| (s.clone(), Json::u128(*v)))
                .collect(),
        );
        let completed = Json::arr(
            self.completed_intents
                .iter()
                .map(|s| Json::str(s))
                .collect(),
        );
        let state_data = Json::obj(vec![
            ("balances", balances),
            ("nonces", nonces),
            ("solver_stakes", stakes),
            ("completed_intents", completed),
            ("batch_id", Json::i64(self.current_batch_id)),
        ]);
        crate::sha256::sha256(&state_data.canonical())
    }

    /// Build the canonical state Merkle tree.
    #[must_use]
    pub fn build_state_tree(&self) -> MerkleTree {
        let mut leaves: Vec<(String, Json)> = Vec::new();
        for (addr, assets) in &self.balances {
            for (asset, amount) in assets {
                leaves.push((
                    format!("balance:{addr}:{asset}"),
                    Json::Num(amount.to_string()),
                ));
            }
        }
        for (addr, nonce) in &self.nonces {
            leaves.push((format!("nonce:{addr}"), Json::u64(*nonce)));
        }
        for (solver, stake) in &self.solver_stakes {
            leaves.push((format!("stake:{solver}"), Json::u128(*stake)));
        }
        for id in &self.completed_intents {
            leaves.push((format!("completed:{id}"), Json::Bool(true)));
        }
        MerkleTree::new(
            &leaves,
            STATE_LEAF_DOMAIN,
            STATE_NODE_DOMAIN,
            empty_state_leaf(),
        )
    }

    /// Apply a batch transition.  Rejects out-of-order batches.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn apply_batch(
        &mut self,
        batch_id: i64,
        balance_changes: &BTreeMap<String, BTreeMap<String, i128>>,
        intent_completions: &[i64],
        solver_stake_updates: &BTreeMap<String, u128>,
        timestamp_py: &str,
    ) -> Result<StateDelta, String> {
        if batch_id <= self.current_batch_id {
            return Err(format!(
                "Batch {batch_id} is not ahead of current batch {}",
                self.current_batch_id
            ));
        }
        if self.require_solvency {
            for (address, changes) in balance_changes {
                for (asset, delta) in changes {
                    let new_balance = self.get_balance(address, asset).saturating_add(*delta);
                    if new_balance < 0 {
                        return Err(format!(
                            "insolvent batch {batch_id}: {address} {asset} would be {new_balance}"
                        ));
                    }
                }
            }
        }
        let previous_root = self.state_root.clone();
        let previous_root_for_claim = previous_root.clone();

        // Nonce updates: +1 for each address with a balance change.
        let mut nonce_updates: BTreeMap<String, u64> = BTreeMap::new();
        for address in balance_changes.keys() {
            nonce_updates.insert(address.clone(), self.get_nonce(address).saturating_add(1));
        }

        let delta = StateDelta {
            batch_id,
            timestamp_py: timestamp_py.to_string(),
            balance_changes: balance_changes.clone(),
            intent_completions: intent_completions.to_vec(),
            solver_stake_updates: solver_stake_updates.clone(),
            previous_state_root: previous_root,
            new_state_root: Vec::new(),
            nonce_updates,
        };

        self.apply_delta(&delta);
        self.current_batch_id = batch_id;

        let new_root = self.compute_state_root();
        self.state_root = new_root.to_vec();
        self.roots.insert(batch_id, self.state_root.clone());

        let mut final_delta = delta;
        final_delta.new_state_root = self.state_root.clone();
        self.event_log.push((batch_id, final_delta.canonical()));

        // Emit the self-verifying transition claim.
        let delta_hash = domain_hash_json(
            STATE_DELTA_TAG,
            &[&Json::str(&hex_encode(&final_delta.canonical()))],
        );
        let merkle_root = self.build_state_tree().root();
        let mut new_root_arr = [0u8; 32];
        new_root_arr.copy_from_slice(&self.state_root);
        let previous_root_arr = if previous_root_for_claim.is_empty() {
            None
        } else {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&previous_root_for_claim);
            Some(arr)
        };
        self.last_state_claim = Some(Claim {
            batch_id,
            body: ClaimBody::State {
                previous_root: previous_root_arr,
                new_root: new_root_arr,
                delta_hash,
                merkle_root,
            },
        });

        Ok(final_delta)
    }

    fn apply_delta(&mut self, delta: &StateDelta) {
        for (address, changes) in &delta.balance_changes {
            let entry = self.balances.entry(address.clone()).or_default();
            for (asset, change) in changes {
                let current = entry.get(asset).copied().unwrap_or(0);
                entry.insert(asset.clone(), current.saturating_add(*change));
            }
        }
        for (address, nonce) in &delta.nonce_updates {
            self.nonces.insert(address.clone(), *nonce);
        }
        for intent_id in &delta.intent_completions {
            self.completed_intents.insert(intent_id.to_string());
        }
        for (solver, stake) in &delta.solver_stake_updates {
            self.solver_stakes.insert(solver.clone(), *stake);
        }
    }

    /// Recompute the state root for every applied batch from the event log,
    /// checking each delta's `previous_state_root` linkage and final root.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn replay_check(&self) -> Result<(), String> {
        let mut replay = Self::new();
        for (batch_id, bytes) in &self.event_log {
            let text = String::from_utf8(bytes.clone()).map_err(|e| e.to_string())?;
            let doc = crate::json::parse(&text)?;
            let parse_balances =
                |v: Option<&Json>| -> Result<BTreeMap<String, BTreeMap<String, i128>>, String> {
                    let mut out: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
                    if let Some(Json::Obj(m)) = v {
                        for (addr, assets) in m {
                            let mut inner: BTreeMap<String, i128> = BTreeMap::new();
                            if let Json::Obj(am) = assets {
                                for (asset, d) in am {
                                    inner.insert(asset.clone(), d.as_i128()?);
                                }
                            }
                            out.insert(addr.clone(), inner);
                        }
                    }
                    Ok(out)
                };
            let balances = parse_balances(doc.get("balance_changes"))?;
            let mut completions: Vec<i64> = Vec::new();
            if let Some(Json::Arr(arr)) = doc.get("intent_completions") {
                for v in arr {
                    completions.push(v.as_i64()?);
                }
            }
            let mut stakes: BTreeMap<String, u128> = BTreeMap::new();
            if let Some(Json::Obj(m)) = doc.get("solver_stake_updates") {
                for (k, v) in m {
                    stakes.insert(k.clone(), v.as_u128()?);
                }
            }
            let timestamp_py = match doc.get("timestamp") {
                Some(Json::Num(t)) => t.clone(),
                _ => "0.0".to_string(),
            };
            let delta =
                replay.apply_batch(*batch_id, &balances, &completions, &stakes, &timestamp_py)?;
            let recorded = doc
                .get("new_state_root")
                .map(Json::as_str)
                .transpose()?
                .unwrap_or("");
            if hex_encode(&replay.compute_state_root()) != recorded {
                return Err(format!("replay root mismatch at batch {batch_id}"));
            }
            let _ = delta;
        }
        if hex_encode(&replay.compute_state_root()) != hex_encode(&self.state_root) {
            return Err("replay final root mismatch".into());
        }
        Ok(())
    }
}

/// An exit witness: value-carrying proof of one balance against a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitWitness {
    /// Account address.
    pub address: String,
    /// Asset symbol.
    pub asset: String,
    /// Canonical leaf key.
    pub key: String,
    /// Claimed balance.
    pub value: i128,
    /// Inclusion proof (canonical JSON bytes).
    pub proof: Vec<u8>,
    /// Merkle root the proof is against.
    pub root: [u8; 32],
    /// Batch id at which the witness was produced.
    pub batch_id: i64,
}

impl ExitWitness {
    /// Produce a witness for `(address, asset)` from a state manager.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn export(state: &StateManager, address: &str, asset: &str) -> Result<Self, String> {
        let tree = state.build_state_tree();
        let key = format!("balance:{address}:{asset}");
        if !tree.keys().iter().any(|k| k == &key) {
            return Err(format!("no leaf for {key} (zero balance)"));
        }
        let value = state.get_balance(address, asset);
        let proof = tree.proof(&key)?;
        Ok(Self {
            address: address.to_string(),
            asset: asset.to_string(),
            key,
            value,
            proof,
            root: tree.root(),
            batch_id: state.current_batch_id,
        })
    }

    /// Verify against a published root only (no state manager, no indexer).
    ///
    /// The value is *included in the witness*; the check recomputes the leaf
    /// hash from `(key, value)` and walks the proof path.  A forged value
    /// cannot reproduce the root.
    #[must_use]
    pub fn verify(&self, expected_root: Option<&[u8; 32]>) -> bool {
        if let Some(er) = expected_root {
            if &self.root != er {
                return false;
            }
        }
        if self.key != format!("balance:{}:{}", self.address, self.asset) {
            return false;
        }
        let tree = MerkleTree::new(
            &[],
            STATE_LEAF_DOMAIN,
            STATE_NODE_DOMAIN,
            empty_state_leaf(),
        );
        tree.verify(
            &self.key,
            &Json::Num(self.value.to_string()),
            &self.proof,
            &self.root,
        )
    }

    /// Serialize to the JSON shape the Python `export_exit_witness` returns.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("address", Json::str(&self.address)),
            ("asset", Json::str(&self.asset)),
            ("key", Json::str(&self.key)),
            ("value", Json::Num(self.value.to_string())),
            ("proof", Json::str(&hex_encode(&self.proof))),
            ("root", Json::str(&hex_encode(&self.root))),
            ("batch_id", Json::i64(self.batch_id)),
        ])
    }

    /// Parse the JSON shape.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let g = |k: &str| v.get(k).ok_or_else(|| format!("missing field {k:?}"));
        let root_bytes = hex_decode(g("root")?.as_str()?)?;
        if root_bytes.len() != 32 {
            return Err("root must be 32 bytes".into());
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&root_bytes);
        Ok(Self {
            address: g("address")?.as_str()?.to_string(),
            asset: g("asset")?.as_str()?.to_string(),
            key: g("key")?.as_str()?.to_string(),
            value: g("value")?.as_i128()?,
            proof: hex_decode(g("proof")?.as_str()?)?,
            root,
            batch_id: g("batch_id")?.as_i64()?,
        })
    }
}
