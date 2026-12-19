# How APEX Generates Its Cryptography

**Thesis.** A protocol that says *"the crypto is the clearing"* owes an exact
answer to one question: **where does every byte of cryptographic material come
from, and who can predict it?** This document answers that for every value in
the system — the secret, the envelope, the price, the claim, the root, the
witness, the capability — and states precisely which values are *drawn* from
entropy and which are *derived* by hashing something the chain already fixed.

The short answer:

> **One value is drawn. Everything else is derived.**
>
> Exactly one 32-byte slot secret is drawn from a CSPRNG per slot. Every other
> cryptographic value in a batch — envelope keys, ciphertexts, commitments,
> intent hashes, the clearing price's seal, the claim roots, the chain head,
> the attestation root, the state root, the state Merkle root, the exit
> witness, the capability id — is a **pure function of data that is already
> public or already committed**. There is no second secret, no oracle, no
> randomness beacon to trust, no extra signature to coordinate.

That property is what makes the system verifiable offline and provable in a
zkVM: the verifier needs *no* randomness, because there is none to check.

This document is the companion to the two implementations:

- Python reference: `apex-protocol/apex_protocol/core/crypto/`
- Rust reference: `apex-protocol-rust/` (std-only, zero dependencies,
  `#![forbid(unsafe_code)]`) — reproduces every digest below byte-for-byte.

---

## 0. The one genuinely non-standard idea

Most systems layer cryptography on top of a state machine: signatures for
authorisation, hash chains for logs, Merkle trees for data availability. APEX
binds a **domain-separated hash to every state transition itself**, so that a
state transition does not *accompany* a proof — **it is one**.

| Hole in a normal venue | What APEX puts in the hole |
|---|---|
| "Trust the published clearing result." | `ClearingCertificate` — a sealed price that opens to the midpoint rule. Verification is recomputation. |
| "Trust the venue's claim that it cleared." | `ClearingClaim` — `claim_root` over the price, volumes, intent root, state root. |
| "Trust the solver's receipt." | `ClearingReceipt` + `verify_receipt` (SPEC §9): recomputes optimality and completeness. |
| "Trust the state root." | Two parallel roots: canonical-JSON state root (state) and sorted-leaf Merkle root (inclusion proofs). |
| "Trust the sequencer's slot." | Slot id derived from an L1 block hash; no consensus of its own. |
| "Trust the committee rotation." | Committee seed derived from the same L1 block; no leader election. |
| "Trust the balance the venue reports." | `ExitWitness` — `(key, value, proof)` verifiable against a published root alone. |
| "Trust the solver's right to clear." | `ClearingCapability` — a one-shot token bound to a sealed price. |

Everything below is the concrete byte-level specification of that table.

---

## 1. The one drawn value: the slot secret

```
slot_secret  <-  secrets.token_bytes(32)          # CSPRNG, dealer-generated
```

- Drawn by `deal_slot_secret` (`apex_protocol/network/encryption/threshold.py`).
- Used to seal every envelope for one slot; **discarded** after the slot's
  envelopes are sealed (the dealer is ephemeral; production substitutes a DKG).
- Split into `n` Shamir shares over the **secp256k1 field prime**
  `p = 2^256 - 2^32 - 977` with a degree `t-1` polynomial whose constant term
  is the secret:

```
secret_int   = int.from_bytes(slot_secret, "big") mod p
coefficients = [secret_int, r_1, ..., r_{t-1}]     r_i <- CSPRNG in [1, p)
share_i      = eval_poly(coefficients, x = i + 1)  mod p   for i in 0..n
member_addr_i = sha256("member-{slot_id}-{i}")[:40]        (hex, 20 bytes)
```

- Reconstruction is Lagrange interpolation at zero over any `t` shares.
  Fewer than `t` shares reveal nothing (information-theoretic: a degree
  `t-1` polynomial with fewer than `t` points is consistent with every
  secret).
- The Rust crate implements the same field arithmetic
  (`src/envelope.rs`: `fp_add`, `fp_mul`, `fp_inv`, `fp_pow`, `fp_reduce`,
  `split_secret`, `lagrange_at_zero`) with explicit carry reduction
  `2^256 - p = 0x1000003D1` and algebraic-identity tests.

**Predictability:** the secret is unpredictable until `t` shares are released.
Its *distribution* is uniform over `[0, 2^256)`, reduced mod `p` (the
`2^-32`-ish bias is ~`2^-224` and not exploitable).

---

## 2. The slot anchor: everything the chain fixes

No consensus, no leader, no beacon. A slot *is* an existing L1 block:

```
payload   = "APEX-SLOT:{l1_hash.lower()}:{l1_height}"
slot_id   = int.from_bytes(sha256(payload)[:8], "big")

epoch     = l1_height // epoch_size                       # default epoch_size = 1
seed_doc  = canonical({"domain": "APEX-COMMITTEE",
                       "epoch": epoch,
                       "l1_hash": l1_hash.lower()})
committee_seed = int.from_bytes(sha256(canonical(seed_doc))[:8], "big")
```

- `slot_id` is **derived from a block hash**, so ordering, reorg resistance and
  data availability are inherited, not bought.
- `committee_seed` picks the committee for the epoch from a value nobody can
  grind after the block is mined.
- Both are the *body* of a `SLOT` claim (`APEX-CLAIM`, `kind="SLOT"`), and
  `SlotClaim._verify_body` **recomputes** `slot_id` and `committee_seed` from
  the anchor fields — a slot cannot be claimed against a different block.
- `slot_time = l1_timestamp` is the consensus clock for the batch engine.
  (Reference detail reproduced in Rust: Python's `//` on floats is
  `floor(a/b)` *snapped*, so `100.0 // 0.2 == 499`, not `500`.)

**Predictability:** public. Anchored to an L1 block that already exists, so
everyone derives the same value and no one chooses it.

---

## 3. The envelope: a key nobody holds until the slot closes

```
commitment     = sha256(plaintext_intent_bytes)               # public commitment
envelope_key   = sha256("APEX-ENVELOPE-KEY" || slot_secret || nonce
                        || slot_id_be64 || commitment)
keystream_k    = sha256(envelope_key || slot_id_be64 || counter_be64)   counter = 0,1,2,...
ciphertext     = plaintext XOR keystream
nonce          >= 16 bytes, unique per envelope (the synthetic-IV binding)
```

- `commitment = sha256(plaintext)` is **independent of the secret**: anyone
  can deduplicate and order ciphertexts without decrypting.
- `envelope_key` mixes (slot secret ‖ nonce ‖ slot ‖ commitment), so reusing a
  nonce under the same secret still yields different keys for different
  plaintexts.
- The reference XOR keystream is a *reference primitive*; the Shamir layer and
  the envelope shape are the protocol. Production swaps the AEAD, not the
  threshold layer.
- On open, the plaintext is re-hashed and compared to `commitment`; a mismatch
  is an error.
- The `ENVELOPE` claim commits to `{slot_id, commitment, nonce, trader}`.

**Predictability:** ciphertext is indistinguishable from random until `t`
committee members release shares. The commitment is public by design.

---

## 4. The intent hash: what the trader signs, what the batch commits to

```
intent_dict  = {trader, intent_id, action, asset_pair, amount_in,
                min_amount_out, deadline, stake_deposit, signature,
                nonce, priority}
intent_hash  = sha256("APEX-INTENT" || canonical_bytes(intent_dict))
```

- The **domain tag** `APEX-INTENT` makes an intent hash unusable as a batch
  hash, a bid hash, or any other role.
- `signing_payload` is the canonical dict **minus** `signature`; the hash
  covers the full dict including it (so a re-signature is a different hash
  while the signed message is unchanged).
- `limit_price_fp` (quote per base, scaled by `10^18`):
  - BUY `= (amount_in * 10^18) // min_amount_out` (floor: a price one tick
    above the limit is not acceptable)
  - SELL/LIQUIDATE `= ceil(min_amount_out * 10^18 / amount_in)` (ceil: a price
    one tick below the limit is not acceptable)

**Predictability:** public. Deterministic from the trader's own fields.

---

## 5. The batch: derived from slot time + deterministic sort

```
sort_key   = (not priority, -stake_deposit, deadline, intent_hash)   # tuple compare
creation_time_fp = round(slot_time * 1000)
batch_hash = sha256(canonical({
    "batch_id": batch_id,
    "creation_time_fp": creation_time_fp,
    "state_root": state_root.hex(),
    "intent_hashes": [i.hash().hex() for i in sorted_intents],
}))
draw_beacon = sha256("APEX-BATCH-DRAW" || batch_hash)
intent_root = MerkleTree({"i.hash().hex()": i.to_dict()},
                         leaf_tag="APEX-BATCH-LEAF:",
                         node_tag="APEX-BATCH-NODE:").root
```

- Minting a Merkle leaf: `leaf = sha256(leaf_tag || canonical({"k": key, "v": value}))`;
  node: `sha256(node_tag || left || right)`; an odd node is paired with the
  domain-separated empty leaf `EMPTY_LEAF = sha256("APEX-CRYPTO-EMPTY-LEAF:")`.
- `draw_beacon` is **derived from the batch's own commitment** — so it is fixed
  before any solver/tie choose and cannot be ground by a solver bidding on it.
  This is the opposite of a "post-batch randomness beacon": the randomness is
  a *commitment* to the batch, not a draw from an oracle.

**Predictability:** public and deterministic given the batch contents.

---

## 6. The clearing price: sealed *then* opened (crypto IS the clearing)

The clearing rule is pure arithmetic on the batch (midpoint of the
volume-maximising crossing price over the sorted book). Because it is pure,
the price can be **committed before the book is revealed** and opened after:

```
price_note    = {"pair": [base, quote], "price_fp": clearing_price_fp}
price_seal    = sha256("APEX-PRICE-SEAL" || canonical(price_note))
```

- A light client holding `price_seal` and the opened price checks the **seal**
  alone (one-wayness of SHA-256).
- A client holding the intent root checks the seal **and** that re-running
  `_find_clearing_price` on the batch yields the opened price.
- The `ClearingClaim` (`kind="CLEARING"`) binds the opened price to the
  volumes, `intent_root` and `state_root`:

```
claim_payload = canonical({"domain": "APEX-CLAIM", "kind": "CLEARING",
                           "batch_id": batch_id, "body": {...}})
claim_root    = sha256("APEX-CLAIM-ROOT" || claim_payload)
claim_seal    = sha256("CLEARING-SEAL" || claim_payload)
```

**Predictability:** the sealed hash is public immediately; the price it opens
to is determined by the book and cannot be substituted afterwards without
breaking the seal.

---

## 7. The claim chain: one self-verifying object per core function

Every core function emits a claim. Each carries the same envelope structure:

```
signing_payload = canonical({"domain": "APEX-CLAIM", "kind": K,
                             "batch_id": B, "body": {...}})
claim_root      = sha256("APEX-CLAIM-ROOT" || signing_payload)
claim_seal      = sha256(K + "-SEAL" || signing_payload)
```

The eight kinds, their bodies, and where the body values come from:

| kind | body | derived from |
|---|---|---|
| `SLOT` | `l1_height, l1_hash, slot_id, committee_seed, window_ms` | L1 block hash (recomputed on verify) |
| `ENVELOPE` | `slot_id, commitment, nonce, trader` | `sha256(plaintext)`, nonce |
| `INTENT` | `intent_hash, trader, intent_signature` | intent dict |
| `CLEARING` | `asset_pair, clearing_price_fp, total_base_volume, total_quote_volume, intent_root, state_root` | clearing result + state |
| `NETTING` | `obligation_root, netting_ratio_bps, residual_count, gross_volume` | obligation graph Merkle root |
| `SOLVER` | `capability_id, draw_beacon, winner, payment_fp` | capability + beacon |
| `STATE` | `previous_root, new_root, delta_hash, merkle_root` | state transition |
| `RECEIPT` | `component_roots[]` | roots of every prior claim |

**Two roots per batch, and they are not the same root:**

- `digest_claims(claims)` = `sha256("APEX-CLAIM-ROOT-SET" || canonical([...roots...]))`
  — an order-sensitive set root;
- `verify_claim_chain` additionally checks contiguity of `STATE` transitions
  (`previous_root` must equal the last `new_root`) and that every `RECEIPT`
  component root exists earlier in the chain.

**Predictability:** everything is derived; the only inputs are the claims
themselves and the claim roots already computed.

---

## 8. The attestation root: one 32-byte post per batch

```
chain      = HashChain("APEX-ATTESTATION")           # genesis = sha256(tag || "GENESIS")
for c in claims_in_order:
    chain.link(c.claim_root)      # link_n = sha256(tag || "-LINK" || head || commitment || canonical(n))
chain_head = chain.head()

attest_root = sha256("APEX-ATTESTATION" ||
                     canonical([hex(claim_root) for claim in claims]) ||
                     canonical(hex(chain_head)))
```

- Order matters: swapping two claims changes `chain_head` and `attest_root`.
- Removing a claim breaks the `RECEIPT` component list and the chain head.
- `attestation_beacon = sha256("APEX-ATTESTATION-DRAW" || attest_root)` is the
  tie-break/rotation seed derived from the post — again no oracle.
- A settlement posts **one 32-byte `attest_root`** for the whole batch; the
  `ClearingCertificate` (price seals → opened prices → `certificate_root`)
  travels with it, and its own Merkle root is built over
  `pair:{A}:{B} -> {price_fp, sealed, opens, base_volume, quote_volume}` plus
  `intent_root`, `claim_root`, `state_root`, `netting_root`.

**Predictability:** public and deterministic from the claims.

---

## 9. The state: two roots, two jobs

`StateDelta` is the canonical record of a transition:

```
{"batch_id": B,
 "timestamp": <float literal, e.g. 0.0>,
 "balance_changes": {addr: {asset: signed_i128}},
 "intent_completions": [...],
 "solver_stake_updates": {solver: stake},
 "previous_state_root": hex, "new_state_root": hex,
 "nonce_updates": {addr: nonce}}
```

1. **State root** (`StateManager.state_root`) — a canonical-JSON hash:

```
sha256(canonical({"balances": {...}, "nonces": {...},
                  "solver_stakes": {...}, "completed_intents": [...],
                  "batch_id": current_batch_id}))
```

2. **State Merkle root** (`build_state_tree(state).root`) — a sorted-leaf
   Merkle tree over the leaves below, for inclusion proofs:

```
balance:{addr}:{asset}  -> amount
nonce:{addr}            -> nonce
stake:{solver}          -> stake
completed:{intent_id}   -> true
leaf = sha256("APEX-STATE-LEAF:" || canonical({"k": key, "v": value}))
node = sha256("APEX-STATE-NODE:" || left || right)
EMPTY = sha256("APEX-STATE-LEAF:" || "EMPTY")
```

The two roots are deliberately **not equal** (SPEC: "the two roots are not the
same root"). A `State` claim carries both, plus

```
delta_hash = sha256("APEX-STATE-DELTA" || canonical(hex(delta.serialize())))
```

— note the hex *text* of the delta is JSON-encoded as a string part.

**Exit witness** (`ExitWitness`) = `(address, asset, key, value, proof, root,
batch_id)` where `proof` is the canonical sibling path
`{"key", "siblings":[{"hash","side"}], "root"}`. Verification needs **only
the published root**: recompute the leaf from `(key, value)`, walk the path,
compare. No indexer, no state manager, no venue.

**Predictability:** all derived from state. The `timestamp` field is
serialised as a JSON float because the Python reference does; the Rust
implementation carries that exact literal text to stay byte-identical.

---

## 10. The capability: one-shot right to clear

```
cap_payload = canonical({"domain": "APEX-CLEARING-CAP",
                         "batch_id", "batch_root" (hex), "asset_pair",
                         "price_fp", "price_seal" (hex), "winner",
                         "draw_beacon" (hex), "expiry_batch"})
cap_id      = sha256("APEX-CLEARING-CAP-ID" || cap_payload)
signature   = Ed25519(winner_key, cap_payload)        # Ed25519 layer (Python)
```

- `cap.verify()` checks **two** things: `price_seal` opens to
  `{"pair": [...], "price_fp": ...}` under `APEX-PRICE-SEAL`, and the winner's
  signature verifies over `cap_payload`.
- The registry is the whole liveness rule: minted → **consumed once** by the
  first witness. No challenge window, no watcher, no second chance.
- Expiry is a batch-id comparison (`batch_id > expiry_batch`).
- The Rust crate implements the payload/id/seal check and the one-shot
  registry (`src/capability.rs`); the Ed25519 signature check plugs in behind
  the same payload without touching any digest.

**Predictability:** public once minted; uniqueness is the point.

---

## 11. Summary table: drawn vs derived

| value | source | who can predict it |
|---|---|---|
| `slot_secret` (32 B) | **CSPRNG** (dealer, per slot) | nobody until `t` shares release |
| Shamir `r_i` coefficients | **CSPRNG** in `[1, p)` | nobody |
| `l1_hash`, `l1_height` | L1 block | everyone (after the block) |
| `slot_id`, `committee_seed` | derived: `sha256("APEX-SLOT:…")`, `sha256(APEX-COMMITTEE…)` | everyone |
| envelope key, keystream, ciphertext | derived from `slot_secret` + nonce + commitment | only `t` share holders |
| `commitment` | `sha256(plaintext)` | everyone |
| intent hash, limit price | derived from intent dict | everyone |
| batch hash, `draw_beacon`, `intent_root` | derived from batch | everyone |
| `price_seal`, opened price | derived from book | everyone (rule is public) |
| claim roots, `claim_seal`, `digest_claims` | derived from claim bodies | everyone |
| `chain_head`, `attest_root`, `attestation_beacon` | derived from ordered claims | everyone |
| state root, state Merkle root, `delta_hash` | derived from state | everyone |
| exit witness `proof` | derived from state tree | everyone |
| capability id, `price_seal` binding | derived | everyone |
| capability Ed25519 signature | signing key held by winner | only winner (verifiable by all) |

**One drawn secret. One signing key per actor. Every other value is a
deterministic hash of something already fixed.**

---

## 12. Cross-implementation pinning (and the CI that enforces it)

The Rust crate `apex-protocol-rust/` re-implements all of the above with
**zero dependencies** and `#![forbid(unsafe_code)]`. To make "byte-compatible"
a checkable claim rather than an aspiration:

- `apex-protocol/scripts/gen_rust_vectors.py` runs the Python reference and
  writes `apex-protocol-rust/vectors/conformance.json` with the exact expected
  digests: `slot_id`, `committee_seed`, claim roots/payloads, `batch_hash`,
  `draw_beacon`, `intent_root`, clearing prices, executions, state root,
  Merkle proof, `delta_canonical`, `netting_claim` roots, certificate roots,
  claim chain, `attest_root`, `verify_receipt`, and an envelope seal/open
  round trip.
- `apex-protocol-rust/src/bin/conformance.rs` reads that file, recomputes
  everything, and exits non-zero on the first mismatch —
  `ALL CONFORMANCE CHECKS PASSED` means every digest agreed byte-for-byte.
- `.github/workflows/rust-ci.yml` **regenerates** the vectors from Python in
  CI and fails if the committed file is stale, so the two implementations
  cannot drift apart in a one-sided change.
- 55 Rust integration tests cover the same primitives plus adversarial cases
  (lying receipt, re-sealed price, stripped claim, reordered chain, forged
  witness, one-shot capability).

## 13. What is out of scope (honestly stated)

- **Ed25519** production/verification lives in the Python reference and the
  Rust crate leaves a typed seam for it; no reimplementation is attempted here
  (a hand-rolled curve would be the opposite of the safety goal).
- The XOR keystream envelope is a **reference primitive**, not a claim of
  IND-CCA security; the Shamir layer and envelope shape are what the spec pins.
- The DKG that replaces the dealer is spec/roadmap, not code.
- `SHA-256` is assumed collision-resistant; the claim that a seal "opens"
  rests on preimage resistance, which is the standard assumption.

---

*See also: [ENCRYPTED_INTENT_PROTOCOL.md](ENCRYPTED_INTENT_PROTOCOL.md),
[CLEARING_PROOF.md](CLEARING_PROOF.md), [BASED_ESCAPE_HATCH.md](BASED_ESCAPE_HATCH.md),
and `apex-protocol-rust/README.md`.*
