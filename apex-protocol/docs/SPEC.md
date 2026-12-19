# APEX Protocol Specification (Normative)

Version: 0.2 (reference implementation: `apex-protocol/apex_protocol`)

This document is the source of truth for encodings, slot derivation, clearing,
state transitions, receipts, and error behaviour. Any implementation claiming
compatibility MUST reproduce the test vectors in `tests/vectors/`.

## 1. Conventions

- `asset_pair` is `(base, quote)`, e.g. `("ETH", "USDC")`.
- All amounts are integers in the smallest unit of their asset.
- Prices are integer fixed-point: `price_fp = quote_per_base * PRICE_SCALE`
  where `PRICE_SCALE = 10**18`.
- Canonical encoding: deterministic JSON (`sort_keys=true`, compact separators,
  ASCII, `allow_nan=false`). Every hash, signature, delta, snapshot, and state
  root uses `canonical_bytes` (`apex_protocol/core/encoding.py`).
- No floating-point values appear in hashed, signed, or persisted data.
- Consensus functions take consensus time explicitly; wall-clock `time.time()`
  MUST NOT enter hashing, batching, or state.

## 2. Trading intents

Fields (all required except `nonce` default 0 and `priority` default false):
`trader, intent_id, action, asset_pair, amount_in, min_amount_out, deadline,
stake_deposit, signature, nonce, priority`.

- `action ∈ {BUY, SELL, LIQUIDATE}`.
- Structural validation (constructor): `len(asset_pair) == 2`, `amount_in > 0`,
  `min_amount_out > 0`, `stake_deposit > 0`, `nonce >= 0`. Expiry is NOT a
  structural check (historical intents must deserialize for replay).
- BUY: `amount_in` is quote spent; `min_amount_out` is base received.
  Limit price: `amount_in * PRICE_SCALE // min_amount_out` (floor).
- SELL: `amount_in` is base sold; `min_amount_out` is quote received.
  Limit price: `ceil(min_amount_out * PRICE_SCALE / amount_in)`.
- `signing_payload()` = canonical encoding of `to_dict()` minus `signature`.
- Signature = hex Ed25519 over `signing_payload()` by the trader key.
  `trader` is the lowercase hex Ed25519 public key (32 bytes).
- `hash()` = SHA-256 of canonical `to_dict()`.

### 2.1 Validation (`IntentValidator`)

Validation is pure; `validate_and_mark` consumes the nonce atomically.
Fail in this order: expiry (`deadline < current_time`), nonce replay
(`nonce <= last_nonce[trader]` when set), stake (`stake_deposit < required`),
signature. `required_stake = int(base * max(0.1, 1 - rep*0.5) *
(1 + load*2) * (1 + min(amount_in/1e6, 10)*0.1))` with `load ∈ [0,1]`.

Nonce state is a strictly increasing per-trader high-water mark (O(1) memory;
there is no pruning window and therefore no replay after overflow).

## 3. Slots and L1 anchoring

A `SlotContext(l1_height, l1_hash, l1_timestamp, window_ms)` defines a slot.

- `slot_id = int.from_bytes(sha256("APEX-SLOT:" + l1_hash.lower() + ":" +
  l1_height)[:8], "big")`.
- `slot_time = l1_timestamp` is the consensus time passed to the auction.
- Committee seed = first 8 bytes of
  `sha256(canonical({domain:"APEX-COMMITTEE", epoch: l1_height // epoch_size,
  l1_hash}))`.
- No leader election exists in APEX; ordering and DA are inherited from the L1.
  If a slot's DA root is withheld, anyone may post the batch root + proof to
  L1.

## 4. Encryption envelopes

An intents' plaintext (canonical `to_dict()`) is sealed per slot:

- `commitment = sha256(plaintext)`.
- `key = sha256("APEX-ENVELOPE-KEY" || slot_secret || nonce || slot_id_be8 ||
  commitment)`; ciphertext is XOR with a SHA-256 counter-mode keystream.
  Binding the commitment into the key (synthetic-IV) means a repeated nonce
  with different plaintexts still yields independent keystreams; there is no
  XOR two-time-pad. Deployments replace the primitive with Shamir/AEAD over
  the same envelope interface.
- `nonce` is REQUIRED, at least 16 bytes, and MUST be fresh per envelope.
  `SlotEnvelopePool` rejects nonce reuse, duplicate commitments, and enforces
  an optional per-slot envelope cap.
- `EncryptedIntentEnvelope = {slot_id, commitment, ciphertext, nonce}`.
- Decryption requires `threshold` committee shares; a share is bound to
  `(member_address, secret, slot_id)`. Opening verifies the commitment.
- Publication ordering: envelopes are gossiped during the slot; shares are
  released only after the slot closes.

## 5. Batching

`BatchAuctionEngine(state_root_provider=...)` can be wired to
`lambda: state_manager.state_root` so `Batch.state_root` is the real state
root; without a provider the engine uses a deterministic engine-local root.

`BatchAuctionEngine.collect_intents(current_time)` emits a batch only at a
new deterministic slot (`slot = int(current_time // window)` strictly greater
than the last consumed slot) with pending intents. `Batch.creation_time` is
the slot boundary `slot * window`. `Batch.intents` is sorted by
`(not priority, -stake_deposit, deadline, intent.hash())` — liquidation
backstop intents (`priority=True`) first. `Batch.hash()` is SHA-256 of
canonical `{batch_id, creation_time_fp (ms), state_root, intent_hashes}`.

At the slot boundary the engine gates intents: intents with
`deadline < current_time` are rejected (`rejected_intents`), and when a
`validator` is attached, `validate_and_mark` is applied so stake, signature,
and replay checks are enforced and nonces consumed atomically. `add_intent`
returns False once `max_intents_per_batch` is reached.

## 6. Clearing

For each asset pair, with BUY limits descending and SELL limits ascending
(ties by intent hash):

1. Candidate prices = distinct limit prices in the book.
2. For each candidate `P`: demand = Σ `min_amount_out` of buys with limit ≥ P
   (capacity at `P` equals `min_amount_out` because `P ≤ limit` by
   construction); supply = Σ `amount_in` of sells with limit ≤ P. The
   executed base volume is `min(demand, supply)`; candidates achieving the
   maximum volume form an interval `[P_low, P_high]` (limit prices at the
   ends). The clearing price is the **midpoint** `(P_low + P_high) // 2`,
   which splits the interval's surplus symmetrically between buyers and
   sellers instead of anchoring to one side. If no candidate has positive
   volume, the book does not cross and all intents are unmatched.
3. Matched base volume `V = min(demand, supply)`. Allocate fills by price
   priority up to `V` on each side; within a price level, `priority=True`
   intents fill first. A clearing price below `min_price_fp` is treated as no
   cross (dust guard).
4. Uniform price `P` applies to all executions. Seller credits are
   `floor(fill * P / SCALE)`; the quote total is the sum of credits. Buyer
   debits split that exact total proportionally to base fill by largest
   remainder (`_distribute`), so `sum(debits) == sum(credits)` and each debit
   ≤ `ceil(fill * P / SCALE)`.
5. Balance changes: BUY `+base, -quote`; SELL `-base, +quote`. For every asset,
   the sum of deltas across all participants is zero.

`ClearingResult` fields: `batch_id, executions, clearing_prices_fp,
unmatched_intents, total_base_volume, total_quote_volume, state_delta,
balance_changes`.

Liquidation intents (`action=LIQUIDATE`) are ordinary intents in the sell book;
priority liquidation intents carry `priority=true`. If no solver bids within
`backstop_slots`, a deterministic backstop intent is emitted at a Dutch floor
price (`start * (1 - decay_bps * elapsed / 10000)`, clamped to ≥ 1).

### 6.1 Fairness property (normative)

The clearing-price rule has three properties that the protocol treats as part
of its identity, not as tuning parameters:

1. **No privileged price.** The price is a deterministic function of the
   batch's intents only (never of solver order, wall-clock, or submission
   history).
2. **Symmetry.** Among prices that clear the same maximal volume, the midpoint
   gives buyers and sellers equal surplus; the rule is invariant to swapping
   the sides (BUY↔SELL with mirrored limits yields the mirrored price).
3. **Spelling invariance.** Two intents with the same economic meaning but
   different `(amount_in, min_amount_out)` spellings produce the same limit
   price and therefore the same clearing price.

## 7. Solver competition

Two surfaces exist:

### 7.1 Weighted scoring (legacy, deterministic)
`SolverBid` must carry a valid Ed25519 signature from a registered solver,
`MIN_SOLVER_BOND ≤ performance_bond ≤ stake`, unique per auction, bid before
deadline while OPEN. `select_winning_bid(batch_id, now, baseline_prices)`
requires at least `minimum_solvers` bids, scores 60% direction-aware price
improvement (BUY: `(baseline - committed)/baseline`; SELL:
`(committed - baseline)/baseline`, clamped to [0,1]; no baseline ⇒ 0),
30% normalized bond (`min(1, bond / (10*MIN_SOLVER_BOND))`), 10% historical
performance at `now`; ties by solver address; bids within 5% of the top score
rotate by cumulative epoch surplus then fewest wins then address. Finalized
auctions cannot be re-awarded.

### 7.2 VCG auction (preferred)
`VCGCommitment = {solver, batch_id, claimed_surplus_fp, fee_fp, bond,
signature, timestamp}` signed over canonical payload. Net surplus =
`claimed_surplus_fp - fee_fp ≥ 0`. Clear requires `min_solvers` bids; winner =
max net surplus (tie by address); winner pays the second-best net surplus
(`clearing_net_surplus_fp`), retaining `winner_profit_fp`.

## 8. State

`DeterministicStateManager` applies batches in strictly increasing order
(`StateOrderError` otherwise). `StateDelta` includes `batch_id, timestamp,
balance_changes, intent_completions, solver_stake_updates, previous_state_root,
new_state_root, nonce_updates`; serialized canonically with sorted keys.

- `state_root = sha256(canonical({balances (sorted), nonces (sorted),
  solver_stakes (sorted), completed_intents (sorted strings), batch_id}))`.
- `apply_batch` raises `ValueError` if `require_solvency=True` and any
  resulting balance would be negative. `completed_intents_limit` bounds the
  retained completed-intent set (oldest evicted).
- `prune_event_log()` drops deltas already covered by the earliest retained
  snapshot (replay from that snapshot onward still verifies).
- Replay: from the nearest snapshot ≤ target, each delta's
  `previous_state_root` must equal the running root; the final computed root
  must equal the recorded root (`reconstruct_state` returns that result).
- Snapshots are self-contained zlib-compressed canonical state; loading
  verifies the recomputed root.
- **State Merkle tree** (`build_state_tree`): sorted-leaf binary Merkle over
  canonical leaves `balance:<addr>:<asset>`, `nonce:<addr>`, `stake:<solver>`,
  `completed:<intent_id>`, hashed with domain tags `APEX-STATE-LEAF:` and
  `APEX-STATE-NODE:`. `snapshot.merkle_proofs` carries inclusion proofs for
  the first balance leaves; `verify_state_proof(manager, key, proof, root)`
  verifies a proof against the root. The Merkle root is exposed separately
  from `state_root` (the canonical JSON hash) so light clients can verify one
  balance without downloading the full state.

## 9. Receipts and proofs

- `ClearingReceipt = {batch_id, clearing_prices_fp, total_base_volume,
  total_quote_volume, state_root, clearing_hash = sha256(state_delta), solver}`.
- `IntentReceipt` adds per-intent fill, quote, solver, state_root,
  clearing_hash; `digest() = sha256(canonical to_dict())`.
- `verify_receipt(receipt, result, intents_by_id, expected_state_root)` — the
  state root is REQUIRED — checks: batch id, price map, clearing hash, state
  root, uniform price per execution, limit compliance per intent, base and
  quote conservation per pair, **optimality** (the claimed price must equal the
  volume-maximizing price over the supplied intent set), and **completeness**
  (a crossing book must produce executions; no crossing intent may be left
  unfilled on the rationed side). Any violation ⇒ `valid=false` with strings.
- `IntentReceipt` verification checks linkage to the clearing receipt and the
  underlying execution.

## 10. Netting

`netting_graph(executions)` returns per-address per-asset non-zero net deltas.
`residual_exposure(netting)` gives per-asset sums; all zero ⇒ fully netted
(no external liquidity required).

## 11. Error behaviour

| Condition | Behaviour |
|---|---|
| Invalid structural intent | `ValueError` |
| Expired / replayed / under-staked / bad-signature intent | `IntentValidationResult(valid=False, error_message=...)` |
| Out-of-order or duplicate batch | `StateOrderError` |
| Snapshot payload/root mismatch | Exception (`zlib.error` / `StateOrderError`) |
| Wrong-slot or under-threshold decryption | `ValueError` / `PermissionError` |
| Bid with bad signature, duplicate solver, wrong batch, bad bond | rejected (`False` / error string) |
| Auction with fewer than `min_solvers` bids | no winner (`None` / reason string) |
| Expired intent at slot boundary | rejected (`rejected_intents`) |
| Insolvent balance with `require_solvency=True` | `ValueError` |
| Non-optimal / incomplete clearing in receipt | `verify_receipt` returns `valid=false` |

## 12. Cryptographic binding (v0.3)

Every core function emits exactly one **claim** — an immutable, attributable,
self-verifying statement.  Claims are ordered into a hash chain per batch; the
order is part of what is committed:

| Core function | Claim | Cryptographic object that *is* the value |
|---|---|---|
| Ordering (slot) | `SlotClaim` | `slot_id` recomputed from the L1 anchor; committee seed |
| Encryption (envelope) | `EnvelopeClaim` | per-envelope key bound to nonce + commitment + slot |
| Intent | `IntentClaim` | domain-separated signed `hash()` |
| Batch | (intent Merkle root) | `MerkleTree` over signed intents (`APEX-BATCH-LEAF:`) |
| Clearing | `ClearingClaim` | `PriceSeal` -> opened price -> recomputed midpoint |
| Netting | `NettingClaim` | obligation Merkle root + sealed residual + ratio |
| Solver rights | `SolverClaim` | `ClearingCapability` (signed, expiring, one-shot) |
| State | `StateClaim` | pre/post state root, delta hash, Merkle root |
| Proof / receipt | `ReceiptClaim` | binds every earlier claim root in the chain |

### 12.1 Claims

A claim's `claim_root` is
`sha256("APEX-CLAIM" || kind || batch_id || canonical(body))` under the
`APEX-CLAIM-ROOT` domain; its `claim_seal` is the same payload under the
claim's own kind.  `verify()` runs structural checks, then the actor signature
when the claim is attributed (solver claims).  `verify_claim_chain` additionally
enforces that state transitions are contiguous and that a `ReceiptClaim` only
names claims that appear before it.

### 12.2 Clearing certificate

`PriceSeal` commits to `{pair, price_fp}` under `APEX-PRICE-SEAL` before the
price is revealed.  A `ClearingCertificate` carries the seals, the opened
prices, the intent root, the clearing claim root, the state root, and an
optional netting root; its `merkle_root` is a tree over the per-pair entries.
`verify_certificate` checks that every seal opens and the roots bind;
`verify_clearing_certificate` additionally **recomputes** `compute_clearing_prices`
on the batch and requires the certificate and supplied result to equal the
recomputation.  A hidden price mismatch is therefore not a dispute — it is a
failed recomputation.

### 12.3 Clearing capability

`ClearingCapability = (batch_id, batch_root, asset_pair, price_fp, price_seal,
winner, draw_beacon, expiry_batch, signature)`.  It is minted by
`SolverCompetition.mint_clearing_capability` (returns `(capability, SolverClaim)`),
verified by `cap.verify()`, registered by `CapabilityRegistry.register`, and
spent exactly once by `consume(cap, witness)`.  Expired capabilities
(`cap.is_expired(batch_id)`) are void.  The draw beacon is
`beacon("APEX-BATCH-DRAW", batch.hash())` — fixed before any tie-break and
unpredictable to a solver choosing a bid.

### 12.4 Batch attestation

`build_attestation(slot, intents, result, state_claim=..., certificate=...,
netting_claim=..., solver_claim=...)` emits the ordered chain

```
SLOT -> ENVELOPE* -> INTENT* -> CLEARING* -> NETTING? -> SOLVER? -> STATE? -> RECEIPT
```

with `chain_head = HashChain("APEX-ATTESTATION").link(claim_root_i)` and
`attest_root = sha256("APEX-ATTESTATION" || ordered claim roots || chain_head)`.
Reordering, dropping, or re-signing any claim changes the root.  `verify()`
recomputes both and verifies every claim (and the certificate when present);
`verify_attestation(att, expected_intent_root, expected_state_root)` binds the
attestation to a specific batch's inputs.

### 12.5 Exit witness

`export_exit_witness(manager, address, asset)` returns
`{address, asset, key, value, proof, root, batch_id}` where `value` is the
claimed balance and `proof` is its inclusion proof.  `verify_exit_witness(witness,
expected_root)` checks the proof **against the published root only** — no state
manager, no indexer — so a holder can prove the right to exit with one proof.
