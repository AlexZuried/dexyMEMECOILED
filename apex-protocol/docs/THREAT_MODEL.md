# APEX Threat Model

Assumptions:
- The anchoring L1 provides an append-only, reorg-bounded log and data
  availability (or an escape hatch posting path).
- Ed25519 is secure; SHA-256 is collision-resistant.
- At least one honest solver exists for liveness of ordinary batches; at least
  `threshold` honest committee members for decryption.
- Participants are profit-seeking and may be adversarial.

## Adversaries and mitigations

### A1. Latency-advantaged trader / searcher
- **Goal**: see an intent before it executes and trade ahead of it.
- **Mitigation**: intents are encrypted per slot (`core/intent/envelope.py` +
  `network/encryption/threshold.py`); solvers bid on ciphertext; shares are
  released only after the slot closes. There is no plaintext order book to
  observe while it matters.
- **Residual risk**: metadata (submitter address, pair if leaked out-of-band,
  timing) can still be correlated. Mitigation in deployment: decoy envelopes
  and fixed-size padding.

### A2. Colluding solvers / cartel
- **Goal**: split batches, keep surplus, exclude newcomers.
- **Mitigation**: VCG auction makes overstating surplus unprofitable
  (`solver/competition/vcg.py`); rotation uses epoch surplus history and win
  counts, not a predictable modulo; surplus-share anomaly is logged; bonds are
  slashable; external legs require signed quotes so claimed surplus is
  auditable.
- **Residual risk**: with very few solvers, VCG collapses to bilateral
  bargaining. The minimum-solver rule refuses to award such batches.

### A3. Committee coalition / censorship
- **Goal**: decrypt early, withhold shares, or censor an envelope.
- **Mitigation**: Shamir shares over a secp256k1-size field; any `threshold`
  shares reconstruct the slot secret and fewer reveal nothing; shares are
  released per member after slot close; members are chain-seeded
  and rotatable per epoch (`SlotContext.derive_committee_seed`); an envelope's
  commitment binds the ciphertext to the plaintext, so a member cannot swap
  contents. Withholding shares blocks decryption for that slot but does not
  let anyone steal; the batch can be re-run at the next slot.
- **Residual risk**: a `threshold`-sized coalition can decrypt early. This is
  an explicit economic trust assumption; members are bonded and slashed on
  evidence of early release.

### A4. L1 censorship / DA withholding
- **Goal**: prevent a batch from landing or its data from being available.
- **Mitigation**: the chain is used only for roots/proofs; if a slot's DA root
  is withheld, anyone can post the batch root + proof directly (based escape
  hatch). No privileged sequencer exists to bribe.
- **Residual risk**: L1-level censorship of all transactions is out of scope.

### A5. Spammer / adversarial intent flooding
- **Mitigation**: stake-based requirement with reputation discount and load
  multiplier (`IntentValidator.calculate_required_stake`); strictly increasing
  nonces; structural validation at deserialization.
- **Residual risk**: a well-funded attacker can still fill slots. Batch
  capacity is priced by stake, and cheap intents sort behind high-stake ones
  (`Batch.__post_init__`).

### A6. Replay / state divergence
- **Mitigation**: canonical encoding for every hash/signature/state root;
  strictly increasing batch order (`StateOrderError`); parent-root linkage
  during replay; self-contained snapshots verified against their root; no
  wall-clock time in consensus data.
- **Residual risk**: an implementation bug in a client that does not use
  `canonical_bytes` would diverge; the conformance vectors in `tests/vectors/`
  exist to catch that.

### A7. Bad clearing / wrong price
- **Mitigation**: `ClearingReceipt` + `verify_receipt` check uniform price,
  limit compliance, base/quote conservation, and state-root linkage. In
  production the reference checker is replaced by a succinct proof with the
  same claims.
- **Residual risk**: the reference checker trusts the provided executions; it
  is a checker for claims, not a proof of computation. The proof circuit is
  the production answer.

### A8. Cascading liquidations / crash conditions
- **Mitigation**: liquidations are ordinary priority intents; a deterministic
  Dutch-floor backstop fires after `backstop_slots` if no solver bids
  (`solver/liquidation/engine.py`); no privileged liquidator is required.
- **Residual risk**: in a total solver outage beyond the backstop window,
  positions remain open until solvers return; state stays solvent because no
  fill occurs without conservation.

### A9. Griefing watchers/receipts
- **Mitigation**: verification is deterministic and cheap; a watcher needs no
  bond to check a receipt; alerts are observation-only and cannot block
  settlement. Insurance payout requires a verified bad receipt, not an alert.

## Trust summary

| Component | Trust assumption | Failure impact | Recovery |
|---|---|---|---|
| L1 | ordering + DA | liveness | based escape hatch |
| Committee (≥ threshold) | no early decryption | privacy of one slot | rotate members, slash bonds |
| Solver (winner) | executes committed plan | bad fills | receipt verification + slashing |
| Watchers | none required for safety | monitoring gaps | receipts remain verifiable |
| Frontend | none | none | protocol works headless |
