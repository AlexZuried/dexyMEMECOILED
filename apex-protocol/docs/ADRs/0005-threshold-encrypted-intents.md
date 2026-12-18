# ADR 0005: Threshold-encrypted intents per L1-anchored slot

- Status: Accepted (reference construction in
  `network/encryption/threshold.py` + `core/intent/envelope.py`)
- Context: transparent order books enable front-running/last-look; a single
  sequencer key is a centralization point.
- Decision: intents are sealed per slot to a chain-seeded committee; shares
  are bound to `(member, secret, slot)` and released after slot close;
  envelopes carry `sha256(plaintext)` commitments.
- Consequences: solvers bid blind; production swaps the XOR reference
  primitive for Shamir-shared keys over the same interface; committee is a
  bonded, rotatable liveness dependency.
