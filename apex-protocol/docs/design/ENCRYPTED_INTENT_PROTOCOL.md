# Encrypted Intent Protocol (EIP) — v0

## Envelope
```
EncryptedIntentEnvelope = {
  slot_id: u64,
  commitment: bytes32 = sha256(canonical_intent_plaintext),
  ciphertext: bytes,        # XOR with SHA-256 counter keystream (reference)
  nonce: bytes >= 8
}
IntentEnvelope = { envelope, trader: hex_pubkey, signature }
```

## Slot lifecycle
1. **Pre-slot**: `SlotContext(l1_height, l1_hash, l1_timestamp)` is fixed from
   the L1 header. Committee for the epoch is derived via
   `derive_committee_seed`.
2. **Open**: traders publish `IntentEnvelope`s. Anyone may gossip them; the
   commitment lets receivers deduplicate and order without seeing contents.
3. **Close**: no new envelopes accepted for the slot.
4. **Share release**: each committee member releases its share bound to
   `(address, secret, slot_id)`. Fewer than `threshold` shares ⇒ no decryption.
5. **Open**: share holders reconstruct `slot_secret` and decrypt; each opened
   plaintext is checked against `commitment` before entering the batch.
6. **Clear**: solvers (who bid on ciphertext during the slot) are selected and
   clearing runs on plaintext.

## Reference primitive vs deployment
The reference `seal_intent`/`open_intent` use an XOR keystream keyed by a
slot secret (deterministic, testable). Production replaces this with a DKG
epoch key and Shamir shares: `seal` = AEAD under the epoch key, `open` =
reconstruction from `threshold` shares + AEAD decryption. The envelope shape,
commitment check, and threshold semantics are unchanged.

## Privacy caveats
- Metadata (submitter, timing, envelope size) is visible. Deployments add
  fixed-size padding and optional decoys.
- No claim of full anonymity: the trader address is public; this protocol
  prevents *content* front-running, not identity linkage.
