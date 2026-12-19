# Based Escape Hatch

APEX runs no sequencer. If the designated data root or decryption shares for
a slot are withheld, any participant can force progress:

1. Collect the slot's `IntentEnvelope`s (any honest gossip peer has them).
2. After the slot closes, if committee shares are available, decrypt and run
   `BatchAuctionEngine` locally.
3. Post `(batch_id, clearing_hash, state_root_post, proof)` directly to L1.
4. L1 accepts the first valid root for a slot and pays the honest poster a
   small bounty from the forfeited committee bond.

This is the only "emergency" path, and it uses no privileged role — it is the
same code path with the sequencer/committee removed. It is why APEX's liveness
assumption is "one honest participant with L1 access", not "committee is
honest".
