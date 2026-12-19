# APEX Operations Guide

## Roles and what they run

| Role | Binary/script | State kept | Can be offline? |
|---|---|---|---|
| Trader | wallet/SDK (`apex_protocol.client.sdk`) | private key | yes |
| Solver | `scripts/run_solver.py` (loop stub today) | keys, stake, performance history | yes, others clear |
| Relayer | `scripts/run_relayer.py` (loop stub today) | none (stateless forwarding) | yes |
| Committee member | threshold share holder | epoch key share | no more than `n - threshold` |
| Watcher | `apex_protocol.watcher.monitoring.monitor` | alerts | yes (not a safety requirement) |

## Keys

- Trader/solver identity is an Ed25519 keypair. The public key hex is the
  address used in intents, bids, and state.
- Generate with `apex_protocol.utils.crypto.generate_keypair()`; sign with
  `sign(private_key, payload)`.
- Never share the private key; committee secrets are per-epoch and ephemeral.

## Running a solver

Current runner is a logging loop stub:
```
python scripts/run_solver.py --address <hex-address> --stake 10000 --network local
```
To integrate a real strategy, implement `SolverNode._run_cycle` to:
1. subscribe to `IntentEnvelope`s for the current `SlotContext`
2. submit a `VCGCommitment` via `SolverCompetition.submit_vcg_bid`
3. after clearance, apply `balance_changes` to local state and verify receipts.

## Running a relayer

```
python scripts/run_relayer.py --id relayer-1 --port 9000 --peers <peer>...
```
Relayer loop is a stub; gossip transport is not implemented yet. When wiring
it, messages are `IntentEnvelope` / `EncryptedIntentEnvelope` dicts; dedupe by
`commitment`.

## State sync and snapshots

- New nodes sync from the latest snapshot + replay deltas:
  `DeterministicStateManager.reconstruct_state(height)` returns True only if
  the recomputed root matches.
- Snapshots are zlib-compressed canonical state and verified on load; a
  tampered snapshot raises.
- If a node's state root diverges from the receipt's `state_root`, halt and
  resync from a snapshot; emit a `state-root-divergence` alert.

## Monitoring

`WatcherMonitor.inspect(receipt, result, intents_by_id, expected_state_root)`
returns alerts for any receipt mismatch. Wire alerts to your pager; they are
observation-only and never block settlement.

## Devnet and benchmarks

```
cd apex-protocol
python scripts/devnet.py     # end-to-end single-batch pipeline
python scripts/bench.py      # clearing/state/receipt timings
python scripts/gen_vectors.py  # regenerate tests/vectors/*.json
```

## Recovery checklist

1. **Committee share withheld** -> collect shares from remaining members; if
   below threshold, wait for next slot; if DA root withheld, use the based
   escape hatch (`docs/design/BASED_ESCAPE_HATCH.md`).
2. **Solver missed a commitment** -> `SolverCompetition.slash_solver`; bid bond
   is slashed; batch can be re-run next slot.
3. **Snapshot corruption** -> discard local snapshot, fetch from another node,
   verify root before load.
4. **State divergence** -> compare `state_root` with the latest
   `ClearingReceipt`; replay from nearest verified snapshot.
