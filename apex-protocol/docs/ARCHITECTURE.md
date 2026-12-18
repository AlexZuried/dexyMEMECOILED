# APEX Protocol Architecture

## Overview

APEX is a blind, uniform-price, netting batch exchange that uses an existing
L1 only for ordering, data availability, and dispute anchors. It runs no
consensus of its own.

Read [THESIS.md](THESIS.md) for the argument, [SPEC.md](SPEC.md) for normative
behaviour, and [THREAT_MODEL.md](THREAT_MODEL.md) for trust assumptions.

## Implementation status

| Component | Status | Location |
|---|---|---|
| Canonical encoding, fixed-point conventions | Implemented | `apex_protocol/core/encoding.py` |
| Ed25519 signing/verification | Implemented | `apex_protocol/utils/crypto.py` |
| Trading intents, validation, replay protection | Implemented | `apex_protocol/core/intent/intent.py` |
| L1-anchored slot derivation | Implemented (reference) | `apex_protocol/core/ordering/slots.py` |
| Threshold-encrypted intent envelopes (Shamir-dealt committee, per-envelope key) | Implemented (reference primitive) | `apex_protocol/network/encryption/threshold.py`, `core/intent/envelope.py` |
| Deterministic batch auction + clearing | Implemented | `apex_protocol/core/batch/auction.py` |
| Netting graph / residual exposure | Implemented | `apex_protocol/core/matching/netting.py` |
| Event-sourced state, snapshots, replay, Merkle state tree + inclusion proofs | Implemented | `apex_protocol/core/state/state_manager.py` |
| Clearing receipts + reference proof checker (optimality, completeness, conservation, state root) | Implemented | `apex_protocol/core/clearing/proof.py`, `core/receipts.py` |
| Solver VCG auction + weighted fallback | Implemented | `apex_protocol/solver/competition/` |
| Crypto binding layer: domain-tagged commitments, Merkle trees (batch/state/cert), hash chains, point seals, beacons | Implemented | `apex_protocol/core/crypto/commit.py` |
| Self-verifying claims, one per core function (SLOT/ENVELOPE/INTENT/CLEARING/NETTING/SOLVER/STATE/RECEIPT) | Implemented | `apex_protocol/core/crypto/claims.py` |
| Clearing certificate: sealed price -> opened price -> recomputed midpoint | Implemented | `apex_protocol/core/crypto/certificate.py` |
| Verifiable clearing capability (one-shot right-to-clear bearer token) | Implemented | `apex_protocol/core/crypto/capability.py` |
| Batch attestation (full proof-of-behaviour chain + attestation root) | Implemented | `apex_protocol/core/crypto/attest.py` |
| Exit witness (value-carrying Merkle proof, root-only verification) | Implemented | `apex_protocol/core/state/state_manager.py` |
| Liquidation-as-intent + Dutch backstop | Implemented (reference) | `apex_protocol/solver/liquidation/engine.py` |
| Watcher monitor (signed alerts) | Implemented (reference) | `apex_protocol/watcher/monitoring/monitor.py` |
| Trader SDK | Implemented (minimal) | `apex_protocol/client/sdk.py` |
| Succinct proof circuit (zkVM/STARK) | Spec only | `docs/design/CLEARING_PROOF.md` |
| P2P gossip / relayer networking | Stub | `apex_protocol/network/*` |
| Solver execution engine / runner loop | Stub | `apex_protocol/solver/engine/`, `scripts/run_solver.py` |
| On-chain settlement / escape hatch | Spec only | `docs/design/BASED_ESCAPE_HATCH.md` |
| Challenge-window optimistic system | Superseded by receipts | — |

## Data flow (one batch)

```
L1 block header
   │  SlotContext(l1_height, l1_hash, l1_timestamp)
   ▼
Traders ──seal_intent(intent, slot_id, committee_secret)──► IntentEnvelope (gossip)
   │                                                              │
   │                                         solvers bid blind (VCGCommitment)
   ▼                                                              ▼
Slot closes ── committee releases ≥ threshold shares ──► decrypt + commitment check
   │
   ▼
BatchAuctionEngine.collect_intents(slot_time) ──► Batch (sorted deterministically)
   │
   ▼
compute_clearing_prices(batch) ──► ClearingResult (uniform price, conservation)
   │
   ├──► DeterministicStateManager.apply_batch(balance_changes, ...) ──► StateDelta + state_root
   ├──► build_receipt(result, state_root, solver)           ──► ClearingReceipt
   └──► build_intent_receipts(executions, ...)              ──► IntentReceipt per intent
                                                                  │
                                      verify_receipt / verify_intent_receipt (anyone, offline)
                                                                  │
                                      L1 posts (batch_id, clearing_hash, state_root, proof)
```

## Module map

- `core/encoding.py` — canonical JSON + fixed-point price conventions.
- `core/intent/intent.py` — `TradingIntent`, `IntentValidator`, commitments.
- `core/intent/envelope.py` — sealed `IntentEnvelope` <-> intent.
- `core/ordering/slots.py` — `SlotContext` derived from an L1 block.
- `core/batch/auction.py` — slot batching + uniform-price clearing.
- `core/matching/netting.py` — netting graph and residual exposure.
- `core/state/state_manager.py` — deterministic state, deltas, snapshots.
- `core/clearing/proof.py` — `ClearingReceipt` + reference checker.
- `core/receipts.py` — per-intent receipts.
- `network/encryption/threshold.py` — threshold committee reference.
- `solver/competition/vcg.py` — VCG auction.
- `solver/competition/solver_competition.py` — bonds, scoring, rotation, slashing.
- `solver/liquidation/engine.py` — liquidation intents + Dutch backstop.
- `watcher/monitoring/monitor.py` — receipt/state alerts.
- `client/sdk.py` — trader builder + receipt signature verification.

## Trade-offs

| Aspect | Decision | Rationale |
|---|---|---|
| Order visibility | Encrypted per slot | Removes front-running; costs ~1 slot latency |
| Execution rights | VCG auction | Truthful bidding; thin markets refuse below `min_solvers` |
| Liquidity | Netting-first | No TVL bootstrap; solvers warehouse residual risk |
| Settlement safety | Receipts + proofs | Fast verification; replaces watcher-liveness assumption |
| Consensus | L1-anchored slots | Zero new security budget; based escape hatch |

## Getting Started

See [README.md](../README.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
