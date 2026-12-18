# APEX Protocol Architecture

## Overview

APEX (Adversarial-Proof Exchange) is a decentralized exchange architecture
designed to achieve ~zero protocol cost by externalizing operational
responsibilities to profit-seeking actors. This document describes the target
architecture and clearly marks which components are implemented today.

## Implementation status

| Component | Status | Location |
|-----------|--------|----------|
| Canonical encoding, fixed-point conventions | Implemented | `apex_protocol/core/encoding.py` |
| Ed25519 signing/verification | Implemented | `apex_protocol/utils/crypto.py` |
| Trading intents, validation, replay protection | Implemented | `apex_protocol/core/intent/intent.py` |
| Deterministic batch auction + clearing | Implemented | `apex_protocol/core/batch/auction.py` |
| Event-sourced state, snapshots, replay | Implemented | `apex_protocol/core/state/state_manager.py` |
| Solver bidding, scoring, slashing | Implemented | `apex_protocol/solver/competition/solver_competition.py` |
| Order matching module | Stub | `apex_protocol/core/matching/` |
| P2P gossip / relayer networking | Stub | `apex_protocol/network/*` |
| Solver execution engine | Stub | `apex_protocol/solver/engine/` |
| Liquidation engine | Stub | `apex_protocol/solver/liquidation/` |
| Watcher challenge + monitoring | Stub | `apex_protocol/watcher/*` |
| On-chain settlement / disputes | Not present | `contracts/` (planned) |
| Node runners | Logging loop only | `scripts/run_solver.py`, `scripts/run_relayer.py` |

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    APEX PROTOCOL LAYERS                     │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌───────────┐    ┌───────────┐    ┌───────────┐          │
│  │ TRADERS   │    │ SOLVERS   │    │ RELAYERS  │          │
│  │ (Intent)  │    │ (Execute) │    │(Propagate)│          │
│  └─────┬─────┘    └─────┬─────┘    └─────┬─────┘          │
│        │                │                │                 │
│        ▼                ▼                ▼                 │
│  ┌─────────────────────────────────────────────────┐       │
│  │           INTENT GOSSIP LAYER (P2P)             │       │
│  │  • libp2p-based propagation (planned)           │       │
│  │  • Stake-based rate limiting (implemented)      │       │
│  │  • Deterministic batching (200ms slots)         │       │
│  └─────────────────────────────────────────────────┘       │
│                          │                                  │
│                          ▼                                  │
│  ┌─────────────────────────────────────────────────┐       │
│  │           BATCH AUCTION ENGINE                  │       │
│  │  • Uniform price clearing                       │       │
│  │  • Solver competition                           │       │
│  │  • Anti-cartel mechanisms                       │       │
│  └─────────────────────────────────────────────────┘       │
│                          │                                  │
│                          ▼                                  │
│  ┌─────────────────────────────────────────────────┐       │
│  │        SETTLEMENT & CHALLENGE LAYER (planned)   │       │
│  │  • On-chain settlement (minimal)                │       │
│  │  • 5-minute challenge window                    │       │
│  │  • Watcher incentives                           │       │
│  └─────────────────────────────────────────────────┘       │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## Conventions and wire format

Defined in `apex_protocol/core/encoding.py`:

* `canonical_bytes(obj)` is deterministic JSON (sorted keys, compact
  separators, ASCII, no NaN). All hashes, signatures, deltas, snapshots, and
  state roots go through it.
* `asset_pair` is `(base, quote)`; amounts are integer smallest units.
* Prices are integer fixed-point: `price_fp = quote/base * PRICE_SCALE`
  where `PRICE_SCALE = 10**18`.
* BUY intent: `amount_in` = quote spent, `min_amount_out` = base received.
  Limit price = `amount_in * PRICE_SCALE // min_amount_out`.
* SELL intent: `amount_in` = base sold, `min_amount_out` = quote received.
  Limit price = ceil(`min_amount_out * PRICE_SCALE / amount_in`).

### Signed payloads

* **TradingIntent**: `signing_payload()` = canonical encoding of
  `to_dict()` minus `signature`. Signature is hex Ed25519 by the trader key.
* **SolverBid**: `signing_payload()` = canonical encoding of solver, batch ID,
  commitments (including side and pair), clearing prices, bond, and timestamp
  (rounded to ms). Signature is hex Ed25519 by the solver key.

## Core Components (implemented)

### 1. Intent Layer (`core/intent/`)

* **TradingIntent**: signed expression of trading desire. Structural
  validation is time-independent so historical intents can be replayed.
* **IntentValidator**: expiry check against a supplied `current_time`,
  strictly increasing per-trader nonce (replay protection with O(1) state),
  dynamic stake requirement, and signature verification.
* **IntentCommitment**: solver commitment for one intent (amount, fixed-point
  price, route, side, pair).

### 2. Batch Auction (`core/batch/`)

* **BatchAuctionEngine**: deterministic slot-based batching from a consensus
  timestamp (`slot = floor(t / window)`); `Batch` sorts intents by stake,
  deadline, and hash without mutating the caller's list.
* **Uniform Price Clearing**: for each pair, find the fixed-point price that
  maximizes executed base volume (tie-break: lower imbalance, lower price).
  Allocate fills by price priority. Seller credits are
  `floor(fill * price / PRICE_SCALE)`; buyer debits split exactly the same
  quote total with largest-remainder allocation, so value is conserved to the
  smallest unit.
* **Balance changes**: `ClearingResult.balance_changes` gives per-address
  asset deltas ready for `DeterministicStateManager.apply_batch`.

### 3. State Management (`core/state/`)

* **DeterministicStateManager**: no database; state is reconstructed from
  snapshots + deltas. Batches must be applied in strictly increasing order
  (`StateOrderError` otherwise).
* **StateDelta**: includes `nonce_updates` and parent/child roots. Serialized
  canonically; replay checks the parent root at every step.
* **Snapshots**: self-contained canonical snapshots compressed with zlib.
  Loading verifies the recomputed root against the snapshot's root.

### 4. Solver Competition (`solver/competition/`)

* **SolverAuction**: accepts bids only while OPEN, before the deadline, for
  the right batch, and at most one per solver.
* **SolverCompetition**:
  * `submit_bid` verifies the signature, that the solver is registered with
    stake, and the minimum bond (`MIN_SOLVER_BOND`) <= bond <= stake.
  * `select_winning_bid` requires at least `minimum_solvers` valid bids and
    transitions the auction to FINALIZED (no re-award).
  * Scoring is deterministic and time-parameterized (`now`):
    60% direction-aware price improvement vs supplied baseline prices (BUY:
    lower is better, SELL: higher is better; no baseline => 0), 30%
    normalized bond score, 10% historical performance. Bids within 5% of the
    top score rotate by `batch_id` to prevent monopolies.
  * Cartel detection only logs suspicious identical bids; it does not
    penalize independent solvers converging on one competitive price.
  * Slashing clamps to available stake and logs via `logging`.

## Target Data Flow (networking/settlement steps are planned)

1. **Intent Creation**: trader signs intent with Ed25519 and stake deposit
2. **Gossip Propagation**: relayers propagate to network *(stub)*
3. **Batch Collection**: engine collects intents at deterministic slot boundary
4. **Solver Bidding**: solvers submit signed bids with price improvement
5. **Winner Selection**: deterministic score + rotation
6. **Execution**: winner executes via internal/external routes *(engine stub)*
7. **Settlement**: state delta applied; on-chain settlement *(planned)*
8. **Challenge Window**: watchers can challenge fraudulent executions *(stub)*
9. **Finalization**: state update after challenge period *(planned)*

## Security Model

### Economic Security (design; partial implementation)
- Stake-based spam prevention (implemented in `IntentValidator`)
- Minimum solver bond and slashing (implemented in `SolverCompetition`)
- Challenge rewards: 50% of slash (design)

### Technical Security (implemented)
- Ed25519 signatures over canonical payloads for intents and bids
- Deterministic execution and replay (verified by tests)
- Value conservation in clearing (verified by tests)
- State-root verification for snapshots and event-log replay

### Not yet implemented
- Merkle proofs are placeholders (`_generate_merkle_proofs`)
- No P2P transport, deduplication, or partition handling
- No on-chain contracts or challenge protocol

## Trade-offs

| Aspect | Decision | Rationale |
|--------|----------|-----------|
| Latency | 200ms batch slots | Fairness over speed |
| Finality | 5-min challenge (design) | Security over instant finality |
| State | Event-sourced, no DB | Resilience over query speed |
| Matching | Uniform price, integer fp | Determinism and value conservation |

## Getting Started

See [README.md](../README.md) for installation and usage instructions and
[CONTRIBUTING.md](CONTRIBUTING.md) for the component matrix and invariants.
The original system design requirements are in [DESIGN_BRIEF.md](DESIGN_BRIEF.md).
