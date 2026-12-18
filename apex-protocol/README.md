# APEX Protocol - Adversarial-Proof Exchange

## Overview

APEX is a decentralized exchange (DEX) architecture designed to achieve
~zero protocol cost by externalizing operational responsibilities to
profit-seeking actors (solvers, relayers, watchers).

> **Implementation status**: the core matching, state, intent, and solver
> competition libraries are implemented and tested (see
> [CONTRIBUTING.md](docs/CONTRIBUTING.md) for the exact component matrix).
> The P2P gossip/relayer network, watcher/challenge system, settlement
> contracts, and node runners are **stubs** and are not production-ready.
> See [DESIGN_BRIEF.md](docs/DESIGN_BRIEF.md) for the full target design and
> [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the current architecture.

## Core Principles

1. **Self-Sustaining Economics**: No token inflation, no subsidies, all actors profit-driven
2. **Permissionless Infrastructure**: Anyone can become solver, relayer, or watcher
3. **Zero-Cost Infra Model**: No centralized servers, state is reconstructible
4. **Deterministic Execution**: All matching logic is deterministic and replayable
5. **Minimal On-Chain Footprint**: Chain used only for settlement and disputes

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    APEX PROTOCOL LAYERS                     │
├─────────────────────────────────────────────────────────────┤
│  TRADERS → INTENT GOSSIP → BATCH AUCTION → SETTLEMENT      │
│     ↓          ↓              ↓              ↓              │
│  Stake    P2P Prop      Solver Comp    On-Chain + Challenge│
└─────────────────────────────────────────────────────────────┘
```

## Directory Structure

- `apex_protocol/` - Python package (import as `apex_protocol.*`)
  - `core/intent/` - Signed intents, validation, stake + replay protection
  - `core/batch/` - Deterministic batch auction engine (uniform price clearing)
  - `core/state/` - Deterministic event-sourced state, snapshots, replay
  - `core/encoding.py` - Canonical encoding + fixed-point price conventions
  - `core/matching/` - Stub (matching currently lives in `core/batch/`)
  - `network/gossip/`, `network/relayer/` - Stubs (not implemented)
  - `solver/competition/` - Signed solver bids, scoring, anti-monopoly rotation
  - `solver/engine/`, `solver/liquidation/` - Stubs (not implemented)
  - `watcher/challenge/`, `watcher/monitoring/` - Stubs (not implemented)
  - `utils/crypto.py` - Ed25519 signature helpers
- `contracts/` - Smart contracts for settlement and disputes (not present yet)
- `scripts/` - Node runners (`run_solver.py`, `run_relayer.py`) — currently
  logging/loop stubs; the core loops are not wired to a P2P network.
- `tests/` - Test suite
- `docs/` - Architecture, design brief, contributing guide

## Getting Started

### Prerequisites

- Python 3.9+ (CI uses 3.11)
- Node.js 18+ (for frontend, future)
- Rust (optional, for performance-critical components, future)

### Installation

Run these commands from the `apex-protocol/` directory:

```bash
cd apex-protocol

# Install dependencies
pip install -r requirements.txt
# or install the package in editable mode with dev extras:
pip install -e ".[dev]"

# Run tests
python -m pytest -q

# Start a solver node (stub loop; --address is required)
python scripts/run_solver.py --address 0xYOUR_SOLVER_ADDRESS

# Start a relayer node (stub loop; --id is required)
python scripts/run_relayer.py --id relayer-1
```

## Key Features

### Intent-Based Trading
Traders express *what* they want, not *how* to execute. Solvers compete to provide best execution.
Intents are Ed25519-signed and bound to a strictly increasing per-trader nonce.

### Batch Auctions
Deterministic batching at slot boundaries (`batch_window_ms`, default 200ms) using a
consensus timestamp. Uniform price clearing in integer fixed-point arithmetic
(`PRICE_SCALE = 10**18`), conserving quote value between buyers and sellers.

### Solver Competition
Multiple solvers submit signed bids with price-improvement commitments and a
performance bond. Selection requires `min_solvers` bids and rotates among top
bidders deterministically to prevent monopolies.

### Challenge-Based Security (design; not implemented)
Watchers are intended to monitor settlements and challenge fraudulent executions
with economic incentives. The challenge system is a stub.

### Zero Database State
State = snapshot + deterministic deltas. Fully reconstructible from event logs;
snapshots are self-contained and verified against their state root on load.

## Conventions

- `asset_pair` is `(base, quote)`; all amounts are integer smallest units.
- Prices are integer fixed-point `quote/base * 10**18`.
- BUY: `amount_in` is quote spent, `min_amount_out` is base received.
- SELL: `amount_in` is base sold, `min_amount_out` is quote received.
- Consensus functions take consensus time (`current_time`/`now`) as a parameter;
  wall-clock `time.time()` must not enter hashing, batching, or state.

## Incentive Model (design)

### Solvers Earn Through:
- Trading fee share (70% of 0.04% protocol fee)
- Price improvement capture (spread between committed and executed price)
- Liquidation fees (5% of liquidated position value)
- Cross-chain arbitrage profits

### Relayers Earn Through:
- Per-message delivery fees
- Network health bonuses (diversity incentives)
- Snapshot serving fees
- Propagation bonuses

### Watchers Earn Through:
- Successful challenge rewards (50% of slashed amount)
- Monitoring subscription fees (optional)
- Governance participation rewards

## Anti-Abuse Mechanisms

- **Signature verification**: Ed25519 over canonical intent/bid payloads
- **Stake-based spam prevention**: dynamic stake requirements based on reputation
- **Replay prevention**: strictly increasing per-trader nonces (no pruning window)
- **Solver bonds**: minimum bond required to bid; slashable stake
- **Griefing resistance (design)**: high bonds for challenges, automatic compensation

## Trade-offs

| Trade-off | Decision | Justification |
|-----------|----------|---------------|
| Latency vs Fairness | 200ms batch windows | Prevents latency arbitrage, ensures geographic fairness |
| Complexity vs Decentralization | Complex solver requirements | Necessary for professional execution, still permissionless |
| Challenge Window vs Finality | 5-minute window (design) | Critical for security, most trades don't need instant finality |
| State Reconstruction vs Query Speed | No database | Eliminates single point of failure, snapshots provide fast access |

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](docs/CONTRIBUTING.md) for contribution guidelines.
