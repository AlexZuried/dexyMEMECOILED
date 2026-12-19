# APEX Protocol — The Chain Is Not the Exchange

**A blind, uniform-price, netting batch exchange.** Traders submit signed
*desired outcomes* (intents), never transactions. Intents are encrypted for one
L1-anchored slot, solvers bid on ciphertext, every batch clears at one fair
price, and every fill produces a receipt anyone can verify offline. The chain
provides a clock, a bulletin board, and a court — nothing else.

> Read the argument: [docs/THESIS.md](docs/THESIS.md) ·
> Forward research: [docs/THESES.md](docs/THESES.md) ·
> Normative rules: [docs/SPEC.md](docs/SPEC.md) ·
> Trust assumptions: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
> Economics: [docs/ECONOMICS.md](docs/ECONOMICS.md) ·
> How crypto is generated: [docs/design/CRYPTO_GENERATION.md](docs/design/CRYPTO_GENERATION.md) ·
> Improvements & known defects: [docs/design/IMPROVEMENTS.md](docs/design/IMPROVEMENTS.md)

---

## What is structurally different

| Normal DEX | APEX |
|---|---|
| Order book is public; searchers race it | Order book is **encrypted per slot** by a chain-seeded Shamir threshold committee; shares release only after the slot closes. Front-running requires breaking encryption. |
| Sequencer / validator set runs ordering | **No consensus of its own.** `SlotContext(l1_height, l1_hash, l1_timestamp)` derives slots from an existing L1 block hash. Zero new security budget. |
| Execution rights via tuned scoring / cartel heuristics | **VCG auction** on trader surplus: winner pays second-best net surplus. Truthful bidding is dominant; no magic weights. |
| Liquidity = pools + TVL | **Netting-first clearing** among the batch's own intents. Residual exposure is the only external leg. No LP tokens, no impermanent loss. |
| 5-minute optimistic challenge window | **Clearing receipts** checked deterministically (uniform price, limits, conservation, state linkage). Watchers become monitoring, not a liveness assumption. |
| Liquidator bots are privileged | Liquidation is an **ordinary priority intent** with a deterministic Dutch-floor backstop. One code path. |
| Frontend queries an indexer | Receipts verify **offline**; the frontend is static and optional. |
| Token inflation pays for security | **No token.** Solvers, committee, and watchers are paid from execution surplus and fees. |
| Trust the venue's database | **Every core function emits a self-verifying claim.** Claims chain into one `attest_root` per batch; the right to clear is a signed, expiring **capability**; the clearing price is a **seal** that opens to the midpoint rule; a balance is an **exit witness** verifiable against the root alone. |

See [docs/design/](docs/design/) for the clearing-proof circuit spec, the
encrypted-intent protocol, and the based escape hatch.

---

## One trade, step by step

1. **Slot** — `SlotContext` from an L1 block gives `slot_id` and `slot_time`.
   Committee for the epoch is seeded from the L1 hash. *(implemented)*
2. **Seal** — trader signs `TradingIntent` (Ed25519) and seals it:
   `seal_trading_intent(intent, slot_id, committee_secret)` →
   `IntentEnvelope` carrying `sha256(plaintext)` commitment. *(implemented,
   reference primitive)*
3. **Blind bid** — solvers submit signed `VCGCommitment`s without reading the
   book. *(implemented: `solver/competition/vcg.py`)*
4. **Open** — after slot close, ≥ threshold committee shares release; each
   plaintext is checked against its commitment. *(implemented reference)*
5. **Clear** — `BatchAuctionEngine.collect_intents(slot_time)` →
   `compute_clearing_prices(batch)` produces one uniform price per pair, fills
   by price priority, and exact value conservation. *(implemented)*
6. **State** — `DeterministicStateManager.apply_batch(balance_changes, …)`
   yields a canonical `StateDelta` + `state_root`. *(implemented)*
7. **Prove / receipt** — `build_receipt` + `build_intent_receipts`; anyone can
   run `verify_receipt` / `verify_intent_receipt` offline. Production swaps the
   reference checker for a succinct proof with identical claims. *(reference
   checker implemented; circuit is spec-only)*
8. **Settle** — L1 posts `(batch_id, clearing_hash, state_root, proof)`; if
   DA/shares are withheld, any participant posts directly (based escape hatch).
   *(spec only)*

---

## Quickstart (works today)

Run from the `apex-protocol/` directory:

```bash
cd apex-protocol
pip install -r requirements.txt        # cryptography + pytest
python -m pytest -q                    # 120 tests
python scripts/devnet.py               # end-to-end single-batch pipeline
python scripts/bench.py                # clearing/state/receipt timings
python scripts/gen_vectors.py          # regenerate conformance vectors
```

Minimal signed-intent → clearing → receipt example:

```python
from apex_protocol.client.sdk import IntentBuilder
from apex_protocol.core.batch.auction import BatchAuctionEngine
from apex_protocol.core.clearing.proof import build_receipt, verify_receipt
from apex_protocol.core.ordering.slots import SlotContext
from apex_protocol.core.state.state_manager import DeterministicStateManager
from apex_protocol.utils.crypto import generate_keypair

BASE = ("ETH", "USDC")
buy_key, buyer = generate_keypair()
sell_key, seller = generate_keypair()

buy = IntentBuilder(buy_key).buy(BASE, 2000 * 10**6, 10**18, deadline=10**9, nonce=1)
sell = IntentBuilder(sell_key).sell(BASE, 10**18, 1900 * 10**6, deadline=10**9, nonce=2)

slot = SlotContext(l1_height=42, l1_hash="ab" * 32, l1_timestamp=1000.0)
engine = BatchAuctionEngine(batch_window_ms=200)
engine.add_intent(buy); engine.add_intent(sell)
result = engine.compute_clearing_prices(engine.collect_intents(slot.slot_time))

state = DeterministicStateManager()
state.apply_batch(0, result.balance_changes, [e.intent_id for e in result.executions], {})
receipt = build_receipt(result, state.state_root)
assert verify_receipt(receipt, result, {buy.intent_id: buy, sell.intent_id: sell},
                      expected_state_root=state.state_root).valid
print("clearing price fp:", result.clearing_prices_fp, "state root:", state.state_root.hex())
```

Sample `python scripts/bench.py` output (local, CPython 3.11): clear 100
intents ≈ 1.3 ms, 500 intents ≈ 6.4 ms, receipt verification < 0.5 ms.

---

## Implementation status

| Area | Status | Where |
|---|---|---|
| Canonical encoding + integer fixed-point | Implemented | `apex_protocol/core/encoding.py` |
| Ed25519 signatures (intents + bids) | Implemented | `apex_protocol/utils/crypto.py` |
| Intents, validation, replay protection | Implemented | `apex_protocol/core/intent/` |
| L1-anchored slots | Implemented | `apex_protocol/core/ordering/slots.py` |
| Threshold-encrypted envelopes | Reference primitive | `apex_protocol/network/encryption/threshold.py` |
| Uniform-price clearing + conservation | Implemented | `apex_protocol/core/batch/auction.py` |
| Netting graph | Implemented | `apex_protocol/core/matching/netting.py` |
| Event-sourced state, snapshots, replay | Implemented | `apex_protocol/core/state/state_manager.py` |
| Clearing receipts + reference checker | Implemented | `apex_protocol/core/clearing/proof.py`, `core/receipts.py` |
| VCG solver auction + weighted fallback | Implemented | `apex_protocol/solver/competition/` |
| Liquidation-as-intent + Dutch backstop | Reference | `apex_protocol/solver/liquidation/engine.py` |
| Watcher monitor alerts | Reference | `apex_protocol/watcher/monitoring/monitor.py` |
| Trader SDK | Minimal | `apex_protocol/client/sdk.py` |
| P2P gossip / relayer transport | **Stub** | `apex_protocol/network/{gossip,relayer}` |
| Solver execution engine / runner loop | **Stub** | `apex_protocol/solver/engine/`, `scripts/run_solver.py` |
| Succinct clearing proof circuit | **Spec only** | `docs/design/CLEARING_PROOF.md` |
| On-chain settlement + escape hatch | **Spec only** | `docs/design/BASED_ESCAPE_HATCH.md` |
| Rust reference implementation (`apex-protocol-rust`) | **Implemented, byte-compatible** | `../apex-protocol-rust/` (zero deps, `#![forbid(unsafe_code)]`, 56 tests + vector parity) |

Full matrix and data-flow diagram: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Tests: `tests/test_core.py`, `tests/test_extended.py`, `tests/test_vectors.py`,
`tests/test_crypto_binding.py` (claims, certificate, capability, attestation,
exit witness), `tests/sim/test_network_sim.py` (adversarial simulation).

A second, independent implementation lives in
[`../apex-protocol-rust/`](../apex-protocol-rust/): std-only Rust with zero
dependencies, `#![forbid(unsafe_code)]`, and no `unwrap`/`expect`/`panic` in
the library. It reproduces every digest in
`apex-protocol-rust/vectors/conformance.json` byte-for-byte (the vectors are
generated by `scripts/gen_rust_vectors.py` from this Python reference, and the
Rust CI regenerates them to detect drift). Run it with:

```bash
cd ../apex-protocol-rust
cargo test --offline
cargo run --offline --release --bin apex-conformance -- vectors/conformance.json
```

---

## Economics in one worked example

Buyer: 2000 USDC for ≥ 1 ETH (limit 2000). Seller: 1 ETH for ≥ 1900 USDC
(limit 1900). Clearing price is the midpoint `P = 1950 USDC/ETH`; each side
gets 50 USDC surplus (total 100).

| Solver | Claimed surplus | Fee | Net |
|---|---|---|---|
| A | 100 | 10 | 90 |
| B | 100 | 15 | 85 |

Winner: A. A pays the second-best net (85) and keeps 5. Overstating surplus
only risks winning at a loss; understating only risks losing. Full details,
fee flow, and cost-of-attack: [docs/ECONOMICS.md](docs/ECONOMICS.md).

---

## Repository map

```
apex-protocol/
  apex_protocol/
    core/          encoding, intent, envelope, ordering, batch, matching, state,
                   clearing/proof.py, receipts.py
    network/       encryption/threshold.py (reference); gossip + relayer = stubs
    solver/        competition/{vcg,solver_competition}.py; engine, liquidation
    watcher/       monitoring/monitor.py; challenge = stub
    client/        sdk.py
    utils/         crypto.py
  scripts/         devnet.py, bench.py, gen_vectors.py, gen_rust_vectors.py,
                   run_solver.py, run_relayer.py
  tests/           test_core.py, test_extended.py, test_vectors.py, sim/, vectors/
  docs/            THESIS, THESES, SPEC, ARCHITECTURE, ECONOMICS, THREAT_MODEL,
                   OPERATIONS, ADRs/, design/, CONTRIBUTING
```

## Conventions (normative, see SPEC)

- `asset_pair = (base, quote)`; amounts are integer smallest units.
- Prices are integer fixed-point: `quote/base * 10**18`.
- BUY: `amount_in` = quote spent, `min_amount_out` = base received.
- SELL: `amount_in` = base sold, `min_amount_out` = quote received.
- Every hash, signature, delta, snapshot, and receipt uses `canonical_bytes`.
- Consensus code takes consensus time explicitly; no wall-clock time in hashes.

## Contributing

See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for setup, invariants, and
the change checklist. The original design prompt is preserved in
[docs/DESIGN_BRIEF.md](docs/DESIGN_BRIEF.md).

## License

MIT — see [LICENSE](LICENSE).
