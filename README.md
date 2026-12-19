# APEX Protocol

**The chain is not the exchange.** A blind, uniform-price, netting batch
exchange: traders submit signed *intents* (desired outcomes), never
transactions; intents are encrypted for one L1-anchored slot; solvers bid on
ciphertext; every batch clears at a single fair price; and every fill produces
a receipt anyone can verify offline.

This repository is two things:

| Directory | What it is | Language / deps |
|---|---|---|
| [`apex-protocol/`](apex-protocol/) | The reference implementation: intents, slots, threshold envelopes, batch clearing, state, netting, receipts, claims, VCG auctions | Python ≥ 3.9, one dependency (`cryptography`) |
| [`apex-protocol-rust/`](apex-protocol-rust/) | A second, independent implementation that reproduces every digest **byte-for-byte** — memory-safe, `#![forbid(unsafe_code)]`, **zero dependencies** | Rust, no crates |

Two implementations, one specification, one shared vector file. If they ever
disagree on a byte, CI fails. That is the point: a rule that two independent
readings agree on is a specification, not an accident of one codebase.

---

## Minimal requirements

Pick the part you want to run. **You do not need both toolchains.**

### To run the Python reference

- **Python 3.9 or newer** (standard library).
- **One dependency: `cryptography`** — used only for Ed25519 signatures.
- Nothing else. No database, no network, no node, no compiled extensions of
  our own.

```bash
cd apex-protocol
pip install cryptography          # the only runtime dependency
```

`pytest` is optional: the suite runs on the standard library's `unittest`.

### To run the Rust crate

- **Rust 1.75 or newer** (stable; `rustfmt` + `clippy` for the checks below).
- **No dependencies and no network** — the crate is std-only, and every
  command runs with `--offline` from a fresh checkout.
- Optional extra target: `wasm32-unknown-unknown` (browser light client / zkVM
  guest shape).

```bash
cd apex-protocol-rust
```

---

## Run it

### Python reference (from `apex-protocol/`)

```bash
cd apex-protocol
pip install cryptography                 # only dependency
python -m unittest discover -s tests -t .   # 120 tests, stdlib runner
python scripts/devnet.py                 # end-to-end single-batch pipeline
python scripts/bench.py                  # clearing / state / receipt timings
python scripts/gen_vectors.py            # regenerate the Python conformance vectors
python scripts/gen_rust_vectors.py       # regenerate the cross-implementation vectors
```

If you also install `pytest`, `python -m pytest -q` runs the same 120 tests.

### Rust crate (from `apex-protocol-rust/`)

```bash
cd apex-protocol-rust
cargo test --offline                     # 56 tests across 4 integration suites
cargo run --offline --bin apex-conformance -- vectors/conformance.json
```

The conformance binary prints one line per check and ends with
`ALL CONFORMANCE CHECKS PASSED` (exit 0) or a failure count (exit 1).

Stricter / release variants:

```bash
cargo fmt --all -- --check               # formatting
cargo clippy --offline --all-targets     # the crate's own lint policy
cargo test --offline --release --lib --tests --bins   # overflow checks stay on in release
cargo build --offline --target wasm32-unknown-unknown --release
```

---

## What is where

```
.
├── README.md                  ← you are here: how to run it
├── .github/workflows/
│   ├── ci.yml                 # Python: install, tests, bytecode compile
│   └── rust-ci.yml            # Rust: guards, fmt/clippy/rustdoc, tests (debug+release),
│                              #       vector parity, wasm build, supply-chain audit
├── apex-protocol/             # Python reference implementation
│   ├── apex_protocol/         # the protocol package
│   ├── scripts/               # devnet, bench, vector generation
│   ├── tests/                 # 120 tests + conformance vectors
│   └── docs/                  # THESIS, SPEC, THREAT_MODEL, ECONOMICS, ADRs/, design/
└── apex-protocol-rust/        # zero-dependency Rust implementation
    ├── src/                   # sha256, json, commit, intent, slot, envelope,
    │                          # clearing, state, netting, claims, certificate,
    │                          # attest, receipt, capability
    ├── tests/                 # 4 invariant + adversarial suites
    ├── vectors/conformance.json   # the vectors both implementations must reproduce
    └── README.md              # crate-level detail
```

---

## Proof that the two implementations agree

`apex-protocol-rust/vectors/conformance.json` is **generated** by the Python
reference (`scripts/gen_rust_vectors.py`), never hand-written. The Rust
conformance binary recomputes every value in it — slot ids, claim roots, batch
and intent roots, the clearing price, both state roots, the Merkle inclusion
proof, netting, certificate and attestation roots, the receipt check, and an
envelope seal/open round trip.

The Rust CI **regenerates** the vectors from Python and fails if the committed
file is stale, so a change to one implementation that is not mirrored in the
other cannot merge.

---

## Documentation

| Read this | For |
|---|---|
| [apex-protocol/README.md](apex-protocol/README.md) | The argument, what is structurally different, implementation status |
| [apex-protocol/docs/THESIS.md](apex-protocol/docs/THESIS.md) | The core thesis |
| [apex-protocol/docs/THESES.md](apex-protocol/docs/THESES.md) | Forward research horizons |
| [apex-protocol/docs/SPEC.md](apex-protocol/docs/SPEC.md) | Normative protocol rules |
| [apex-protocol/docs/THREAT_MODEL.md](apex-protocol/docs/THREAT_MODEL.md) | Trust assumptions |
| [apex-protocol/docs/design/CRYPTO_GENERATION.md](apex-protocol/docs/design/CRYPTO_GENERATION.md) | Where every cryptographic byte comes from: one drawn secret, everything else derived |
| [apex-protocol-rust/README.md](apex-protocol-rust/README.md) | Crate layout, what the safety lints enforce |
| [apex-protocol/docs/TESTING.md](apex-protocol/docs/TESTING.md) | Suites and conformance vectors |
| [apex-protocol/docs/design/IMPROVEMENTS.md](apex-protocol/docs/design/IMPROVEMENTS.md) | Known defects fixed here and suggested next improvements |

---

## Conventions (normative, see SPEC)

- `asset_pair = (base, quote)`; amounts are integer smallest units.
- Prices are integer fixed-point: `quote/base * 10**18`.
- Every hash, signature, delta, snapshot, and receipt uses `canonical_bytes`.
- Consensus code takes consensus time explicitly; no wall-clock time in hashes.

## License

MIT — see [apex-protocol/LICENSE](apex-protocol/LICENSE).
