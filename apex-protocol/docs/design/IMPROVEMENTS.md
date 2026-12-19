# Suggested Improvements

Findings from a pass over both implementations, the two CI workflows, and the
docs. Ordered by leverage: **fixed here** first (so the repo is actually safer
today), then **proposed** (each with the concrete file and the reason).

---

## 1. Fixed in this change

| # | Defect | Why it mattered | Fix |
|---|---|---|---|
| 1 | `rust-ci.yml` did not parse (unquoted `:` in a step name) | Every run failed in **0 s** with "workflow is not valid YAML". The six safety jobs — guards, fmt/clippy, tests, vector parity, wasm, audit — had **never executed**. | Quoted the step name; `yaml.safe_load` now returns all six jobs. |
| 2 | The `#[allow]` library guard was a blanket grep | It failed on the two *documented* non-safety cast sites (`clearing.rs`, `netting.rs`), so even with valid YAML the lint job was red. | Replaced with a parser that rejects any `allow` on a **safety** lint (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`) and allowlists the five named pedantic lints. Verified it fails when a safety lint is added. |
| 3 | `push` branch filter was `[main, revert-2-main]` | PRs target `decentralizedexchangearchitecturedesign-e5f2a`; pushes there never triggered the Rust CI. | Dropped the `branches` filter (path filters remain), matching `ci.yml`. |
| 4 | Conformance job installed only `pytest` | Vector regeneration imports the reference package, which imports `cryptography` — the job would have failed at the first step. | Installs `cryptography pytest`. |
| 5 | `gen_rust_vectors.py` asserted against a dead `if False else` branch and cited a non-existent `src/ed25519.rs` | Misleading, and masked what the assertion actually checked. | `assert verify_exit_witness(witness, tree.root)`; corrected the comment. |
| 6 | **Rust JSON parser had unbounded recursion** | 200 000 nested `[` overflowed the native stack and **aborted the process** — an unrecoverable crash reachable from untrusted input. | `MAX_DEPTH = 64` with a `Result::Err`, plus test `json_parser_rejects_deep_nesting_without_overflowing`. |
| 7 | CI actions were `@stable` / `@v4` while toolchain is pinned `1.97.0` | Two different compilers in one job; a `stable` bump could change lints under the crate. | Pinned `dtolnay/rust-toolchain@1.97.0`, added `--locked` to every cargo call, and added a step asserting `rust-toolchain.toml` agrees. |
| 8 | Python CI never checked vector freshness or ran the minimal install | A change to the Python core could alter a digest without the committed vectors matching; the README's "one dependency" claim was untested. | Added a vector-freshness step (regenerate both vector sets, fail on diff), a stdlib-runner test step, and a `minimal-install` job on **Python 3.9 with only `cryptography`**. |
| 9 | Rust README claimed the crate is `no_std`-ready | It is std-only (uses `BTreeMap`, `String`, `fmt`), not `no_std`. | Corrected to "uses only `std`". |
| 10 | **`verify_receipt` failed open on a missing intent** | An empty or partial `intents_by_id` silently skipped every limit-compliance check, so `verify_receipt(receipt, result, {}, root)` returned `valid=True`. | Fail closed: an execution for an unknown intent is an error (Python + Rust), with a regression test. |
| 11 | **`verify_receipt` never checked volume totals** | A receipt could claim any `total_base_volume` / `total_quote_volume` and still verify, and so could a result whose totals disagreed with its executions. | Compare the receipt's totals to the result *and* to the sum over executions (Python + Rust), with a regression test. |
| 12 | **`SlotClaim` never checked `committee_seed`** | The seed picks who may decrypt the slot; a forged seed verified, so an attacker could choose the committee. Now recomputed from the L1 anchor. | `_derived_committee_seed()` check (Python + Rust), with a regression test. |
| 13 | **Empty certificate verified against any root** | `verify_certificate` returned `Ok` early for an empty book, skipping the expected-root and Merkle-root checks, so an empty certificate matched any root. | Removed the early return so the bindings are still checked (Python + Rust), with a regression test. |
| 14 | **`verify_attestation` skipped expected roots with no certificate** | Supplying `expected_intent_root` / `expected_state_root` against an attestation without a certificate returned `True` instead of failing closed. The Rust crate's `verify_bound` already did this correctly. | Python now matches Rust: fail closed when roots are expected and no certificate is present, with a regression test. |
| 15 | **CI `minimal-install` job failed on `ubuntu-latest`** | `ubuntu-latest` is 26.04, for which `actions/setup-python` has no Python 3.9 build, so the job died before installing anything. | Moved that job to `ubuntu-24.04`, which has a 3.9 build, keeping the declared minimum intact. |

---

## 2. Proposed (not done here)

### P1 — A standard cross-implementation test for **every** claim kind

Today `conformance.json` pins intents, slot, clearing, state, a Merkle proof,
netting, certificate, attestation, receipt, and an envelope round trip. It does
**not** pin `ClearingCapability` / `CapabilityRegistry` on the Rust side or the
`SolverClaim` body. Adding a capability block to `gen_rust_vectors.py` and
asserting it in `conformance.rs` closes the last gap in the "the two
implementations agree" claim.

*Where:* `apex-protocol/scripts/gen_rust_vectors.py`,
`apex-protocol-rust/src/bin/conformance.rs`.

### P2 — Make the envelope AEAD pluggable and default to a real AEAD

The reference XOR keystream is explicitly a reference primitive
(`docs/design/ENCRYPTED_INTENT_PROTOCOL.md`). The message shape — commitment,
nonce, ciphertext — is already AEAD-shaped, so an `envelope_aead` seam with a
ChaCha20-Poly1305 (or AES-GCM) implementation selected for deployment would let
`ENCRYPTED_INTENT_PROTOCOL.md`'s own "production replaces the AEAD layer"
sentence become code without touching Shamir or any digest.

*Where:* `apex_protocol/core/intent/envelope.py`,
`apex-protocol-rust/src/envelope.rs`.

### P3 — Property-based tests for clearing conservation

`tests/` has unit and vector tests but no property tests. The two invariants
worth randomising are: (a) base and quote conservation per pair holds for any
book and any valid intent set; (b) the clearing price is the volume-maximiser
over the sorted book. A stdlib-only randomised test (fixed seeds for
reproducibility) needs no new dependency and would have caught the float
floor-division quirk earlier.

*Where:* `apex-protocol/tests/` (or `tests/sim/`), mirrored as a Rust
integration test.

### P4 — Version drift between the two implementations and the spec

The spec header says `Version: 0.2` while the same document's §12 is labelled
`v0.3`, `pyproject.toml` says `0.1.0`, and `Cargo.toml` says `0.3.0`. Nothing
compares them. One `protocol_version` constant, read by both packages and
asserted in CI, makes a version mismatch impossible to ship.

*Where:* `apex_protocol/__init__.py`, `apex-protocol-rust/src/lib.rs`,
`apex-protocol/docs/SPEC.md`, and a CI check.

### P5 — Run the declared dev tools, or stop declaring them

`requirements.txt` declares `black`, `flake8`, and `mypy`, but no CI job runs
them. Either add a lint/type-check job (the code is already typed for much of
the surface) or drop them from `requirements.txt` so the "minimal install" story
stays honest.

*Where:* `.github/workflows/ci.yml`, `apex-protocol/requirements.txt`.

### P6 — Decide the Rust Ed25519 question explicitly

The crate verifies price seals and commitments but carries the capability
signature bytes **unverified** — a deliberate deferral because the crate is
zero-dependency. Two honest options: (a) document the boundary wherever a
signature is accepted, or (b) add an optional `ed25519` feature behind a
vector-tested verifier. (a) is already partly done; making it a type-level
`UnverifiedSignature` newtype would make it impossible to forget which side of
the boundary a value is on.

*Where:* `apex-protocol-rust/src/capability.rs` (and the README's "What is
out of scope" section).

### P7 — Boundary fuzzing for the JSON and hex decoders

The depth limit (item 6 above) was found by hand. The parser also accepts
`\uXXXX` escapes, surrogate pairs, and byte-length checks; a throwaway
deterministic fuzz loop (no crate needed: a simple LCG mutating valid JSON)
would be cheap and could live in the existing test files.

*Where:* `apex-protocol-rust/tests/crypto_primitives.rs`.

### P8 — One generated vector file, not two

`tests/vectors/*.json` (Python) and `apex-protocol-rust/vectors/conformance.json`
overlap heavily: batch hash, clearing price, state root, and receipt values
appear in both. Consolidating to one file read by both implementations removes
the possibility of a value that matches one implementation but not the other.

*Where:* `apex-protocol/scripts/gen_vectors.py` and `gen_rust_vectors.py`.

---

## 3. What is already strong (don't regress)

- **Byte-compat cross-implementation check** — the vector file is regenerated
  from Python in CI and the Rust binary must reproduce it; that is the right
  shape for "two readings of one spec".
- **Fail-closed verification** — `verify_bound`, fail-closed claims, and the
  adversarial tests (lying receipt, re-sealed price, reordered chain, forged
  witness) are the strongest tests in the repo.
- **Overflow checks in release** — `overflow-checks = true` in both profiles is
  exactly right for consensus arithmetic.
- **One drawn secret** — the protocol derives every other cryptographic value;
  keeping that invariant visible in `docs/design/CRYPTO_GENERATION.md` makes
  audits tractable.
