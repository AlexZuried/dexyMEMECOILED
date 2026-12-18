# Contributing to APEX Protocol

## Development setup

Run all commands from the `apex-protocol/` directory:

```bash
cd apex-protocol

# Install runtime + test dependencies
pip install -r requirements.txt
# or, as an editable package:
pip install -e ".[dev]"

# Run the test suite
python -m pytest -q
```

The package root is `apex_protocol/` and imports are absolute
(`from apex_protocol.core.intent.intent import TradingIntent`). The test
package adds the project root to `sys.path`, and `pyproject.toml` sets
`pythonpath = ["."]` for pytest, so tests run from any working directory.

## Layout

| Path | Status |
|------|--------|
| `apex_protocol/core/intent/` | Implemented: intents, signed payloads, stake + replay validation |
| `apex_protocol/core/batch/` | Implemented: deterministic batch slots, uniform-price clearing |
| `apex_protocol/core/state/` | Implemented: deterministic event-sourced state, snapshots |
| `apex_protocol/solver/competition/` | Implemented: signed solver bids, scoring, slashing |
| `apex_protocol/utils/crypto.py` | Implemented: Ed25519 sign/verify helpers |
| `apex_protocol/core/matching/` | Stub (batch auction covers matching for now) |
| `apex_protocol/network/*` | Stub: gossip and relayer networking not implemented |
| `apex_protocol/solver/engine/`, `liquidation/` | Stub |
| `apex_protocol/watcher/*` | Stub: challenge and monitoring not implemented |
| `contracts/` | Not present yet |

Anything labelled **STUB** in source or docs is not production behaviour.

## Invariants that tests enforce

Do not break these without updating the tests and docs:

1. **Canonical encoding**: every hash, signature, and state root uses
   `apex_protocol.core.encoding.canonical_bytes`. No floats in hashed/serialized
   consensus data; prices are integer fixed-point with `PRICE_SCALE`.
2. **Deterministic replay**: `DeterministicStateManager.reconstruct_state(n)`
   must reproduce the recorded root for any `n`. Batches apply in strictly
   increasing order; nonce updates are part of every delta.
3. **Value conservation**: for every batch and pair, sum of quote debits equals
   sum of quote credits, and base transferred is equal on both sides.
4. **Signatures**: intents and solver bids are Ed25519-signed over their
   canonical payloads; invalid signatures are rejected.
5. **No wall-clock time in consensus logic**: pass `current_time` / `now`
   explicitly. `time.time()` is only allowed in tests and node runners.

## Change checklist

- Add or update a test in `tests/test_core.py` for any behaviour change.
- Run `python -m pytest -q` (must be green).
- Keep `black` / `flake8` defaults from `pyproject.toml` (line length 100).
