# APEX Testing and Conformance

## Suites

| Suite | What it proves |
|---|---|
| `tests/test_core.py` | canonical encoding, signatures, replay, clearing conservation, state replay, solver validation |
| `tests/test_extended.py` | L1 slots, threshold envelopes, VCG auction, receipts/proof checking (optimality + completeness), netting, liquidation, watcher, SDK, hardening limits (nonce pool, solvency, priority, caps) |
| `tests/test_vectors.py` | byte-for-byte conformance with `tests/vectors/*.json` |
| `tests/sim/test_network_sim.py` | multi-node agreement under shuffled/duplicate gossip, solver partition, imbalanced books |

Run everything from `apex-protocol/`:

```bash
python -m pytest -q          # all suites
python -m unittest discover -s tests -t .   # stdlib runner
```

## Conformance vectors

`tests/vectors/*.json` pin exact values for:
- `intent_vectors.json` — canonical intent bytes, intent hash, limit price
- `slot_vectors.json` — slot id, slot time, committee seed
- `clearing_vectors.json` — batch hash, clearing prices, executions, balance
  changes, state root, receipts
- `state_vectors.json` — state roots and snapshot bytes

Regenerate after an intentional protocol change:

```bash
python scripts/gen_vectors.py
```

**A change that alters any vector is a breaking protocol change.** Bump the
spec version in `docs/SPEC.md` and note it in an ADR.

## Adding a test

- Behaviour change -> add a case to `test_core.py` or `test_extended.py`.
- Consensus-touching change -> regenerate vectors and update `test_vectors.py`.
- Networking/scheduling change -> add a deterministic case to
  `tests/sim/test_network_sim.py` using fixed seeds.
