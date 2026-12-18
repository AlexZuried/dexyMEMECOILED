# ADR 0001: Canonical encoding for everything consensus-touching

- Status: Accepted (implemented in `apex_protocol/core/encoding.py`)
- Context: hashes/signatures/deltas/snapshots must agree byte-for-byte across
  independent nodes; Python dict ordering, floats, and `repr` are unstable
  across versions.
- Decision: deterministic JSON (`sort_keys`, compact separators, ASCII,
  `allow_nan=false`) via `canonical_bytes`; all prices are integer fixed-point
  with `PRICE_SCALE = 10**18`; no floats in hashed/signed/persisted data.
- Consequences: any wire/state format must round-trip through
  `canonical_bytes`; conformance vectors pin the exact bytes.
