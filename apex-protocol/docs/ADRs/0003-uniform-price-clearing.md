# ADR 0003: Volume-maximizing uniform-price clearing with exact conservation

- Status: Accepted (`core/batch/auction.py`)
- Context: fairness/MEV resistance require one price per pair; value must not
  be created or destroyed by rounding.
- Decision: candidates are distinct limit prices; choose the one maximizing
  executed base volume (tie: lower imbalance, lower price); allocate fills by
  price priority; seller credits = `floor(fill*P/SCALE)`, buyer debits split
  that exact total with largest-remainder allocation.
- Consequences: `sum(debits)==sum(credits)` to the smallest unit; clearing is
  independent of intent insertion order.
