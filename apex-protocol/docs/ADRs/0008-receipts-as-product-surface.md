# ADR 0008: Verifiable receipts replace the challenge-window assumption

- Status: Accepted (`core/clearing/proof.py`, `core/receipts.py`,
  `watcher/monitoring/monitor.py`)
- Context: a 5-minute optimistic window makes safety depend on watcher uptime
  and delays finality.
- Decision: every batch emits `ClearingReceipt` and per-intent
  `IntentReceipt`; `verify_receipt` deterministically checks uniform price,
  limit compliance, conservation, and state linkage. Production replaces the
  reference checker with a succinct proof with identical claims. Watchers
  become an observation/insurance layer.
- Consequences: frontends can verify offline and stay static; watcher liveness
  is no longer a security assumption.
