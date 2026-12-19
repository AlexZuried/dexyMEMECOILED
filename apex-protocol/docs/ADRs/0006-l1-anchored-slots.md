# ADR 0006: Derive slots from an existing L1; run no consensus

- Status: Accepted (`core/ordering/slots.py`)
- Context: a new chain/validator set needs a security budget and is a new
  attack surface.
- Decision: `SlotContext(l1_height, l1_hash, l1_timestamp)` derives `slot_id`
  and committee seed from the L1 block hash; ordering/DA/escape-hatch inherit
  from L1.
- Consequences: zero new security budget; batch slots are reproducible by
  anyone holding the L1 header.
