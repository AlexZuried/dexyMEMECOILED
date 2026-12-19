# ADR 0002: Integer fixed-point prices, explicit side conventions

- Status: Accepted (implemented in `core/intent/intent.py`,
  `core/batch/auction.py`)
- Context: the previous code mixed quote/base ratios as floats and undefined
  units, causing non-crossing books and non-deterministic hashing.
- Decision: `price_fp = quote_per_base * 10**18`; BUY `amount_in`=quote,
  `min_amount_out`=base; SELL `amount_in`=base, `min_amount_out`=quote; limit
  price formulas documented in SPEC §2; all clearing arithmetic integer.
- Consequences: clearing is reproducible; rounding is handled by explicit
  floor/ceil and largest-remainder distribution.
