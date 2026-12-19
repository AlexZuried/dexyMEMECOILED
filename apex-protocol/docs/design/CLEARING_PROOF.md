# Clearing Validity Proof — Circuit Spec (v0)

This is the claim set a succinct proof MUST establish for a `ClearingReceipt`.
The reference implementation `apex_protocol/core/clearing/proof.py` checks the
same claims in plain Python for tests and single-node verification.

## Public inputs
- `batch_id`, `clearing_prices_fp[pair]`, `total_base_volume`,
  `total_quote_volume`, `state_root_prev`, `state_root_post`,
  `clearing_hash = sha256(state_delta)`, `solver` (optional).

## Private witnesses
- Ordered intent list (canonical plaintext bytes per intent), execution list,
  per-pair demand/supply curves, `_distribute` rounding remainders.

## Constraints
1. **Limit price**: for each BUY, `price_fp = floor(amount_in*SCALE/min_out)`;
   for each SELL, `price_fp = ceil(min_out*SCALE/amount_in)`.
2. **Price selection**: `P` maximizes `min(demand(P), supply(P))` over distinct
   limit prices; ties minimize `|demand - supply|`, then `P`. Encoded as a
   max-volume/lexicographic-min comparison over sorted candidate sets.
3. **Uniform price**: every execution for a pair has `execution_price_fp == P`.
4. **Allocation**: fills are price-priority up to matched volume `V`; no fill
   exceeds the intent's capacity at `P`; total fills per side equal `V`.
5. **Limit compliance**: BUY executions satisfy `P <= limit`; SELL executions
   satisfy `P >= limit`; fills are positive integers.
6. **Conservation**:
   - per pair, `sum(buy.executed_amount) == sum(sell.executed_amount)`
   - per pair, `sum(buy.quote_amount) == sum(sell.quote_amount)`
   - seller credits are exactly `floor(fill*P/SCALE)`
   - buyer debits sum to the same total via largest-remainder distribution
     (`_distribute`), each ≤ `ceil(fill*P/SCALE)` and ≤ `amount_in`
   - for every asset, the sum of balance deltas is zero.
7. **State linkage**: applying `balance_changes`, `nonce_updates`,
   `intent_completions`, `solver_stake_updates` to a state whose root is
   `state_root_prev` yields `state_root_post` under the canonical state-root
   function (SPEC §8).

## Verification cost target
- Proof generation: off-chain, batched per slot.
- Verification: O(#pairs + #executions) in the reference checker; O(1)
  (proof size ~tens of KB, verify <10ms) with the zkVM/STARK deployment.

## Error codes (reference)
`batch_id mismatch`, `clearing price mismatch`, `state root mismatch`,
`clearing hash mismatch`, `execution for <pair> has no clearing price`,
`non-uniform price on <pair>`, `non-positive fill on intent <id>`,
`buy intent <id> filled above limit`, `sell intent <id> filled below limit`,
`base imbalance on <pair>`, `quote imbalance on <pair>`.
