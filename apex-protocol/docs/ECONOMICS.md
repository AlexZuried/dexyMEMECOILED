# APEX Economics

APEX has no token, no inflation, and no protocol-owned servers. Every actor is
paid from execution surplus or fees and bears its own cost of operation.

## Who pays whom

| Actor | Paid by | Amount | Cost borne |
|---|---|---|---|
| Trader | pays fee on executed notional | protocol fee (~4 bps, see below) | gas for L1 settlement anchor (optional) |
| Solver | keeps price-improvement surplus above the VCG payment + fee share | `winner_profit_fp` from VCG; fee share from protocol fee | inventory risk, external hedging, infrastructure |
| Committee member | share of decryption-service fee, slashed for early/missing shares | per-slot fee | key management, uptime |
| Watcher | insurance bounty for proving a bad receipt | bond from slashed solver | monitoring |
| L1 | settlement/DA fees only | minimal | — |

## The VCG auction, by example

Intent set for one batch (`PRICE_SCALE = 10**18`, ETH quoted in USDC 6dp):

- BUY 1 ETH with `amount_in = 2000 USDC`, `min_amount_out = 1 ETH` ⇒ limit 2000
- SELL 1 ETH with `amount_in = 1 ETH`, `min_amount_out = 1900 USDC` ⇒ limit 1900

Clearing price (see SPEC §6) is the **midpoint** of the volume-maximizing
interval: `[1900, 2000]` → `P = 1950 USDC/ETH`.  Splitting the interval
symmetrically gives each side 50 USDC of surplus; anchoring to the lower or
upper limit would hand 100 USDC to one side and 0 to the other.

Total trader surplus over limits at price `P` is:

```
BUY surplus  = (2000 - P) * 1 ETH
SELL surplus = (P - 1900) * 1 ETH
Total        = 100 USDC   (independent of P for a fully matched book)
```

Two solvers bid:

| Solver | Claimed surplus | Fee | Net surplus |
|---|---|---|---|
| A | 100 USDC | 10 USDC | 90 USDC |
| B | 100 USDC | 15 USDC | 85 USDC |

- Winner: A (max net surplus 90).
- A pays the second-best net surplus: **85 USDC**.
- A retains **90 − 85 = 5 USDC**; traders receive the surplus (85 + fee split
  per protocol rules — the exact split is a governance-free constant in
  `spec`, currently 100% of surplus to traders, solver keeps `winner_profit_fp`).

**Why truthful bidding is dominant**: a solver's payment depends only on the
*other* solvers' bids. Overstating surplus does not increase payment; it only
risks winning at a loss when the second price exceeds realizable surplus.
Understating surplus only risks losing. This replaces hand-tuned weights and
variance-based "cartel detection" with a mechanism whose incentive property is
proved, not tuned.

### Thin markets
With fewer than `min_solvers` bids the auction does not clear (`None` /
reason). The batch can be retried in the next slot; a deterministic backstop
intent (liquidation) can still clear. This is a liveness/quality trade-off,
stated honestly: single-bidder batches have no second price and are rejected
rather than awarded at an arbitrary number.

## Surplus history rotation (anti-monopoly)

When multiple bids are within 5% of the top score, selection is by:
1. lowest cumulative epoch surplus,
2. fewest wins in the epoch,
3. solver address (deterministic tie-break).

Rotation therefore depends on observed outcomes, not a predictable
`batch_id % n` that a solver could time. "Cartel detection" is observation-only:
an alert is emitted if one solver holds >90% of an epoch's surplus, and
duplicate identical bid hashes are logged. Honest convergence on the same
competitive price is not penalized.

## Fees and no-token sustainability

- Protocol fee: 4 bps of executed notional (the design target). Distribution:
  solver share, committee share, watcher insurance pool; there is no treasury
  inflation.
- Solvers earn: VCG `winner_profit_fp`, routing spread on external legs (signed
  quotes make this auditable), and liquidation fees when they clear priority
  intents.
- Relay/committee costs are externalized: participants pay their own infra.
- If fee revenue falls below the cost of committee operation, the committee
  fee floor rises by a published rule or the slot remains open but unattested
  (solvers may self-attest with higher bonds). No subsidy is ever emitted.

## Cost of attack (sketch)

| Attack | Cost | Why it fails |
|---|---|---|
| Front-run an intent | unbounded (must break encryption) | ciphertext is unreadable until after slot close |
| Spam intents | `stake_deposit ≥ required_stake` per intent, reputation discount | stake is at risk and nonce is monotonic per trader |
| Replay an intent | impossible | strictly increasing nonce high-water mark |
| Fake solver bid | invalid Ed25519 signature | rejected at submission |
| Bid without skin | `MIN_SOLVER_BOND ≤ bond ≤ stake` | bond can be slashed |
| Grief a challenge/receipt | receipt checker is deterministic and cheap | no bond needed to verify; false alerts cost only the watcher |
| Cartel / rotate wins | requires >5% score collusion + epoch history manipulation | rotation uses observed surplus; anomaly alerts are logged |
| Withhold DA/decryption | L1 anchor + escape hatch | anyone can post batch root + proof to L1 |
