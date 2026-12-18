# APEX Thesis: The Chain Is Not the Exchange

Most DEXs are variations of the same idea: a pool or an order book, operated by
a venue, with a token to pay for security. The chain is the venue. The
protocol owns liquidity. The frontend is the product.

APEX inverts that.

**The chain is a clock, a bulletin board, and a court — never the exchange.**
The exchange is a *blind, uniform-price, netting batch* that runs off-chain,
proves its work, and uses the chain only to anchor order and settle disputes.
Traders submit *desired outcomes* (signed intents), never transactions.

## The four structural rewires

### 1. The order book is illegal to read while it matters
Intents are sealed into an encrypted envelope for exactly one L1-anchored slot.
The decryption key is held by a permissionless, chain-seeded threshold
committee that cannot release shares until the slot closes. Solvers bid on
ciphertext. **You cannot front-run an intent you cannot read**, and no single
sequencer holds the key. This is not "MEV protection" bolted onto an AMM; it is
a venue where last-look and latency sniping are structurally impossible.

### 2. Execution rights are sold by a truthful auction, not by a rubric
Every batch is a VCG auction on *trader surplus*. Solvers state the total
improvement they will deliver over the intents' limit prices and the fee they
charge. The winner maximizes net surplus and pays the second-best net surplus.
Truthful bidding is a dominant strategy, fees are legible, and "anti-cartel"
is no longer a heuristic that hates honest price convergence — it is an
economic property. Surplus history, not `batch_id % n`, rotates access.

### 3. There is no pool. There is a netting graph.
Default liquidity is an N-party clearing among the batch's own intents. A
batch is fully netted when every asset sums to zero across participants; only
a residual needs an external leg, and external legs carry signed quotes and an
atomic no-fill escape. No LP tokens, no impermanent loss, no TVL bootstrap.
The metric that matters is *netting ratio*, not total value locked.

### 4. Security is a receipt, not a 5-minute prayer
Every batch emits a `ClearingReceipt` that anyone can check offline:
uniform price, limit compliance, base conservation, quote conservation, and
state-root linkage. A succinct proof replaces the reference checker in
production; watchers become a monitoring/insurance layer, not a liveness
assumption. Finality is as fast as verification, not five minutes of waiting
for an honest watcher.

## What is deliberately abnormal

| Normal DEX instinct | APEX move | Why it is elegant |
|---|---|---|
| Run a sequencer / leader election | Derive slots from an existing L1's block hash | Zero new consensus, zero new security budget, censorship escape hatch is "post to L1" |
| Keep an order book | Encrypt the book per slot, release keys after close | Removes the attack surface (front-running) instead of defending it |
| Tune scoring weights / detect cartels | VCG auction on trader surplus | Truthfulness is a property, not a parameter |
| Bootstrap pools and TVL | Netting-first clearing; external legs are fallback | Capital efficiency of a clearinghouse with self-custody |
| 5-minute optimistic challenge window | Validity proof + fast verification | Security no longer depends on watcher uptime |
| Liquidator bots are privileged | Liquidation is an ordinary priority intent with a deterministic Dutch backstop | One code path; crash-safe by construction |
| Frontend queries an indexer | Receipts are verifiable offline; frontend is static | The protocol works with no frontend and no server |
| Token inflation pays for security | No token; solvers/relayers/watchers are paid from execution surplus and fees | Self-sustaining economics, no subsidy loop |

## The honest trade-offs

- **Blind bidding adds ~1 slot of latency** compared with a transparent auction.
  We take that trade because the alternative is a race that punishes
  geography rather than intelligence.
- **Threshold committees are a liveness dependency** for decryption. The
  mitigation is economic (bonded, rotatable members) and structural (anyone
  can post a batch root + proof directly to L1 if shares are withheld).
- **VCG auctions are sensitive to bidder count.** With one bidder, the
  second-price rule degenerates; minimum-solver requirements and a backstop
  rotation handle that, but thin markets will feel it.
- **Netting shifts risk to solvers** who warehouse the residual between
  clearing and external hedge. That risk is priced into their fee, and the
  fee is visible.

## What "done" looks like

1. Anyone can verify a `ClearingReceipt` offline against the spec vectors.
2. A solver can run from a static binary, bid on ciphertext, and be paid by
   the VCG rule without asking anyone's permission.
3. A trader can hold an `IntentReceipt` that proves their fill better than any
   centralized exchange statement.
4. The only thing the chain sees is a root, a proof, and a fee.

Everything else in this repository exists to make those four sentences true.

---

## The granularity move: no object, only an unbroken chain of proofs

The four rewires above share one assumption we no longer need: that a DEX
consists of *things* — a book, a pool, an auction, a receipt, a state. This
repository now treats the whole protocol as **one chain of self-verifying
proofs** in which every core value is *carried by* a cryptographic object and
every cryptographic object is *consumed by exactly one core function*.

That is the fifth rewire, and it is the one that defies normal architecture:

### 5. There is no object to trust — only the next link that proves it

Normal systems have a *reconciliation layer*: something that compares what was
claimed with what happened, and decides. A dispute window, a socialized
slashing vote, an admin pause, a "verify and call back". Every one of those is
an admission that the system's own output is not checkable.

APEX removes the layer by making each output *be* the check:

```
slot claim ─▶ envelope claim ─▶ intent claim ─▶ clearing claim
   ─▶ netting claim ─▶ solver claim ─▶ state claim ─▶ receipt claim
```

Each claim is one hash of everything it asserts. Each claim is folded into a
hash chain, so reordering breaks it. The chain's head plus the ordered roots
gives one 32-byte **attestation root** — and that root is the batch's whole
story. Verify the root and you have verified the slot, the sealed envelopes,
the signed intents, the uniform clearing price, the conservation, the netting,
the solver draw, the state transition, and the receipt that binds them.

The mechanism that makes this *forced* rather than decorative — the rule that a
normal DEX cannot copy without becoming a different system:

| Core function | The crypto that *is* the value | What the value stops being |
|---|---|---|
| Ordering (slot) | `SlotClaim`: `slot_id` recomputed from the L1 anchor | a timestamp you take on faith |
| Encryption (envelope) | per-envelope key bound to nonce + commitment + slot; `EnvelopeClaim` | "privacy" that is a policy |
| Intent | domain-separated signed `hash()`; `IntentClaim` | a database row |
| Batch | `intent_root`: Merkle over the signed intents | a list you have to trust |
| Clearing | `PriceSeal` → opened price → recomputed midpoint; `ClearingClaim` | a number someone published |
| Netting | obligation Merkle root + sealed residual; `NettingClaim` | a settlement report |
| Solver rights | `ClearingCapability`: one-shot bearer right to clear, signed, expiring | a permissioned role |
| State | `StateClaim` + Merkle inclusion proofs (value-free) | a balance lookup |
| Proof | `ReceiptClaim` binding every prior claim | a promise to audit later |

### The ClearingCapability: the right to clear becomes a bearer token

This is the sharpest break with normal design. Today the right to clear a batch
is an *identity* — the solver that the venue's backend happens to call. Here it
is a **bearer capability**: a signed tuple `(batch_root, price_seal, winner,
draw_beacon, expiry)` that anyone can verify and no one can forge. Solvers do
not race to get a transaction in; they race to *open the seal* — to present the
clearing witness whose recomputed midpoint matches the sealed price. First
valid witness consumes the token, permanently. An invalid one burns only the
loser's bond.

Consequence: there is no permissioned role, no off-chain allowlist, no
"approved solver". There is a token, and the token is public.

### The price seal: a commitment that is also a fairness proof

A clearing price is sealed *before* it is revealed. Opening it is the act of
clearing. A light client holding only the seal and the opening checks that the
price was not chosen after the fact. Holding the intent root, it recomputes the
midpoint rule and checks the number was not chosen at all.

That is how you get atomic fairness between two parties who are both anonymous
in a public system: make the claim cheaper to check than to challenge. A
challenge window exists to make lying *expensive*. A proof makes lying
*invisible* — a lie cannot be expressed, because there is no field in which to
write it.

### The state root as a bearer instrument

A state root is not only a commitment to balances. It is a *transferable
promise*: anyone can be shown a leaf (say, an account balance) with a
value-free inclusion proof, and verify it against the root without the whole
state, without a trusted indexer, and without the protocol's cooperation.
Exit — "prove I have the right to leave with this" — becomes one proof, not a
support ticket. That is why `verify_exit_witness` is a protocol primitive here.

### What is still a research claim (be honest)

- A **zkVM proof** of the clearing computation replaces the reference checker
  with a constant-size proof; the reference implementation stays the definition
  and the guest proves it. Everything else in the chain is already feasible
  today with one-way hashing.
- **Batched threshold encryption** replaces the per-slot Shamir committee with
  a scheme where *only the included set decrypts* (no pending-transaction
  leakage). The current committee is a real Shamir share scheme over the
  secp256k1 field, but epoch-scoped; that is the gap.
- **Concentration** (who owns the clearing right over time) is the residual
  market risk, not a cryptographic one. The capability draw is beacon-seeded
  (`draw_beacon`), so ties are not deterministic; making that binding at scale
  is governance the thesis does not solve with math.
