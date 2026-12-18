# APEX — Forward Theses

**Status:** research synthesis, December 2026. Not normative; nothing here is shipped
unless it points at a file under `apex_protocol/` or `docs/design/`.
**Audience:** protocol designers and reviewers.
**Question answered:** given what APEX is today (slots → sealed intents → uniform-price
midpoint clearing → state receipt → VCG execution-rights auction), what are the *top-level
theses* the field has converged on, and which of them should bend our architecture, and in
which direction?

Legend for evidence strength used below:
`[P]` peer-reviewed / formally published · `[A]` arXiv / ePrint preprint ·
`[I]` industry measurement or roadmap (directional, not proof).

Read this after [`THESIS.md`](THESIS.md).
> **Implemented since this was written:** the fifth rewire in
> [`THESIS.md`](THESIS.md) ("no object, only an unbroken chain of proofs") is
> now real: `core/crypto/{commit,claims,certificate,capability,attest}.py`
> plus `export_exit_witness`/`verify_exit_witness`.  See SPEC §12.
 Where `THESIS.md` says *what we believe*,
this file says *what the field now knows, and therefore what we build next*.

---

## 0. The field moved under us (2024 → 2026), in one paragraph

The four ideas APEX started from — encrypted order flow, batch clearing, intents, and
receipts-instead-of-challenges — each became a real research programme. Batched threshold
encryption went from `O(nB)` to `O(n)` to epochless with pending-transaction privacy `[P]`.
Frequent batch auctions moved from "market-microstructure proposal" to the clearing model
behind the largest intent venue `[P]`. Intent auctions got a published game-theoretic
model of *fairness* (the fair combinatorial auction) that directly indicts naive
surplus-maximising batching `[A]`. Real-time zk proving fell from minutes to seconds at
sub-cent cost, which turns "prove the clearing" from a slogan into a guest program `[I]`.
And the empirical literature caught up with the mechanism: order-flow auctions and intent
solvers are *measurably concentrating* — three solvers, one dominant builder, HHI in the
thousands `[A]`. So the 2026 question is no longer "is batching + privacy right?" It is
"how do we keep one party from owning the batch?" Everything below follows from that.

---

## T1 — Ordering belongs to the chain; clearing belongs to the protocol

**Claim.** APEX should not own slot production. It should define a deterministic
*clearing policy* that anyone — ideally the L1 proposer itself — executes over an
ordered set of sealed intents. Ordering is a public good (L1), clearing is a
computation (ours).

**Evidence.** Based sequencing is the live design in 2026: the L1 proposer, through a
gateway with staked delegation and slashing, produces the ordering, giving confirmation
levels of *preconfirmed → included → finalised* and synchronous composability with L1
([based sequencing proposal](https://ethresear.ch/t/becoming-based-a-path-towards-decentralised-sequencing/21733)) `[A]`.
The acknowledged cost is that MEV accrues to L1 builders/proposers rather than the network;
the acknowledged upside is inherited liveness and censorship resistance plus a *forced-inclusion*
backstop `[I]`.

**What APEX already has.** `apex_protocol/core/ordering/slots.py` derives slot ids and a
committee seed deterministically from the chain clock; `docs/design/BASED_ESCAPE_HATCH.md`
sketches the exit path. That is the seed of a based design, not yet a based design.

**Gap.** Nothing in the code reads an L1 inbox. Slot advancement is local. There are no
gateway identities, no stake, no preconfirmation record.

**Forward move.**
1. Add an *inbox adapter*: a `SlotContext` may be built from an L1 event log entry
   (`anchor(batch_id, root, timestamp)`) instead of the local clock, so ordering is
   verifiable against L1 rather than asserted.
2. Define the three confirmation levels explicitly and emit them in the intent receipt
   (`preconfirmed`, `included`, `finalised`) instead of a single boolean.
3. Gateways = committee members under `network/encryption/threshold.py` with a bond;
   slash for equivocation, include the slashing record in state.

**Abnormal, and why it is elegant.** Do not build a sequencer and *say* it is based.
Make the clearing *policy* a pure function of `(ordered_intent_set, state_root)` and let
any proposer run it. Then the protocol has no liveness story to defend because it has no
clock but L1's. Security reduces to a mathematical statement: *for any ordering L1
produces, the clearing function is fair — the ordering cannot be exploited, only delayed*.
The batching is what buys this: a sequential AMM cannot make that claim because the first
trade changes the price of the second.

**Risk.** Cross-domain MEV and the value of order flow leak upward to the L1 proposer.
That is a real economic cost, not a bug — and it is the *right* cost if it buys
censorship resistance and removes our own validator set as a capture target.

---

## T2 — Privacy must be scoped to the *batch*, not to the epoch

**Claim.** The threshold-encryption scheme is the load-bearing wall of the whole design.
It must be keyed so that **only the intents that get included decrypt**; a ciphertext that
misses the batch must stay opaque, or privacy is theatre and the excluded intent becomes
free information for the next batch.

**Evidence.** This is now the central axis of the encrypted-mempool literature.
- Epoch/block-keyed schemes (Shutter's epoch keys, Ferveo, MEVade) leak every unincluded
  transaction the moment the epoch key is released: the "pending transaction privacy" gap.
- Batched threshold encryption (BTE) fixes it — one constant-size partial decryption per
  party (`O(n)` communication, ~80 B/party, <6 ms to encrypt, independent of batch size)
  ([Choudhuri et al., USENIX Security '24](https://www.usenix.org/conference/usenixsecurity24/presentation/choudhuri)) `[P]`;
  one-time-setup BTE removes the per-epoch DKG
  ([USENIX Security '25](https://www.usenix.org/conference/usenixsecurity25/presentation/choudhuri);
  [ePrint 2024/1516](https://eprint.iacr.org/2024/1516)) `[P]`;
  epochless BEAT-MEV (Bormet–Faust–Othman–Qu, 2025) removes the per-batch commitment setup `[A]`.
- The SoK literature warns of the other failure mode: blind ordering + binary
  decrypt-after-inclusion can *delete the auction* — if the protocol cannot re-auction
  values inside the batch, the same-block value return that batching exists to produce
  evaporates `[A]` (see also the [industry summary](https://cointelegraph.com/news/how-batched-threshold-encryption-could-end-extractive-mev-and-make-defi-fair-again)) `[I]`.

**What APEX already has.** `network/encryption/threshold.py` implements real Shamir over
the secp256k1 field: `deal_slot_secret(slot_id, member_count, threshold, secret)` →
`(committee, members, secret)`; `ThresholdCommittee.release_share / release_all /
reconstruct_secret / decrypt`; `seal_intent` / `open_intent` with a mandatory ≥16-byte
nonce; `core/intent/envelope.py` has `SlotEnvelopePool` with a per-slot cap.

**Gap.** Three, in increasing severity. (a) The secret is *per slot*, i.e. epoch-scoped:
every envelope sealed for slot *s* decrypts when slot *s*'s secret is reconstructed,
included or not. (b) The committee is a fixed tested 3-of-5. (c) There is no proof that
decryption happened only for the included set.

**Forward move.**
1. Lift the key schedule from `(slot_id)` to `(chain_id, slot_id, batch_id)` and make
   release *conditional on the batch commitment*: the committee releases a partial
   decryption over the set of envelope hashes in `Batch.intent_ids` (BTE-style), so the
   excluded ciphertexts stay sealed until later batches.
2. Replace dealer-based Shamir with a silent-setup / one-time-DKG threshold key, so there
   is no trusted dealer and no per-slot ceremony.
3. Make the committee a rotating, slashed sample (`derive_committee_seed` already exists as
   the seed) with the commitment published in `Batch` so a withheld share is attributable.

**Abnormal, and why it is elegant.** The whole point of the two-layer design is that
*encryption and auction are not in tension*. We hide the intent until the batch boundary,
clear the whole batch at one uniform price, and publish the proof that exactly this set was
opened. Nobody — including the committee — ever sees an intent and an ordering
simultaneously, so there is nothing to front-run even in principle. Privacy is not a
feature bolted onto an exchange; it is what makes uniform pricing credible.

---

## T3 — Sub-second frequent batch auctions are the right microstructure

**Claim.** One uniform clearing price per slot, set from the *midpoint of the
max-volume interval*, is not a stopgap for an order book — it is the venue. The cadence
should be as fast as slots allow (200 ms in our tests) and never continuous.

**Evidence.** Budish, Cramton & Shim (QJE 2015) established that discrete-time uniform-price
batch auctions beat continuous priority for welfare and integrity; the "continuous clearing
auction" (Δt = one block) is now standard terminology `[A]`/`[I]`. CoW Protocol runs the
largest deployed version: ~30 s batches, uniform clearing price (UCP), and coincidence-of-wants
as the headline efficiency `[I]`. A useful warning from the same literature: as Δt → 0 the
batch converges back to a CLOB, so cadence is a dial, not a virtue — and uniform pricing
does not eliminate *demand-reduction* incentives in multi-unit settings `[I]`.

**What APEX already has.** `core/batch/auction.py::BatchAuctionEngine._find_clearing_price`
computes the max-volume interval in `O(n log n)` and takes `(min + max) // 2`; `SPEC.md`
§6.1 makes the rule normative. Benchmarks: 100 intents ≈ 2.7 ms, 4000 ≈ 68 ms
(`scripts/bench.py`), so a 200 ms slot has two orders of magnitude of headroom.

**Gap.** Single asset pair per batch; no all-or-none vs partial-fill choice exposed; no
demand-reduction mitigation; cadence is a constant (`SLOT_DURATION`) rather than a
governed parameter with an explicit latency/fairness trade recorded in `ECONOMICS.md`.

**Forward move.** (a) Make `SLOT_DURATION` a governed parameter and publish the
cadence-vs-welfare curve we can actually measure. (b) Support all-or-none fills for
intents that ask for them — batching makes this cheap and honest. (c) Add a
`price_band` guard (uniform clearing price must sit within a band of a median/TWAP
reference) so a single large order cannot clear the book at an absurd price; this is the
cheap version of the "bounded clearing price" used by deployed FBA designs `[I]`.

**Abnormal, and why it is elegant.** We publish the number the CLOB hides: *when did the
price move?* In a CLOB, price changes at the moment of each trade and every observer can
see who paid what. Here price is a deterministic function of the batch, so the entire
microstructure is a sequence of scalars plus proofs. Latency stops being an edge: being
early inside a slot buys nothing, because the slot clears at one price.

---

## T4 — The book is a linear program in disguise

**Claim.** A pair-wise midpoint clears one pair well and many pairs badly. The correct
general object is a **single price vector over assets**, with pair rates *derived* (never
independent), plus flow conservation per asset — which makes netting and CoW rings
consequences of the same optimisation, not separate features.

**Evidence.** The multi-asset uniform-clearing formulation is explicit in the
[Gnosis/ethresear.ch batch-auction model](https://ethresear.ch/uploads/short-url/fwDWwQibfMw1xGyXkMo7O3qKRII.pdf):
a reference asset price `p_i` per asset, exchange rates `p_{i|j} = p_i / p_j` enforcing
*price coherence* `p_{i|j}·p_{j|i} = 1` and *arbitrage-free* `p_{i|j}·p_{j|l} = p_{i|l}`,
per-asset balance constraints, binary execution indicators, and a MIP objective `[A]`.
Cycles are the dual view: the CoW cycle mechanism is formalised in
[arXiv 2507.10149](https://arxiv.org/pdf/2507.10149) and multilateral netting / least-liquidity
settlement in [Cycles Protocol, arXiv 2507.22309](https://arxiv.org/abs/2507.22309) `[A]`.
The FM-AMM paper shows that batching + uniform price is what removes LVR and sandwiching,
and that the batch trading price is the first-order condition of maximising a potential
over reserves ([arXiv 2307.02074](https://arxiv.org/pdf/2307.02074)) `[P]`/`[A]`.

**What APEX already has.** `core/matching/netting.py` computes `netting_graph`,
`residual_exposure`, `settlement_obligations`, `gross_volume`, `netting_ratio`.
`core/clearing/proof.py::verify_receipt` checks conservation and midpoint optimality per
pair. `docs/design/CLEARING_PROOF.md` states the circuit.

**Gap.** Clearing is per `asset_pair` and independent; there is no cross-pair price
coherence check, no ring trade, and netting is reported after the fact rather than
*imposed as a constraint on the clearing*.

**Forward move.**
1. Introduce an `AssetPriceVector` (`p_i` relative to a chosen reference) as a first-class
   object; keep the pair-wise midpoint as the *single-pair special case*, and add a
   coherence check to `verify_receipt`: for all pairs present, `p_{i|j} == p_i/p_j`
   within integer tolerance.
2. Formulate multi-pair clearing as the MIP above for small books (the 4000-intent budget
   makes exact solving feasible for realistic batch sizes) and fall back to per-pair
   midpoint when the MIP exceeds the slot budget — recording *which* path ran in the receipt.
3. Promote netting to an objective term: `maximise settled_volume + λ·netting_ratio`
   subject to conservation, so the solver is rewarded for cycles, not for gross volume.

**Abnormal, and why it is elegant.** There is no order book, no pool, no AMM as a
primitive — a pool is just a *liquidity obligation* that enters the constraint set with
its own price function. That is what "netting instead of pools" means at the level of
mathematics rather than branding: the venue is one optimisation over one price vector.

---

## T5 — Stop paying Vickrey rents: the execution-rights auction is the weak link

**Claim.** The VCG auction in `solver/competition/vcg.py` is the most theoretically
loaded and least empirically supported component we have. It should be replaced by a
**core-selecting first-price auction with reserves, randomised tie-breaking, and a fairness
filter** — and the *reward mechanism* should be judged by the same standard.

**Evidence.**
- VCG pathologies are textbook and severe: low/zero revenue, non-monotonicity, collusion
  that is profitable even for losing bidders, false-name bidding, budget constraints, and
  NP-hard winner determination; all four vanish only when valuations satisfy substitutes
  (Ausubel & Milgrom, [*Lovely but Lonely Vickrey*](https://milgrom.people.stanford.edu/lovely-but-lonely-vickrey/)) `[P]`. Our solver valuations do not satisfy substitutes.
- The published model of intent-auction fairness directly attacks surplus-maximising
  batching: batch auctions return more *total* value but can leave one trader worse off
  than under independent auctions; the fix is a **fair combinatorial auction** where
  batch bids are filtered against a benchmark built from individual-trade bids, and —
  critically — fairness guarantees arise only when the *counterfactual* is a **first-price**
  auction, not a second-price one (Canidio & Henneke,
  [arXiv 2408.12225](https://arxiv.org/abs/2408.12225), rev. Jul 2026) `[A]`.
- Concentration is not hypothetical: CoW's own CIP-74 analysis measured solver
  concentration rising (+0.055 HHI after the reward-cap change, with execution quality
  flat) ([arXiv 2607.21955](https://arxiv.org/abs/2607.21955)) `[A]`; and independent
  analysis found three solvers winning the substantial majority of intent flow
  ([MyBunnyFarm, 12 Aug 2026](https://mybunnyfarm.com/2026/08/12/dex-intent-solvers-concentration)) `[I]`.

**What APEX already has.** `solver/competition/vcg.py` (`VCGAuction.submit/clear`,
`VCGCommitment`, signed bids, `min_solvers`), `solver/competition/solver_competition.py`
(surplus-anomaly checks, rotation by history, idempotent slashing), and a worked VCG
example in `ECONOMICS.md`.

**Gap.** The payment rule is Vickrey; the ranking is a single-dimension
`net_surplus_fp`; there is no reserve, no randomisation in ties, no fairness constraint on
the batch outcome, and no disclosure requirement.

**Forward move.**
1. Add a `FirstPriceCoreSelecting` auction alongside `VCGAuction` (do not delete the
   reference implementation; keep it as the textbook path and test fixture). Payment =
   winner's own bid, constrained so no losing coalition could have delivered the same
   outcome more cheaply for the users.
2. Add a per-batch **reserve** for the execution right: `r* = (1−F)/f` in the Myerson
   sense, calibrated so the protocol never gives away execution for less than the cost it
   imposes (`docs/ECONOMICS.md` gains a reserve calibration section).
3. **Randomised tie-breaking** among equal-quality witnesses, seeded from the batch
   commitment — this alone removes the deterministic winner-take-all that the concentration
   literature identifies.
4. **Fairness filter**: a solver's batch bid is rejected if any intent in it receives less
   than the protocol's single-intent benchmark (the individual-trade counterfactual). The
   receipt records the benchmark per intent.
5. Mandatory solver-ownership disclosure in `VCGCommitment` (distinct controllers, not
   distinct keys) and a per-batch rotation rule.

**Abnormal, and why it is elegant.** Reframe the competition: **solvers submit
*witnesses*, not routes.** The objective is fixed by the protocol; the solver's job is to
find a witness that improves it; the protocol recomputes and accepts the best incremental
improvement; ties are broken by a commit-reveal seed. A solver's edge becomes *better
solving*, not *faster crossing* — which is the only sustainable answer to a market where
latency and connectivity are winner-take-all.

---

## T6 — Receipts must become proofs (the Merkle tree is half a step)

**Claim.** A receipt that says "the clearing was optimal" is a promise. A receipt that
*proves* it is a different protocol. The clearing function is small and deterministic —
it should be compiled to a zkVM guest, so a receipt is a succinct proof of
*(optimal clearing price, conservation, state-root transition)* verifiable by a light
client that trusts nothing but the root.

**Evidence.** Real-time proving crossed the threshold in 2025–26: zkAttester designs
(EIP-8025) with a 3-of-5 proof-of-proof threshold; end-to-end proving latency for a full
block falling from ~16-minute P99 to ~16 s, cost from ~$1.69 to ~$0.04 `[I]`; ePBS
(EIP-7732, Glamsterdam) widens the proving window to 6–9 s `[I]`; Groth16 wrappers cost
~200–300k gas to verify on-chain `[I]`. See the [zkAttester/real-time proving overview](https://thirdweb.com/blog/l1-zkevm-2026)
(industry) `[I]`.

**What APEX already has.** `core/clearing/proof.py` (`ClearingReceipt`,
`build_receipt`, `verify_receipt`), `core/receipts.py` (`IntentReceipt`,
`verify_intent_receipt`), `core/state/state_manager.py` (`MerkleStateTree`,
`build_state_tree`, `verify_state_proof` with domain-separated leaf/node tags), and
`docs/design/CLEARING_PROOF.md` describing the circuit. `verify_receipt` already checks
optimality and completeness of the midpoint rule.

**Gap.** `verify_receipt` is a *trusted recomputation*: the verifier must hold the local
state and the intent set. The Merkle proof is an inclusion proof — it proves a leaf sits
under a root, not that a *value* is right, and `verify_state_proof` currently reads the
value from the local manager. That is honest, but not yet a light-client proof.

**Forward move.**
1. Write the guest: `auction._find_clearing_price`, `netting.settlement_obligations`,
   `StateManager` transition and `MerkleStateTree` root, inputs = `(batch commitment,
   intent set, pre-state root)`, public output = `(clearing price, fill vector, post-state
   root)`. Build with a zkVM (SP1 / RISC 0 / Zisk) — the code is pure integer arithmetic
   with no floating point by construction (`core/encoding.py`), which is exactly the
   property that makes it guest-friendly.
2. Make `ClearingReceipt` carry an optional `proof` field; `verify_receipt` verifies the
   proof when present and falls back to recomputation when absent (today's behaviour).
3. Wire `BatchAuctionEngine(state_root_provider=...)` (added in the last change) to the
   proven root, so `Batch.state_root` is an *attested* claim rather than an engine-local
   hash.

**Abnormal, and why it is elegant.** We do not need a challenge window, a watcher, or a
bond to make clearing honest — the rule is deterministic and the state transition is
arithmetic. **The defence against fraud is that fraud is not expressible.** A challenger
window exists to resolve disputes about a computation; zkVM proofs dissolve the dispute.

---

## T7 — Intents must be a portable envelope, and the protocol a neutral order-flow utility

**Claim.** The intent format should be the interoperable one, not ours. A protocol that
wants to be the *venue* should accept orders from any solver, any wallet, any chain — the
envelope is the interface; the clearing is the product. Otherwise the protocol is a
closed shop with a uniform-price sticker.

**Evidence.** ERC-7683 has become the de-facto cross-chain intent envelope
(`open` / `fill` / `refund` lifecycle, Dutch decay, first-fill-wins) `[A]`/`[I]`; the
ecosystem comparison literature (Anoma, SUAVE, Skip, Flashbots v2) converges on the same
separation: intent layer / solver layer / settlement layer `[I]`. The intent thesis is
architectural, not a feature: the user states *what*, the network decides *how*.

**What APEX already has.** `core/intent/envelope.py` (`SlotEnvelopePool`,
`new_nonce`), `core/intent/intent.py` (`TradingIntent`, domain-tagged `hash()`),
`core/intent/intent.py::IntentCommitment`.

**Gap.** No ERC-7683-shaped `open/fill/refund` interface, no cross-domain intent, no
standard signature/domain-separator profile published for wallets.

**Forward move.** Publish an ERC-7683 adapter module: `open_intent(intent) -> envelope`,
`fill_intent(envelope) -> receipt`, `refund_intent(envelope)`; keep our domain tags as
the canonical encoding but emit/accept the standard fields, so a wallet can submit to us
or to any other solver network with the same signature.

**Abnormal, and why it is elegant.** If intents are portable and the clearing rule is a
pure function, then **APEX is not a company — it is a clearing rule anyone can run.**
Two independent operators running the same rule on the same ordered set produce
identical receipts. That is a stronger neutrality claim than "governance-minimised",
and it is only available because clearing is deterministic.

---

## T8 — Credible exit is a protocol property (and pruning is a symptom)

**Claim.** A DEX that cannot be left is not decentralised; a protocol that cannot be
replayed is not auditable. The escape hatch, the deterministic replay, and the pruning
policy are one design, not three features.

**Evidence.** Based sequencing's key promise is the forced-inclusion / walkaway path `[I]`;
rollup exit hatches are the standard mechanism for sequencer failure; the "Stage 1"
criteria for rollups push exactly this direction `[I]`.

**What APEX already has.** `docs/design/BASED_ESCAPE_HATCH.md`,
`DeterministicStateManager.reconstruct_state(target)` (replay from snapshot + deltas),
`prune_event_log(keep_from_batch)` (retain enough history to reconstruct from the earliest
snapshot, bound memory), `verify_state_integrity`, and the `MerkleStateTree`.

**Gap.** No exercised escape-hatch path in tests; no exported state proof a user can take
to L1; pruning is opt-in and not integrated into the snapshot lifecycle; the Merkle root
and the canonical `state_root` are two different commitments and the docs must not conflate them.

**Forward move.** (a) Add a `export_exit_witness(address) -> (balances, proof)` and a
matching `verify_exit_witness` that checks against the *published root only* (fixing the
"proof reads from manager" limitation). (b) Make pruning policy a function of
`snapshot_interval` — prune every N snapshots, with the invariant "reconstruct from the
earliest retained snapshot always succeeds" as a property test. (c) Add an end-to-end
escape-hatch scenario to `scripts/devnet.py`: freeze the committee, replay from snapshot,
exit.

---

## The cross-cutting risk: concentration is the price of latency

Every thesis above collides with one empirical fact: **order-flow auctions and
builder markets concentrate.**

| Measurement | Value | Source |
|---|---|---|
| Builder market share | Titan ~47–55% (mid-2026); builder HHI ≈ 3,892 | [spark.money PBS research](https://spark.money) `[I]` |
| Timeboost (priority gas auction) | 3 entities won 99.74% of auctions | [spark.money](https://spark.money) `[I]` |
| Exclusive order flows (EOFs) | 75 EOFs ≈ 70.5% of trading-related builder revenue; Titan+Beaver ≈ 87.7% (Sept 2024) | [arXiv 2605.04471](https://arxiv.org/abs/2605.04471) `[A]` |
| BSC block production | 48Club + Blockrazor ≈ 96% of blocks | [arXiv 2602.15395](https://arxiv.org/abs/2602.15395) `[A]` |
| Intent solvers | three solvers win the substantial majority of flow | [MyBunnyFarm, Aug 2026](https://mybunnyfarm.com/2026/08/12/dex-intent-solvers-concentration) `[I]` |
| CoW solver set | concentration +0.055 HHI after CIP-74 cap; execution quality flat | [arXiv 2607.21955](https://arxiv.org/abs/2607.21955) `[A]` |

The mechanism is known: a builder/solver with better connectivity and inventory quotes
inside everyone else, wins the flow, and reinvests in exactly that advantage
([arXiv 2502.12026](https://arxiv.org/abs/2502.12026): in an OFA/PBS game the advantaged
builder pays *less* and gains *more*) `[A]`. Sealed-bid is not immunity — reputation and
scale still dominate. Sarenche's Dagstuhl AFT 2026 work argues that *first-price* rewards
rank dominance and that decentralized searcher competition needs to be designed for
directly `[A]`.

**Therefore the forward thesis of the whole document is T5 read broadly:** the clearing
rule can be perfect and the market still concentrates, because the *right to clear* is
scarce. APEX's structural answers, in order of strength:

1. **Randomised tie-breaking over equal witnesses** — kills deterministic winner-take-all.
2. **Witness competition instead of route competition** — value comes from solving the
   fixed objective, not from crossing first.
3. **Per-batch rotation** — the `derive_committee_seed` / `_rotate_by_history` hook already
   exists; make it binding.
4. **Ownership disclosure + on-chain-attributable receipts** — one controller cannot
   quietly hold three "solvers".
5. **Based ordering** — the largest concentration risk is the *builder*, and the only
   structural answer to one builder is to route ordering through L1 and accept the
   MEV leakage as the price of not having a builder at all.

---

## 9. Forward roadmap — three horizons

**H0 — next 2–4 weeks (cheap, high leverage, no new cryptography):**
- `T5`: add `FirstPriceCoreSelecting` with reserve + randomised tie-break + fairness
  benchmark; keep `VCGAuction` as reference; tests.
- `T4`: `AssetPriceVector` + cross-pair coherence check in `verify_receipt`.
- `T8`: `export_exit_witness` / `verify_exit_witness` against the published root; devnet
  escape scenario.
- `T1`: inbox adapter behind a flag; three confirmation levels in `IntentReceipt`.
- `T7`: ERC-7683 adapter module.

**H1 — one to two quarters (mechanism + cryptography depth):**
- `T2`: batch-conditional decryption of only the included set; silent-setup threshold key;
  rotating committee with attributable shares.
- `T4`: multi-pair MIP clearing with per-pair midpoint fallback, recorded in the receipt.
- `T5`: solver-ownership disclosure, rotation binding, fairness benchmark published per
  intent in `ClearingReceipt`.

**H2 — research bets (the abnormal parts):**
- `T6`: zkVM guest for clearing + state transition; `ClearingReceipt.proof`; proven
  `state_root_provider`.
- `T3`/`T4`: governed cadence + welfare measurement; netting-weighted objective;
  potential-function (FM-AMM-like) clearing for pooled liquidity adapters.
- `T5`: ownership-concentration monitoring in `watcher/monitoring/monitor.py` (HHI,
  single-winner streaks, win-rate entropy) — make the risk measurable before it bites.

---

## 10. What to stop believing (kill list)

- **"We need a challenge window."** Only if clearing is not deterministic. Ours is. Prove
  it, or recompute it; do not litigate it.
- **"Privacy means hiding everything."** Blind ordering without a same-batch value return
  destroys the auction's reason to exist. Hide the intent, *then clear it at one price*.
- **"VCG is the fair mechanism."** Vickrey rents and collusion are not edge cases when
  valuations lack substitutes. First-price core-selecting + reserve + fairness filter.
- **"An AMM is a venue."** A pool is a liquidity adapter inside one optimisation over a
  price vector.
- **"More validators in the committee = more security."** It is more surface; what matters
  is that only the included set decrypts and that a withheld share is attributable.
- **"TVL measures the venue."** Netting ratio and settled volume measure the venue.

---

## 11. Open questions we could own

1. Does a **uniform-price clearing rule remain incentive-compatible for solvers** when
   payment is first-price and the benchmark is endogenous (Canidio–Henneke)? We have the
   machinery to simulate it; nobody has published it for a *midpoint* rule.
2. **Can netting be made an objective without losing the price-vector coherence
   guarantee?** Cycles + MIP is the obvious frontier.
3. **What is the minimum committee for pending-transaction privacy at 200 ms slots?** BTE
   says `O(n)` per party; our slot budget says two orders of magnitude of headroom — the
   open question is the *who*, not the *how*.
4. **Can a light client verify a clearing receipt in < 1 ms?** Groth16 wrappers say yes at
   ~200–300k gas; we should measure it on our own guest.

---

## 12. Sources

**Peer-reviewed / formal**
- Choudhuri, Garg, Piet, Policharla — *Mempool Privacy via Batched Threshold Encryption:
  Attacks and Defenses*, USENIX Security '24. https://www.usenix.org/conference/usenixsecurity24/presentation/choudhuri
- Choudhuri, Garg, Policharla, Wang — *Practical Mempool Privacy via One-time Setup Batched
  Threshold Encryption*, USENIX Security '25; ePrint 2024/1516. https://eprint.iacr.org/2024/1516
- Budish, Cramton, Shim — *The High-Frequency Trading Arms Race: Frequent Batch Auctions
  as a Market Design Response*, QJE 2015.
- Ausubel & Milgrom — *Lovely but Lonely Vickrey*. https://milgrom.people.stanford.edu/lovely-but-lonely-vickrey/
- Canidio & Henneke — *Fair Combinatorial Auctions: Endogenous Best Execution in
  Blockchain Trade-Intent Markets*, arXiv 2408.12225 (rev. Jul 2026). https://arxiv.org/abs/2408.12225

**Preprints / specifications**
- Bormet, Faust, Othman, Qu — BEAT-MEV (epochless batched threshold encryption, 2025).
- *Arbitrageurs' profits, LVR, and sandwich attacks: batch trading as an AMM*, arXiv 2307.02074. https://arxiv.org/pdf/2307.02074
- *CoW cycle mechanism*, arXiv 2507.10149. https://arxiv.org/pdf/2507.10149
- *Cycles Protocol* (multilateral netting, least-liquidity settlement), arXiv 2507.22309.
- *Exclusive Order Flows*, arXiv 2605.04471; *Builder market concentration (BSC)*, arXiv 2602.15395;
  *CoW CIP-74 concentration analysis*, arXiv 2607.21955; *OFA/PBS game theory*, arXiv 2502.12026.
- Multi-asset uniform-clearing batch auction model (reference-asset price vector, MIP):
  https://ethresear.ch/uploads/short-url/fwDWwQibfMw1xGyXkMo7O3qKRII.pdf
- *Becoming based: a path towards decentralised sequencing*:
  https://ethresear.ch/t/becoming-based-a-path-towards-decentralised-sequencing/21733
- ERC-7683 (cross-chain intent standard); EIP-7732 (ePBS); EIP-8025 (zkAttester).

**Industry measurement (directional)**
- MyBunnyFarm — *Intent-Based Trading Concentrates Order Flow in a Handful of Solvers*,
  12 Aug 2026. https://mybunnyfarm.com/2026/08/12/dex-intent-solvers-concentration
- Spark.money PBS research (builder share, HHI, Timeboost auction concentration).
- Cointelegraph — *How Batched Threshold Encryption could end extractive MEV* (Oct 2025).
- Thirdweb — L1 zkEVM 2026 (real-time proving latency / cost, zkAttester thresholds).
