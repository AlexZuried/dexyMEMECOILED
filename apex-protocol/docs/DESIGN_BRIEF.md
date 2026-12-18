# APEX Protocol - Original Design Brief

> This is the original system-design prompt that motivated this repository.
> It describes target requirements, not the current implementation status
> (see [ARCHITECTURE.md](ARCHITECTURE.md) for what is implemented today).

---

You are a senior distributed systems architect, low-latency trading engineer, and adversarial economist.

Your task is to DESIGN and SPECIFY a production-grade decentralized exchange (DEX) architecture with the following NON-NEGOTIABLE constraints and goals:

---

## CORE OBJECTIVE

Build a high-performance decentralized trading system where:

1. The protocol has ~ZERO cost to build and operate

   * No centralized servers
   * No persistent backend infrastructure owned by the protocol
   * No reliance on paid infrastructure for core operation

2. ALL operational costs are externalized to participants:

   * solvers
   * relayers
   * validators
   * liquidators

3. Traders pay a trading fee (~0.04% per trade, similar to Hyperliquid)

4. The system must remain:

   * competitive with top CEXs in execution quality
   * more resilient and censorship-resistant than DEXs
   * scalable under real-world load

---

## MANDATORY DESIGN PRINCIPLES

You MUST design the system using these principles:

A. SELF-SUSTAINING ECONOMICS

* No token inflation dependency
* No protocol-funded subsidies
* All actors are profit-driven
* Incentives must be locally rational AND globally stabilizing

B. PERMISSIONLESS INFRASTRUCTURE

* Anyone can become:

  * solver (execution engine)
  * relayer (network propagation)
  * watcher (fraud detection)
* No whitelists or central control

C. ZERO-COST INFRA MODEL

* No centralized servers
* No required database
* State must be:

  * reconstructible
  * compressible
  * replayable

D. DETERMINISTIC EXECUTION

* All matching logic must be deterministic
* No floating-point inconsistencies
* Replay must always yield identical state

E. MINIMAL ON-CHAIN FOOTPRINT

* Chain used only for:

  * settlement
  * dispute resolution
* Everything else off-chain

---

## SYSTEM ARCHITECTURE (YOU MUST DESIGN ALL LAYERS)

1. ORDER FLOW LAYER

* Intent-based order submission
* P2P gossip propagation
* Anti-spam via stake-based mechanism (not fees)
* Deterministic batching (100–500ms windows)

2. MATCHING & EXECUTION LAYER

* Dual mode execution:
  a) Batch auction (fairness, MEV resistance)
  b) Fast RFQ (low latency execution)
* Solver competition model
* Mechanism to prevent solver monopolies

3. ORDERING / CONSENSUS LAYER

* No global chain dependency for ordering
* Use:

  * rotating leader OR
  * committee-based ordering
* Must tolerate:

  * latency variance
  * network partitions

4. STATE MODEL (CRITICAL)

* No traditional database
* State = snapshot + deterministic deltas
* Fast sync for new nodes
* Partial state recovery supported

5. LIQUIDITY MODEL

* Hybrid:

  * external liquidity routing (CEX/DEX)
  * internal crossing of user intents
* Must work even when external liquidity disappears
* No assumption of always-available liquidity

6. MEV HANDLING

* DO NOT attempt to eliminate MEV
* Instead:

  * internalize it via solver competition
  * ensure majority of value flows to users

7. LIQUIDATION ENGINE

* Multi-layer:

  * solver-based liquidation
  * user-driven liquidation
  * fallback mechanism (last-resort matching)
* Must function under crash conditions

8. CROSS-CHAIN MODEL

* Avoid direct bridging dependency
* Solvers handle cross-chain execution
* Must minimize settlement risk

9. FRONTEND

* Fully serverless:

  * IPFS / static hosting / multi-origin
* Protocol must work WITHOUT frontend

10. DEBUGGING / OBSERVABILITY

* Deterministic replay system
* All events signed and traceable
* No reliance on centralized logging

---

## CRITICAL REAL-WORLD CONSTRAINTS (YOU MUST SOLVE)

Design explicit mechanisms for:

1. Latency inequality (geographic disadvantage)
2. Solver cartel formation
3. Liquidity disappearance during volatility
4. Spam and adversarial intent flooding
5. Network partitions and inconsistent views
6. Replay/state sync under high throughput
7. Challenge system griefing attacks
8. Capital concentration over time
9. Relay centralization
10. UX degradation (uncertainty, delays)
11. Economic attacks (not just technical)
12. Cascading liquidations

For EACH problem:

* describe failure mode
* give concrete mitigation mechanism

---

## INCENTIVE DESIGN (VERY IMPORTANT)

You MUST define:

* How solvers earn
* How relayers earn
* How watchers are incentivized
* Why actors stay during low-profit periods
* How system avoids:

  * race-to-zero profits
  * cartel formation

Avoid generic answers. Be precise.

---

## ANTI-ABUSE MECHANISMS

Include:

* stake-based spam prevention
* slashing conditions
* replay attack prevention
* griefing resistance
* solver misbehavior penalties

---

## EXECUTION REQUIREMENTS

Provide:

1. Full architecture diagram (textual)
2. Data flow (step-by-step per trade)
3. Pseudocode for:

   * batching
   * matching
   * state update
4. Failure scenarios + recovery logic
5. Edge case handling (high volatility)

---

## STRICT CONSTRAINTS (DO NOT VIOLATE)

* NO centralized servers
* NO reliance on paid infra
* NO “assume trusted node”
* NO “this will be solved later”
* NO hand-wavy explanations

Everything must be:

* explicit
* adversarially robust
* economically justified

---

## OUTPUT EXPECTATION

Produce a system that:

* can realistically be implemented
* survives adversarial environments
* scales with usage
* maintains near-zero protocol cost
* delivers competitive execution quality

If trade-offs exist, state them clearly AND justify them.

---

Now design the system.
