#!/usr/bin/env python3
"""
APEX Protocol - one batch from intents to a verified, replayable settlement.

    python scripts/demo.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.batch.auction import Batch, clear_batch
from core.intent.intent import ActionType, KeyPair, create_signed_intent
from core.state.state_manager import DeterministicStateManager
from solver.competition.solver_competition import SolverCompetition
from solver.engine.engine import SolverEngine
from watcher.challenge.challenge import Watcher

ETH, USDC = 10 ** 18, 10 ** 6
NOW_MS = 1_000


def main():
    alice, bob = KeyPair.from_label("alice"), KeyPair.from_label("bob")
    solver = SolverEngine(KeyPair.from_label("solver"))

    genesis = {alice.address: {"USDC": 10_000 * USDC},
               bob.address: {"ETH": 5 * ETH},
               solver.address: {"USDC": 100 * USDC}}
    leader, watcher = DeterministicStateManager(), Watcher()
    for state in (leader, watcher.state):
        state.apply_batch(0, genesis, [], {})

    common = dict(intent_id=1, asset_pair=("ETH", "USDC"), deadline=4_000_000_000,
                  stake_deposit=500)
    intents = [
        create_signed_intent(alice, action=ActionType.BUY, amount_in=2100 * USDC,
                             min_amount_out=ETH, **common),
        create_signed_intent(bob, action=ActionType.SELL, amount_in=ETH,
                             min_amount_out=1900 * USDC, **common),
    ]
    batch = Batch(1, intents, NOW_MS, leader.state_root)

    price = clear_batch(batch).clearing_prices[("ETH", "USDC")]
    print(f"clearing price : {price * ETH / USDC} USDC per ETH")

    competition = SolverCompetition(min_solvers=1)
    competition.register_solver(solver.address, 50_000)
    competition.request_solver_bids(batch)
    competition.submit_bid(solver.build_bid(batch, 10_000, improvement_bps=2), now=NOW_MS / 1000)
    winner = competition.select_winning_bid(batch.batch_id)

    settlement = solver.build_settlement(batch, winner, leader)
    violations = watcher.accept(batch, settlement)
    print(f"watcher        : {'valid' if not violations else violations}")
    leader.apply_batch(1, settlement.balance_changes, list(settlement.intent_completions), {})

    for name, address in (("alice", alice.address), ("bob", bob.address),
                          ("solver", solver.address)):
        print(f"{name:<15}: {leader.get_balance(address, 'ETH') / ETH} ETH, "
              f"{leader.get_balance(address, 'USDC') / USDC} USDC")
    print(f"state roots    : {'match' if leader.state_root == watcher.state.state_root else 'DIFFER'}")
    print(f"replay         : {'ok' if leader.reconstruct_state(1) else 'FAILED'}")


if __name__ == "__main__":
    main()
