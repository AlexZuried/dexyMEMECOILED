//! Experimental "proof of verified execution" for a local testnet.
//!
//! One attempt = solve a batch (uniform-price clearing), watch it (re-check the
//! result), then hash the outcome into a lottery ticket. The batch is derived
//! from the previous block, the miner and the nonce, so work cannot be copied.
//!
//! This is still a hash lottery, i.e. a form of proof of work. The batches are
//! synthetic, so the work secures nothing outside this testnet. It has had no
//! security review.

use apex_protocol::clearing::{compute_clearing, Batch, ClearingResult};
use apex_protocol::intent::{Action, TradingIntent};
use apex_protocol::sha256::sha256_parts;

/// Orders per synthetic batch.
pub const ORDERS: usize = 16;
/// Required leading zero bits of a winning ticket (fixed: no retargeting yet).
pub const DIFFICULTY_BITS: u32 = 10;
/// Test tokens per block.
pub const REWARD: u64 = 50;

/// The deterministic batch for one attempt.
#[must_use]
pub fn batch_for(prev: &[u8; 32], miner: &str, height: u64, nonce: u64) -> Batch {
    let seed = sha256_parts(&[
        b"APEX-POVE-SEED:",
        prev,
        miner.as_bytes(),
        &height.to_be_bytes(),
        &nonce.to_be_bytes(),
    ]);
    let intents = (0..ORDERS)
        .map(|i| {
            let r = sha256_parts(&[&seed, &(i as u64).to_be_bytes()]);
            let buy = i % 2 == 0;
            let qty = 1_000 + u128::from(u16::from_be_bytes([r[0], r[1]]));
            let price = 1_900 + u128::from(r[2]);
            TradingIntent {
                trader: format!("sim-{i}"),
                intent_id: i as i64,
                action: if buy { Action::Buy } else { Action::Sell },
                asset_pair: ("SIMETH".into(), "SIMUSD".into()),
                amount_in: if buy { qty * price } else { qty },
                min_amount_out: if buy { qty } else { qty * price },
                deadline: i64::MAX,
                stake_deposit: 1 + u128::from(r[3]),
                signature: String::new(),
                nonce: i as u64,
                priority: false,
            }
        })
        .collect();
    Batch::new(height as i64, intents, u128::from(height), prev.to_vec())
}

/// Watcher check: every fill respects its order, and assets are conserved.
#[must_use]
pub fn watch(batch: &Batch, result: &ClearingResult) -> bool {
    let mut base = [0u128; 2];
    let mut quote = [0u128; 2];
    for e in &result.executions {
        let Some(order) = batch.intents.iter().find(|o| o.intent_id == e.intent_id) else {
            return false;
        };
        let (side, ok) = match order.action {
            Action::Buy => (
                0,
                e.executed_amount <= order.min_amount_out
                    && e.quote_amount * order.min_amount_out
                        <= order.amount_in * e.executed_amount,
            ),
            Action::Sell | Action::Liquidate => (
                1,
                e.executed_amount <= order.amount_in
                    && e.quote_amount * order.amount_in
                        >= order.min_amount_out * e.executed_amount,
            ),
        };
        if !ok {
            return false;
        }
        base[side] += e.executed_amount;
        quote[side] += e.quote_amount;
    }
    base[0] == base[1] && quote[0] == quote[1]
}

/// The ticket for one attempt, or `None` if the watcher rejects the clearing.
#[must_use]
pub fn ticket(prev: &[u8; 32], miner: &str, height: u64, nonce: u64) -> Option<[u8; 32]> {
    let batch = batch_for(prev, miner, height, nonce);
    let result = compute_clearing(&batch);
    if !watch(&batch, &result) {
        return None;
    }
    Some(sha256_parts(&[
        b"APEX-POVE-TICKET:",
        &result.batch_hash,
        &result.state_delta,
        miner.as_bytes(),
        &nonce.to_be_bytes(),
    ]))
}

/// Number of leading zero bits.
#[must_use]
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut n = 0;
    for byte in hash {
        n += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    n
}

/// Try `count` nonces from `start`; returns the first winner.
#[must_use]
pub fn mine(prev: &[u8; 32], miner: &str, height: u64, start: u64, count: u64) -> Option<(u64, [u8; 32])> {
    (start..start.saturating_add(count)).find_map(|nonce| {
        ticket(prev, miner, height, nonce)
            .filter(|t| leading_zero_bits(t) >= DIFFICULTY_BITS)
            .map(|t| (nonce, t))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREV: [u8; 32] = [7; 32];

    #[test]
    fn watcher_accepts_honest_clearing_and_trades_happen() {
        let mut traded = 0;
        for nonce in 0..2_000 {
            let batch = batch_for(&PREV, "m", 1, nonce);
            let result = compute_clearing(&batch);
            assert!(watch(&batch, &result), "nonce {nonce}");
            traded += usize::from(!result.executions.is_empty());
        }
        assert!(traded > 1_500);
    }

    #[test]
    fn watcher_rejects_tampering() {
        let batch = batch_for(&PREV, "m", 1, 0);
        let mut result = compute_clearing(&batch);
        result.executions[0].quote_amount += 1;
        assert!(!watch(&batch, &result));
    }

    #[test]
    fn mined_block_verifies_and_is_bound_to_miner() {
        let (nonce, hash) = mine(&PREV, "alice", 1, 0, 100_000).expect("block");
        assert_eq!(ticket(&PREV, "alice", 1, nonce), Some(hash));
        assert!(leading_zero_bits(&hash) >= DIFFICULTY_BITS);
        assert_ne!(ticket(&PREV, "mallory", 1, nonce), Some(hash));
    }
}
