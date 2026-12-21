//! WebAssembly interface: plain numbers only, so no pointers or bindings.
//! JavaScript feeds input bytes (32-byte previous hash, then the miner id),
//! calls `mine`, and reads back the winning hash byte by byte.

pub mod work;

use std::cell::RefCell;

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT: RefCell<[u8; 32]> = const { RefCell::new([0; 32]) };
}

/// Reset the input buffer.
#[no_mangle]
pub extern "C" fn input_clear() {
    INPUT.with(|i| i.borrow_mut().clear());
}

/// Append one input byte.
#[no_mangle]
pub extern "C" fn input_push(byte: u32) {
    INPUT.with(|i| i.borrow_mut().push(byte as u8));
}

/// Try `count` nonces for a ticket with `bits` leading zeros. Returns the winning nonce, or -1.
#[no_mangle]
pub extern "C" fn mine(height: u32, start: u32, count: u32, bits: u32) -> f64 {
    INPUT.with(|input| {
        let input = input.borrow();
        let (Some(prev), Some(miner)) = (input.get(..32), input.get(32..)) else {
            return -1.0;
        };
        let (Ok(prev), Ok(miner)) = (<[u8; 32]>::try_from(prev), std::str::from_utf8(miner)) else {
            return -1.0;
        };
        match work::mine(&prev, miner, height.into(), start.into(), count.into(), bits) {
            Some((nonce, hash)) => {
                OUTPUT.with(|o| *o.borrow_mut() = hash);
                nonce as f64
            }
            None => -1.0,
        }
    })
}

/// Byte `i` of the last winning hash.
#[no_mangle]
pub extern "C" fn hash_byte(i: u32) -> u32 {
    OUTPUT.with(|o| o.borrow().get(i as usize).copied().unwrap_or(0).into())
}
