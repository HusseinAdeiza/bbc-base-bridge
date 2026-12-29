//! Bridge vault: locks BBC, releases it when enough operators confirm a burn.
//! Events: Locked = nonce u64 | sender[32] | evm_address[20] | amount u128 (76 bytes).
#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_array, get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

pub const LOCKED: Topic = topic("VaultLocked");
pub const RELEASED: Topic = topic("VaultReleased");

/// SET BEFORE BUILDING: three separate operator addresses. Fixed in code, so no admin key.
const OPERATORS: [Addr; 3] = [[0; 32]; 3];
const THRESHOLD: u32 = 2;
/// Small cap while testing: 100 BBC (18 decimals).
const MAX_LOCK: u128 = 100 * 1_000_000_000_000_000_000;

/// `lock(evm_address[20])`, sending the BBC as call value.
pub fn lock(h: &mut impl Host) -> Result<()> {
    let mut to = [0u8; 20];
    if h.input_len() != 20 || h.input(&mut to)? != 20 || to == [0; 20] {
        return Err(Error::InvalidArgument);
    }
    let amount = h.value();
    if amount == 0 || amount > MAX_LOCK {
        return Err(Error::InvalidArgument);
    }
    let nonce = get_u64(h, b"nonce")?;
    set_u64(h, b"nonce", nonce.checked_add(1).ok_or(Error::Overflow)?);
    let mut ev = [0u8; 76];
    let mut w = Writer::new(&mut ev);
    w.u64(nonce)?;
    w.put(&h.caller())?;
    w.put(&to)?;
    w.u128(amount)?;
    h.emit(&LOCKED, &ev);
    Ok(())
}

/// `release(burn_id[32] to[32] amount u128)`: each operator calls this with the same data.
pub fn release(h: &mut impl Host) -> Result<()> {
    let mut buf = [0u8; 80];
    if h.input_len() != 80 || h.input(&mut buf)? != 80 {
        return Err(Error::InvalidArgument);
    }
    // Value sent here would be stuck in the vault.
    if h.value() != 0 {
        return Err(Error::InvalidArgument);
    }
    let caller = h.caller();
    let bit = OPERATORS
        .iter()
        .position(|o| *o == caller)
        .ok_or(Error::Unauthorized)?;
    let mut r = Reader::new(&buf);
    let burn_id = r.addr()?;
    let to = r.addr()?;
    let amount = r.u128()?;
    if to == [0; 32] || to == h.self_address() || amount == 0 || amount > MAX_LOCK {
        return Err(Error::InvalidArgument);
    }

    // One release per burn, whatever recipient or amount is proposed later.
    let mut done = [0u8; 33];
    let mut w = Writer::new(&mut done);
    w.u8(b'D')?;
    w.put(&burn_id)?;
    if get_array::<1>(h, &done)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    // Votes are keyed by the whole proposal, so mismatched ones never add up.
    let vote = h.hash(&buf);
    let votes = get_array::<1>(h, &vote)?.map_or(0, |v| v[0]) | (1u8 << bit);
    if votes.count_ones() < THRESHOLD {
        h.storage_write(&vote, &[votes]);
        return Ok(());
    }
    h.storage_write(&done, &[1]);
    h.storage_remove(&vote);
    h.emit(&RELEASED, &buf);
    h.transfer(&to, amount)
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(lock, release);
