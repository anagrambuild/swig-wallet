use core::mem::MaybeUninit;

use pinocchio::{
    account_info::AccountInfo,
    instruction::Signer,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};
use swig_compact_instructions::{InstructionHolder, MAX_ACCOUNTS};
use swig_state::tail::rent_claimer;

use super::{read_native_reserve, TOKEN_AUTHORITY_RANGE, TOKEN_MINT_RANGE, TOKEN_STATE_INDEX};
use crate::{
    actions::close_token_account_v1::native_wsol_mint,
    error::SwigError,
    isolation::{is_token_account, is_token_program, Snapshots},
    util::rent::minimum_balance,
};

const TOKEN_CLOSE_AUTHORITY_OPTION_RANGE: core::ops::Range<usize> = 129..133;
const TOKEN_CLOSE_AUTHORITY_RANGE: core::ops::Range<usize> = 133..165;
const FLAG_TOKEN_2022: u8 = 1 << 0;
const FLAG_PROTECTED_CLOSE_AUTHORITY: u8 = 1 << 1;
const FLAG_CLOSED: u8 = 1 << 2;

// Compact, instruction-local receipts. Only the initialized prefix is visited after CPI.
#[derive(Copy, Clone)]
struct RentSource {
    index: u8,
    rent: [u8; 8],
    flags: u8,
}

pub(super) struct RentClaim {
    claimer: MaybeUninit<[u8; 32]>,
    recipient: Option<(AccountInfo, u64)>,
    owed: u64,
    sources: Snapshots<RentSource, MAX_ACCOUNTS>,
    candidates: Snapshots<u8, MAX_ACCOUNTS>,
}

/// Keep rent receipts in a separate SBF frame from signer isolation. Snapshot
/// each compact instruction so a later instruction cannot hide an earlier close.
#[inline(never)]
pub(in crate::actions) fn execute_sub_account_with_rent_claim(
    instruction: &InstructionHolder,
    signer: &[Signer],
    accounts: &[AccountInfo],
    config: &Pubkey,
    sub_account: &Pubkey,
    claimer: &Pubkey,
) -> ProgramResult {
    let mut claim = RentClaim::new();
    claim.snapshot_for_owners(accounts, claimer, config, &[sub_account])?;
    instruction.execute(signer)?;
    claim.verify_closed_sources(accounts, &[sub_account])
}

impl RentClaim {
    #[inline(always)]
    pub(super) fn new() -> Self {
        Self {
            claimer: MaybeUninit::uninit(),
            recipient: None,
            owed: 0,
            sources: Snapshots::new(),
            candidates: Snapshots::new(),
        }
    }

    #[inline(never)]
    pub(super) fn snapshot(&mut self, accounts: &[AccountInfo], tail: &[u8]) -> ProgramResult {
        let Some(key) = rent_claimer::read_strict(tail)? else {
            return Ok(());
        };
        let [config, wallet, ..] = accounts else {
            return Err(SwigError::InvalidAccountsLength.into());
        };
        self.claimer.write(*key);
        // Historical wallets can have an invalid immutable recipient. Only
        // a batch which actually releases rent needs a payable destination.
        if key != &[0; 32] && key != config.key() && key != wallet.key() {
            self.recipient = accounts
                .iter()
                .find(|account| account.key() == key && account.is_writable())
                .map(|account| (account.clone(), account.lamports()));
        }
        let mut rent = None;
        for (index, account) in accounts.iter().enumerate().skip(2) {
            if !account.is_writable() {
                continue;
            }
            let data = unsafe { account.borrow_data_unchecked() };
            if !is_token_program(account.owner())
                || !live_token_account(data)
                || (&data[TOKEN_AUTHORITY_RANGE] != wallet.key()
                    && &data[TOKEN_AUTHORITY_RANGE] != config.key())
            {
                self.candidates
                    .push(u8::try_from(index).map_err(|_| SwigError::InvalidAccountsLength)?)?;
                continue;
            }
            self.sources.push(source_receipt(
                index,
                account,
                data,
                has_protected_close_authority(data, key),
                &mut rent,
            )?)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn snapshot_for_owners(
        &mut self,
        accounts: &[AccountInfo],
        key: &Pubkey,
        config: &Pubkey,
        owners: &[&Pubkey],
    ) -> ProgramResult {
        self.claimer.write(*key);
        if key != &[0; 32] && key != config && !owners.contains(&key) {
            self.recipient = accounts
                .iter()
                .find(|account| account.key() == key && account.is_writable())
                .map(|account| (account.clone(), account.lamports()));
        }
        let mut rent = None;
        for (index, account) in accounts.iter().enumerate() {
            if !account.is_writable()
                || !is_token_program(account.owner())
                || accounts[..index].contains(account)
            {
                continue;
            }
            let data = unsafe { account.borrow_data_unchecked() };
            if !live_token_account(data)
                || !owners
                    .iter()
                    .any(|owner| owner.as_slice() == &data[TOKEN_AUTHORITY_RANGE])
            {
                continue;
            }
            self.sources.push(source_receipt(
                index,
                account,
                data,
                has_protected_close_authority(data, key),
                &mut rent,
            )?)?;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn needs_scan(&self) -> bool {
        !self.sources.as_slice().is_empty() || !self.candidates.as_slice().is_empty()
    }

    #[inline(never)]
    pub(super) fn after_cpi(&mut self, accounts: &[AccountInfo]) -> ProgramResult {
        let [config, wallet, ..] = accounts else {
            return Err(SwigError::InvalidAccountsLength.into());
        };
        let claimer = unsafe { self.claimer.assume_init_ref() };

        for source in self.sources.as_mut_slice() {
            if (source.flags & FLAG_CLOSED) != 0 {
                continue;
            }
            let index = usize::from(source.index);
            let account = &accounts[index];
            let program = if (source.flags & FLAG_TOKEN_2022) != 0 {
                &crate::SPL_TOKEN_2022_ID
            } else {
                &crate::SPL_TOKEN_ID
            };
            let data = unsafe { account.borrow_data_unchecked() };
            if account.is_owned_by(program) && live_token_account(data) {
                let authority = &data[TOKEN_AUTHORITY_RANGE];
                if authority != wallet.key() && authority != config.key() {
                    return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                }
                if (source.flags & FLAG_PROTECTED_CLOSE_AUTHORITY) != 0
                    && !has_protected_close_authority(data, claimer)
                {
                    return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                }
                continue;
            }
            source.flags |= FLAG_CLOSED;
            if accounts[..index].contains(account) {
                continue;
            }
            self.owed = self
                .owed
                .checked_add(u64::from_le_bytes(source.rent))
                .ok_or(ProgramError::ArithmeticOverflow)?;
            if let Some(slot) = self
                .candidates
                .as_mut_slice()
                .iter_mut()
                .find(|candidate| **candidate == u8::MAX)
            {
                *slot = source.index;
            } else {
                self.candidates.push(source.index)?;
            }
        }

        let mut rent = None;
        for candidate in self.candidates.as_mut_slice() {
            if *candidate == u8::MAX {
                continue;
            }
            let index = usize::from(*candidate);
            let account = &accounts[index];
            if !is_token_program(account.owner()) {
                continue;
            }
            let data = unsafe { account.borrow_data_unchecked() };
            if !live_token_account(data)
                || (&data[TOKEN_AUTHORITY_RANGE] != wallet.key()
                    && &data[TOKEN_AUTHORITY_RANGE] != config.key())
            {
                continue;
            }
            if !has_protected_close_authority(data, claimer) {
                return Err(SwigError::AccountDataModifiedUnexpectedly.into());
            }
            self.sources
                .push(source_receipt(index, account, data, true, &mut rent)?)?;
            *candidate = u8::MAX;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn verify(&self, accounts: &[AccountInfo]) -> ProgramResult {
        if self.sources.as_slice().is_empty() {
            return Ok(());
        }
        let [config, wallet, ..] = accounts else {
            return Err(SwigError::InvalidAccountsLength.into());
        };
        self.verify_closed_sources(accounts, &[wallet.key(), config.key()])
    }

    #[inline(never)]
    fn verify_closed_sources(&self, accounts: &[AccountInfo], owners: &[&Pubkey]) -> ProgramResult {
        // `verify` only calls this when `self.sources` is non-empty, which
        // guarantees `snapshot` initialized `self.claimer`.
        let claimer = unsafe { self.claimer.assume_init_ref() };
        let mut owed = self.owed;
        for source in self.sources.as_slice() {
            if (source.flags & FLAG_CLOSED) != 0 {
                continue;
            }
            let index = usize::from(source.index);
            let account = &accounts[index];
            let program = if (source.flags & FLAG_TOKEN_2022) != 0 {
                &crate::SPL_TOKEN_2022_ID
            } else {
                &crate::SPL_TOKEN_ID
            };
            let data = unsafe { account.borrow_data_unchecked() };
            if account.is_owned_by(program) && live_token_account(data) {
                let authority = &data[TOKEN_AUTHORITY_RANGE];
                if !owners.iter().any(|owner| owner.as_slice() == authority) {
                    return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                }
                if (source.flags & FLAG_PROTECTED_CLOSE_AUTHORITY) != 0
                    && !has_protected_close_authority(data, claimer)
                {
                    return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                }
                continue;
            }
            // Duplicate metas share an AccountInfo. Check aliases only on actual closes.
            if accounts[..index].contains(account) {
                continue;
            }
            owed = owed
                .checked_add(u64::from_le_bytes(source.rent))
                .ok_or(ProgramError::ArithmeticOverflow)?;
        }
        if owed != 0 {
            let (recipient, before) = self
                .recipient
                .as_ref()
                .ok_or(SwigError::InvalidRentClaimerDestination)?;
            if recipient
                .lamports()
                .checked_sub(*before)
                .is_none_or(|gain| gain < owed)
            {
                return Err(SwigError::InvalidRentClaimerDestination.into());
            }
        }
        Ok(())
    }
}

fn source_receipt(
    index: usize,
    account: &AccountInfo,
    data: &[u8],
    protected_close_authority: bool,
    rent: &mut Option<Rent>,
) -> Result<RentSource, ProgramError> {
    let reserve = if data[TOKEN_MINT_RANGE] == native_wsol_mint(account.owner()) {
        read_native_reserve(account.owner(), data)?
    } else {
        let rent = match rent {
            Some(value) => value,
            None => rent.insert(Rent::get()?),
        };
        minimum_balance(rent, data.len())
    };
    let mut flags = 0u8;
    if account.is_owned_by(&crate::SPL_TOKEN_2022_ID) {
        flags |= FLAG_TOKEN_2022;
    }
    if protected_close_authority {
        flags |= FLAG_PROTECTED_CLOSE_AUTHORITY;
    }
    Ok(RentSource {
        index: u8::try_from(index).map_err(|_| SwigError::InvalidAccountsLength)?,
        rent: reserve.min(account.lamports()).to_le_bytes(),
        flags,
    })
}

fn live_token_account(data: &[u8]) -> bool {
    is_token_account(data) && matches!(data[TOKEN_STATE_INDEX], 1 | 2)
}

fn has_protected_close_authority(data: &[u8], claimer: &[u8; 32]) -> bool {
    if data[TOKEN_CLOSE_AUTHORITY_OPTION_RANGE] == [0; 4] {
        return true;
    }
    let close_authority = &data[TOKEN_CLOSE_AUTHORITY_RANGE];
    // The direct close path signs with the token owner PDA, not the other Swig PDA.
    close_authority == &data[TOKEN_AUTHORITY_RANGE]
        || (claimer != &[0; 32] && close_authority == claimer)
}

#[cfg(test)]
mod tests {
    include!("../../../tests/unit/child_rent_claim.rs");
}
