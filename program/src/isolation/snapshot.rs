//! Select protected accounts and capture pre-CPI metadata and balances.

use std::mem::MaybeUninit;

use pinocchio::{account_info::AccountInfo, pubkey::Pubkey, ProgramResult};

use super::{
    frozen::any_signer_controls_frozen,
    token::{
        is_token_account, is_token_program, token_owner_is_any_signer_or_multisig,
        TOKEN_ACCOUNT_BASE_DATA_LEN, TOKEN_AMOUNT_OFF, TOKEN_AUTHORITY_OFF,
    },
    MAX_CREATIONS, MAX_FROZEN, MAX_PROTECTED_SIGNERS, MAX_PROTECTED_TOKENS,
};
use crate::{
    error::SwigError,
    util::{
        hash_except,
        token_integrity::{hash_with_transfer_fee, transfer_fee_amount_offset},
    },
};

/// Bounded, transaction-local scratch; this is not serialized account state.
pub struct IsolationGuard<'a> {
    pub(super) accounts: &'a [AccountInfo],
    pub(super) signers: Snapshots<SignerSnapshot, MAX_PROTECTED_SIGNERS>,
    pub(super) creations: Snapshots<CreationSnapshot, MAX_CREATIONS>,
    pub(super) creation_overflow: bool,
    pub(super) tokens: Snapshots<TokenSnapshot, MAX_PROTECTED_TOKENS>,
    pub(super) frozen: Snapshots<FrozenSnapshot, MAX_FROZEN>,
    // Compact account indexes are u8. Select before CPI; snapshot at the normal
    // account boundary so wallet/role exclusions and capacity limits still apply.
    pub(super) seeded: [u8; 32],
}

#[derive(Clone, Copy)]
pub(super) struct SignerSnapshot {
    pub index: u8,
    pub lamports: u64,
    pub prev_lamports: u64,
    pub system_account: bool,
}

#[derive(Clone, Copy)]
pub(super) struct CreationSnapshot {
    pub index: u8,
    pub initial_lamports: u64,
    pub lamports: u64,
    pub data_len: usize,
    pub attributed_rent: u64,
    pub payer_signer: u8,
}

#[derive(Clone, Copy)]
pub(super) struct TokenSnapshot {
    pub index: u8,
    pub is_legacy: bool,
    pub amount: u64,
    pub lamports: u64,
    pub data_len: u16,
    pub rest: [u8; 157],
    pub tail_hash: Option<[u8; 32]>,
    // Offset captured before CPI, relative to the extension tail.
    pub tail_fee_offset: Option<u16>,
}

#[derive(Clone, Copy)]
pub(super) struct FrozenSnapshot {
    pub index: u8,
    pub lamports: u64,
    pub hash: [u8; 32],
}

/// Initialize only captured entries. Zeroing unused capacity is costly on SBF.
/// `push` is the only writer; `as_slice` exposes exactly the initialized
/// prefix.
pub(crate) struct Snapshots<T: Copy, const N: usize> {
    entries: [MaybeUninit<T>; N],
    len: usize,
}

impl<T: Copy, const N: usize> Snapshots<T, N> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [const { MaybeUninit::uninit() }; N],
            len: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn push(&mut self, entry: T) -> ProgramResult {
        if self.len == N {
            return Err(SwigError::InvalidAccountsLength.into());
        }
        self.entries[self.len].write(entry);
        self.len += 1;
        Ok(())
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[T] {
        // SAFETY: only push advances len, after writing the entry. The backing
        // array has T's alignment and remains borrowed for the slice lifetime.
        unsafe { core::slice::from_raw_parts(self.entries.as_ptr().cast::<T>(), self.len) }
    }

    #[inline(always)]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: `push` initialized every entry in the exposed prefix.
        unsafe { core::slice::from_raw_parts_mut(self.entries.as_mut_ptr().cast::<T>(), self.len) }
    }
}

impl<'a> IsolationGuard<'a> {
    /// Allocate empty scratch in the caller's frame. After authentication, call
    /// `capture_signers` before adding snapshots or executing any CPI.
    #[inline(always)]
    pub fn new(all_accounts: &'a [AccountInfo]) -> Self {
        Self {
            accounts: all_accounts,
            signers: Snapshots::new(),
            creations: Snapshots::new(),
            creation_overflow: false,
            tokens: Snapshots::new(),
            frozen: Snapshots::new(),
            seeded: [0; 32],
        }
    }

    /// Capture outer signers once, after authentication and before any CPI.
    /// The wallet PDA is covered by Swig's permission checks.
    #[inline(always)]
    pub fn capture_signers(&mut self, pda: &Pubkey) -> ProgramResult {
        let all_accounts = self.accounts;
        let guard = self;
        for (index, account) in all_accounts.iter().enumerate() {
            if !account.is_signer() || account.key() == pda {
                continue;
            }
            if index > u8::MAX as usize {
                return Err(SwigError::InvalidAccountsLength.into());
            }
            if guard
                .signers
                .as_slice()
                .iter()
                .any(|previous| all_accounts[previous.index as usize].key() == account.key())
            {
                continue;
            }
            let lamports = account.lamports();
            guard.signers.push(SignerSnapshot {
                index: index as u8,
                lamports,
                prev_lamports: lamports,
                // Existing SOL accounts retain their program owner and shape;
                // a fresh keypair may become a new account.
                system_account: lamports != 0
                    && account.is_owned_by(&crate::SYSTEM_PROGRAM_ID)
                    && account.data_len() == 0,
            })?;
        }
        Ok(())
    }

    /// Snapshot one writable account before any CPI. Call once per account,
    /// omitting accounts already covered by the wallet's permission checks.
    /// Read-only and unrelated accounts need no snapshot.
    #[inline(always)]
    pub fn snapshot(&mut self, index: usize) -> ProgramResult {
        let all_accounts = self.accounts;
        let guard = self;
        let account = all_accounts
            .get(index)
            .ok_or(SwigError::InvalidAccountsLength)?;
        if !account.is_writable() || guard.signers.as_slice().is_empty() {
            return Ok(());
        }
        if index > u8::MAX as usize {
            return Err(SwigError::InvalidAccountsLength.into());
        }
        // Only an empty System account can become a creation-rent destination.
        // Remember prefunding so it cannot be counted again as signer spending.
        if account.is_owned_by(&crate::SYSTEM_PROGRAM_ID) && account.data_len() == 0 {
            // A funded with-seed target is an existing signer-controlled asset,
            // not a new-account rent destination. Keep its original SOL/control.
            if guard.seeded[index / 8] & (1 << (index % 8)) != 0 {
                return guard.snapshot_frozen(index, account, &[]);
            }
            // Existing signer SOL accounts cannot be reassigned; they are not
            // rent destinations. Duplicate account metas count only once.
            if account.is_signer() && account.lamports() != 0 {
                return Ok(());
            }
            if guard
                .creations
                .as_slice()
                .iter()
                .any(|previous| all_accounts[previous.index as usize].key() == account.key())
            {
                return Ok(());
            }
            // A System account may only receive SOL, so exhausting rent scratch
            // is relevant only if validation needs a personal spending allowance.
            if guard.creations.as_slice().len() == MAX_CREATIONS {
                guard.creation_overflow = true;
                return Ok(());
            }
            let lamports = account.lamports();
            return guard.creations.push(CreationSnapshot {
                index: index as u8,
                initial_lamports: lamports,
                lamports,
                data_len: 0,
                attributed_rent: 0,
                payer_signer: u8::MAX,
            });
        }
        let owner = account.owner();
        let data = unsafe { account.borrow_data_unchecked() };
        let signed_existing = account.is_signer() && account.lamports() != 0;
        if !is_token_program(owner) || !is_token_account(data) {
            // Signed accounts and known authority-bearing layouts retain their
            // complete data/control. Token accounts use balance-aware checks.
            if signed_existing
                || guard.seeded[index / 8] & (1 << (index % 8)) != 0
                || any_signer_controls_frozen(account, all_accounts, guard.signers.as_slice())
            {
                return guard.snapshot_frozen(index, account, data);
            }
            return Ok(());
        }
        if !signed_existing
            && !token_owner_is_any_signer_or_multisig(
                &data[TOKEN_AUTHORITY_OFF..TOKEN_AUTHORITY_OFF + 32],
                all_accounts,
                guard.signers.as_slice(),
            )
        {
            return Ok(());
        }
        guard.snapshot_token(index, account, data)
    }

    #[inline(never)]
    fn snapshot_frozen(
        &mut self,
        index: usize,
        account: &AccountInfo,
        data: &[u8],
    ) -> ProgramResult {
        self.frozen.push(FrozenSnapshot {
            index: index as u8,
            lamports: account.lamports(),
            hash: hash_except(data, account.owner(), &[]),
        })
    }

    // Parsing/hash scratch is only needed for accounts selected by snapshot.
    #[inline(never)]
    fn snapshot_token(
        &mut self,
        index: usize,
        account: &AccountInfo,
        data: &[u8],
    ) -> ProgramResult {
        let guard = self;
        let owner = account.owner();
        let mut amount = [0u8; 8];
        amount.copy_from_slice(&data[TOKEN_AMOUNT_OFF..TOKEN_AMOUNT_OFF + 8]);
        let mut rest = [0u8; 157];
        rest[..64].copy_from_slice(&data[..64]);
        rest[64..].copy_from_slice(&data[72..165]);
        let data_len = u16::try_from(data.len()).map_err(|_| SwigError::InvalidAccountsLength)?;
        let (tail_hash, tail_fee_offset) = if data.len() > TOKEN_ACCOUNT_BASE_DATA_LEN {
            let fee_offset = transfer_fee_amount_offset(data, owner)?
                .map(|offset| offset - TOKEN_ACCOUNT_BASE_DATA_LEN as u16);
            (
                Some(hash_with_transfer_fee(
                    &data[TOKEN_ACCOUNT_BASE_DATA_LEN..],
                    owner,
                    &[],
                    fee_offset,
                )?),
                fee_offset,
            )
        } else {
            (None, None)
        };
        guard.tokens.push(TokenSnapshot {
            index: index as u8,
            is_legacy: owner == &crate::SPL_TOKEN_ID,
            amount: u64::from_le_bytes(amount),
            lamports: account.lamports(),
            data_len,
            rest,
            tail_hash,
            tail_fee_offset,
        })
    }
}
