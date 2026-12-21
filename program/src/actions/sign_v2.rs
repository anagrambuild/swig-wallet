/// Module for handling transaction signing and execution in the Swig wallet.
/// This module implements the logic for authenticating and executing
/// transactions using wallet authorities, including support for various
/// permission types and transaction limits.
use core::mem::MaybeUninit;

pub(super) mod rent_claim;
use rent_claim::RentClaim;

use no_padding::NoPadding;
use pinocchio::{
    account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey, sysvars::Sysvar,
    ProgramResult,
};
use pinocchio_pubkey::from_str;
use swig_assertions::*;
use swig_compact_instructions::{InstructionHolder, InstructionIterator, MAX_ACCOUNTS};
use swig_state::{
    action::{
        all::All,
        all_but_manage_authority::AllButManageAuthority,
        close_swig_authority::CloseSwigAuthority,
        program::Program,
        program_all::ProgramAll,
        program_curated::ProgramCurated,
        program_scope::{NumericType, ProgramScope},
        sol_destination_limit::SolDestinationLimit,
        sol_limit::SolLimit,
        sol_recurring_destination_limit::SolRecurringDestinationLimit,
        sol_recurring_limit::SolRecurringLimit,
        stake_all::StakeAll,
        stake_limit::StakeLimit,
        stake_recurring_limit::StakeRecurringLimit,
        token_destination_limit::TokenDestinationLimit,
        token_limit::TokenLimit,
        token_recurring_destination_limit::TokenRecurringDestinationLimit,
        token_recurring_limit::TokenRecurringLimit,
        Action, Permission,
    },
    role::RoleMut,
    swig::{
        swig_account_signer, swig_wallet_address_seeds_with_bump, swig_wallet_address_signer, Swig,
    },
    Discriminator, IntoBytes, StakeAccountState, SwigAuthenticateError, TokenLamports,
    Transmutable, TransmutableMut,
};

use crate::{
    authorization_lock::LockGuard,
    error::SwigError,
    instruction::{
        accounts::{Context, SignV2Accounts},
        SwigInstruction,
    },
    isolation::IsolationGuard,
    util::{
        assert_system_account_invariants, hash_except,
        rent::minimum_balance,
        token_integrity::{hash_with_transfer_fee, transfer_fee_amount_offset},
    },
    AccountClassification, SPL_TOKEN_2022_ID, SPL_TOKEN_ID, SYSTEM_PROGRAM_ID,
};

use super::close_token_account_v1::{read_token_2022_native_reserve, TOKEN_2022_NATIVE_MINT};
// use swig_instructions::InstructionIterator;

pub const INSTRUCTION_SYSVAR_ACCOUNT: Pubkey =
    from_str("Sysvar1nstructions1111111111111111111111111");
const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey =
    from_str("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// Exclude range for token account balance field (bytes 64-72)
const TOKEN_BALANCE_EXCLUDE_RANGE: core::ops::Range<usize> = 64..72;

// Only the reserve payload is mutable. The COption tag stays protected.
pub(super) const TOKEN_NATIVE_RESERVE_RANGE: core::ops::Range<usize> = 113..121;
pub(super) const WSOL_MINT: Pubkey = from_str("So11111111111111111111111111111111111111112");
const TOKEN_EXCLUDE_RANGES: &[core::ops::Range<usize>] = &[TOKEN_BALANCE_EXCLUDE_RANGE];
const WSOL_EXCLUDE_RANGES: &[core::ops::Range<usize>] =
    &[TOKEN_BALANCE_EXCLUDE_RANGE, TOKEN_NATIVE_RESERVE_RANGE];

/// Exclude ranges for the mutable portion of a stake account.
///
/// A stake account is bincode `StakeStateV2` (200 bytes):
///   0..4    state discriminant   (0 Uninitialized, 1 Initialized, 2 Stake,
///                                 3 RewardsPool)
///   4..12   rent_exempt_reserve
///   12..44  authorized staker
///   44..76  authorized withdrawer
///   76..124 lockup (timestamp, epoch, custodian)
///   124..156 voter_pubkey
///   156..164 delegated stake
///   164..172 activation_epoch
///   172..180 deactivation_epoch
///   180..188 warmup_cooldown_rate
///   188..196 credits_observed
///   196..200 padding
///
/// Legitimate stake operations (delegate, deactivate, withdraw) rewrite the
/// discriminant and the whole delegation region, so those are excluded from the
/// integrity hash. The Meta at 4..124 — crucially the authorized staker and
/// withdrawer, and the lockup — stays covered, so a CPI cannot re-authorize the
/// account away from the wallet without tripping the check.
const STAKE_STATE_EXCLUDE_RANGE: core::ops::Range<usize> = 0..4;
const STAKE_DELEGATION_EXCLUDE_RANGE: core::ops::Range<usize> = 124..200;

/// Token account field ranges
pub(super) const TOKEN_ACCOUNT_BASE_DATA_LEN: usize = 165;
const TOKEN_MINT_RANGE: core::ops::Range<usize> = 0..32;
const TOKEN_AUTHORITY_RANGE: core::ops::Range<usize> = 32..64;
const TOKEN_BALANCE_RANGE: core::ops::Range<usize> = 64..72;
const TOKEN_DELEGATE_OPTION_RANGE: core::ops::Range<usize> = 72..76;
pub(super) const TOKEN_STATE_INDEX: usize = 108;
const TOKEN_CLOSE_AUTHORITY_OPTION_RANGE: core::ops::Range<usize> = 129..133;

/// Stake account field ranges
const STAKE_ACCOUNT_DATA_LEN: usize = 200;
const STAKE_STAKER_RANGE: core::ops::Range<usize> = 12..44;
const STAKE_WITHDRAWER_RANGE: core::ops::Range<usize> = 44..76;
const STAKE_BALANCE_RANGE: core::ops::Range<usize> = 156..164;

/// Account state constants
pub(super) const TOKEN_ACCOUNT_INITIALIZED_STATE: u8 = 1;

/// Empty exclude ranges for hash_except when no exclusions are needed
const NO_EXCLUDE_RANGES: &[core::ops::Range<usize>] = &[];

/// Maximum number of accounts that can have pre-CPI snapshot hashes.
pub(super) const MAX_ACCOUNT_SNAPSHOTS: usize = 100;

// Destination flags cover every account position, independently of snapshot capacity.
const DESTINATION_LIMIT_BITS_PER_WORD: usize = u64::BITS as usize;
const DESTINATION_LIMIT_WORD_COUNT: usize = MAX_ACCOUNTS.div_ceil(DESTINATION_LIMIT_BITS_PER_WORD);

const SYSTEM_TRANSFER_DISCRIMINATOR: u32 = 2;
const SYSTEM_CREATE_ACCOUNT_DISCRIMINATOR: u32 = 0;
const SYSTEM_ASSIGN_DISCRIMINATOR: u32 = 1;
const SYSTEM_CREATE_ACCOUNT_WITH_SEED_DISCRIMINATOR: u32 = 3;
const SYSTEM_INITIALIZE_NONCE_DISCRIMINATOR: u32 = 6;
const SYSTEM_ALLOCATE_DISCRIMINATOR: u32 = 8;
const SYSTEM_ALLOCATE_WITH_SEED_DISCRIMINATOR: u32 = 9;
const SYSTEM_ASSIGN_WITH_SEED_DISCRIMINATOR: u32 = 10;
const SYSTEM_UPGRADE_NONCE_DISCRIMINATOR: u32 = 12;
const SYSTEM_TRANSFER_DATA_LEN: usize = 12;
const WALLET_ADDRESS_DATA_LEN: usize = 0;
const TOKEN_TRANSFER_DISCRIMINATOR: u8 = 3;
const TOKEN_TRANSFER_CHECKED_DISCRIMINATOR: u8 = 12;
const TOKEN_TRANSFER_DATA_LEN: usize = 9;
const TOKEN_TRANSFER_CHECKED_DATA_LEN: usize = 10;

/// Arguments for signing a transaction with a Swig wallet.
///
/// # Fields
/// * `instruction` - The instruction type identifier
/// * `instruction_payload_len` - Length of the instruction payload
/// * `role_id` - ID of the role attempting to sign
#[derive(Debug, NoPadding)]
#[repr(C, align(8))]
pub struct SignV2Args {
    instruction: SwigInstruction,
    pub instruction_payload_len: u16,
    pub role_id: u32,
}

impl SignV2Args {
    /// Creates a new instance of SignV2Args.
    ///
    /// # Arguments
    /// * `role_id` - ID of the signing role
    /// * `instruction_payload_len` - Length of the instruction payload
    pub fn new(role_id: u32, instruction_payload_len: u16) -> Self {
        Self {
            instruction: SwigInstruction::SignV2,
            role_id,
            instruction_payload_len,
        }
    }
}

impl Transmutable for SignV2Args {
    const LEN: usize = core::mem::size_of::<Self>();
}

impl IntoBytes for SignV2Args {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        Ok(unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) })
    }
}

/// Struct representing the complete sign transaction instruction data.
///
/// # Fields
/// * `args` - The signing arguments
/// * `authority_payload` - Authority-specific payload data
/// * `instruction_payload` - Transaction instruction data
pub struct SignV2<'a> {
    pub args: &'a SignV2Args,
    authority_payload: &'a [u8],
    instruction_payload: &'a [u8],
}

impl<'a> SignV2<'a> {
    /// Parses the instruction data bytes into a SignV2 instance.
    ///
    /// # Arguments
    /// * `data` - Raw instruction data bytes
    ///
    /// # Returns
    /// * `Result<Self, ProgramError>` - Parsed instruction or error
    pub fn from_instruction_bytes(data: &'a [u8]) -> Result<Self, ProgramError> {
        if data.len() < SignV2Args::LEN {
            return Err(SwigError::InvalidSwigSignInstructionDataTooShort.into());
        }
        let (inst, rest) = unsafe { data.split_at_unchecked(SignV2Args::LEN) };
        let args = unsafe { SignV2Args::load_unchecked(inst)? };
        let instruction_payload_len = args.instruction_payload_len as usize;

        if instruction_payload_len > rest.len() {
            return Err(SwigError::InvalidSwigSignInstructionDataTooShort.into());
        }

        let (instruction_payload, authority_payload) =
            unsafe { rest.split_at_unchecked(instruction_payload_len) };

        Ok(Self {
            args,
            authority_payload,
            instruction_payload,
        })
    }
}

/// Signs and executes a transaction using a Swig wallet authority.
///
/// This function handles the complete flow of transaction signing:
/// 1. Validates the authority and role
/// 2. Authenticates the transaction
/// 3. Checks all relevant permissions and limits
/// 4. Executes the transaction instructions
///
/// # Arguments
/// * `ctx` - The account context for signing
/// * `all_accounts` - All accounts involved in the transaction
/// * `data` - Raw signing instruction data
/// * `account_classifiers` - Classifications for involved accounts
/// * `account_snapshots` - Uninitialized integrity hashes owned by the dispatch frame
///
/// # Returns
/// * `ProgramResult` - Success or error status
#[inline(never)]
pub fn sign_v2(
    ctx: Context<SignV2Accounts>,
    all_accounts: &[AccountInfo],
    data: &[u8],
    account_classifiers: &mut [AccountClassification],
    account_snapshots: &mut [MaybeUninit<[u8; 32]>; MAX_ACCOUNT_SNAPSHOTS],
) -> ProgramResult {
    let wallet_address = ctx.accounts.swig_wallet_address;
    // Hold the rent receipts outside the execution frame, which already holds
    // the signer isolation snapshots. Neither array is allocated on the heap.
    let mut claim = RentClaim::new();
    execute_sign_v2(
        ctx,
        all_accounts,
        data,
        account_classifiers,
        (account_snapshots, &mut claim),
    )?;
    let wallet_rent_minimum = minimum_balance(
        &pinocchio::sysvars::rent::Rent::get()?,
        WALLET_ADDRESS_DATA_LEN,
    );
    if wallet_address.lamports() < wallet_rent_minimum {
        return Err(SwigAuthenticateError::PermissionDeniedInsufficientBalance.into());
    }
    claim.verify(all_accounts)
}

#[inline(never)]
fn execute_sign_v2(
    ctx: Context<SignV2Accounts>,
    all_accounts: &[AccountInfo],
    data: &[u8],
    account_classifiers: &mut [AccountClassification],
    scratch: (
        &mut [MaybeUninit<[u8; 32]>; MAX_ACCOUNT_SNAPSHOTS],
        &mut RentClaim,
    ),
) -> ProgramResult {
    let (account_snapshots, claim) = scratch;
    if !matches!(
        account_classifiers[0],
        AccountClassification::ThisSwigV2 { .. }
    ) {
        return Err(SwigError::InvalidSwigAccountDiscriminator.into());
    }

    if !matches!(
        account_classifiers[1],
        AccountClassification::SwigWalletAddress
    ) {
        return Err(SwigError::InvalidSwigAccountDiscriminator.into());
    }

    let sign_v2 = SignV2::from_instruction_bytes(data)?;
    let swig_account_data = unsafe { ctx.accounts.swig.borrow_mut_data_unchecked() };
    crate::require_swig_v2(swig_account_data)?;
    if swig_account_data[0] != Discriminator::SwigConfigAccount as u8 {
        return Err(SwigError::InvalidSwigAccountDiscriminator.into());
    }
    let parts = Swig::split_parts_mut(swig_account_data)?;
    let swig = parts.state;
    let swig_roles = parts.roles;
    let swig_tail: &[u8] = parts.tail;
    // Bind the wallet slot before excluding it from personal-asset isolation.
    let b = [swig.wallet_bump];
    check_self_pda(
        &swig_wallet_address_seeds_with_bump(ctx.accounts.swig.key().as_ref(), &b),
        ctx.accounts.swig_wallet_address.key(),
        SwigError::InvalidSeedSwigAccount,
    )?;

    let Some((role, slot)) = swig_state::authority::counter::authenticate_role(
        swig_roles,
        sign_v2.args.role_id,
        all_accounts,
        sign_v2.authority_payload,
        sign_v2.instruction_payload,
        false,
    )?
    else {
        return Err(SwigError::InvalidAuthorityNotFoundByRoleId.into());
    };

    // Intentionally no restricted keys: SignV2 forwards existing outer signer
    // bits in compact CPI metas in addition to the Swig wallet PDA signer.
    let mut isolation = IsolationGuard::new(all_accounts);
    isolation.capture_signers(ctx.accounts.swig_wallet_address.key())?;
    isolation.capture_seeded_accounts(sign_v2.instruction_payload)?;
    let rkeys: &[&Pubkey] = &[];
    let ix_iter = InstructionIterator::new(
        all_accounts,
        sign_v2.instruction_payload,
        ctx.accounts.swig_wallet_address.key(),
        rkeys,
    )?;
    let seeds = swig_wallet_address_signer(ctx.accounts.swig.key().as_ref(), &b);
    let signer = seeds.as_slice();

    // Other roles' authorization locks bind every role, `All` included, so
    // snapshot locked balances before any CPI on both the unrestricted and the
    // limited paths. The signer's own locks do not restrict it; its spending
    // captures them after execution.
    let lock_guard = if swig_tail.is_empty() {
        None
    } else {
        claim.snapshot(all_accounts, swig_tail)?;
        LockGuard::snapshot(
            swig_tail,
            ctx.accounts.swig,
            all_accounts,
            ctx.accounts.swig_wallet_address,
            slot,
            sign_v2.args.role_id,
        )?
    };
    let has_unrestricted_sign_permission = RoleMut::get_action_mut::<All>(role.actions, &[])?
        .is_some()
        || RoleMut::get_action_mut::<AllButManageAuthority>(role.actions, &[])?.is_some();

    if has_unrestricted_sign_permission {
        for (index, account) in all_accounts.iter().enumerate() {
            if !account.is_writable() {
                continue;
            }
            if index < account_classifiers.len()
                && !matches!(account_classifiers[index], AccountClassification::None)
            {
                continue;
            }
            isolation.snapshot(index)?;
        }
        for ix in ix_iter {
            let instruction = ix.map_err(|_| SwigError::InstructionExecutionError)?;
            reject_wallet_address_shape_mutation(
                &instruction,
                ctx.accounts.swig_wallet_address.key(),
            )?;
            instruction.execute(&[signer.into()])?;
            assert_system_account_invariants(ctx.accounts.swig_wallet_address)?;
            isolation.after_cpi()?;
            if claim.needs_scan() {
                claim.after_cpi(all_accounts)?;
            }
        }

        isolation.validate()?;
        if let Some(lock_guard) = lock_guard {
            // Unrestricted roles have no spend limits to keep their locks
            // within; their locks were bounded by the balance when created.
            lock_guard.settle(
                ctx.accounts.swig,
                all_accounts,
                ctx.accounts.swig_wallet_address,
            )?;
        }

        return Ok(());
    }

    let has_program_all_permission =
        RoleMut::get_action_mut::<ProgramAll>(role.actions, &[])?.is_some();
    let has_program_curated_permission = !has_program_all_permission
        && RoleMut::get_action_mut::<ProgramCurated>(role.actions, &[])?.is_some();
    // Charge encoded transfer amounts before the config integrity snapshot.
    // Each CPI's actual debit is checked separately against its own transfer.
    let mut destination_limits = preflight_destination_limits(
        role.actions,
        slot,
        sign_v2.instruction_payload,
        all_accounts,
        ctx.accounts.swig_wallet_address.key(),
        account_classifiers,
    )?;
    // Newly created wallet token accounts are promoted mid-batch; defer mutating
    // `role.actions` for their destination limits until after the config snapshot
    // at index 0 is verified.
    let mut promoted_destination_limits = [0u64; DESTINATION_LIMIT_WORD_COUNT];
    // Snapshot hashes are the pre-CPI integrity baseline for writable accounts.
    // SignV2 permits specific balance fields to change, then verifies the rest
    // of each protected account is unchanged after CPI execution.
    // Fee offsets are selected once from pre-CPI extension metadata.
    const UNINIT_FEE_OFFSET: MaybeUninit<Option<u16>> = MaybeUninit::uninit();
    let mut token_fee_offsets = [UNINIT_FEE_OFFSET; MAX_ACCOUNT_SNAPSHOTS];
    // Writable accounts that were unclassified and not initialized token accounts at
    // entry. Used to detect newly created wallet/config ATAs whose owner was also
    // changed away from the wallet inside the same SignV2 without penalizing
    // pre-existing third-party token accounts (e.g. transfer recipients).
    let mut uninitialized_token_candidates = [0u64; DESTINATION_LIMIT_WORD_COUNT];

    let mut total_sol_spent: u64 = 0;

    // Build exclusion ranges for each account type for snapshots
    for (index, account_classifier) in account_classifiers.iter_mut().enumerate() {
        let account = unsafe { all_accounts.get_unchecked(index) };

        // Only check writable accounts as read-only accounts won't modify data
        if !account.is_writable() {
            continue;
        }

        let hash = match account_classifier {
            AccountClassification::ThisSwigV2 { .. } => {
                // For ThisSwigV2 accounts, hash the entire account data and owner to ensure no
                // unexpected modifications. Lamports are handled separately in
                // the permission check, but we still need to verify
                // that the account data itself and ownership hasn't been tampered with
                let data = unsafe { account.borrow_data_unchecked() };
                let hash = hash_except(&data, account.owner(), NO_EXCLUDE_RANGES);
                Some(hash)
            },
            AccountClassification::SwigWalletAddress => {
                // Owner and data_len are enforced by the gated H-04 checks.
                // Hashing an always-empty system account is redundant on this path.
                None
            },
            AccountClassification::SwigTokenAccount {
                balance, lamports, ..
            } => {
                let data = unsafe { account.borrow_data_unchecked() };
                // Choose the policy once, from pre-CPI identity. Wrapped-native
                // accounts of either token program get wrapped-SOL accounting;
                // non-native Token-2022 accounts track SOL and token units separately.
                let native_mint = if account.owner() == &SPL_TOKEN_ID {
                    Some(WSOL_MINT)
                } else if account.owner() == &SPL_TOKEN_2022_ID {
                    Some(TOKEN_2022_NATIVE_MINT)
                } else {
                    None
                };
                let exclude_ranges = if native_mint
                    .map(|mint| data.get(TOKEN_MINT_RANGE) == Some(mint.as_slice()))
                    .unwrap_or(false)
                {
                    let reserve = read_native_reserve(account.owner(), data)?;
                    if &data[TOKEN_AUTHORITY_RANGE] != ctx.accounts.swig_wallet_address.key() {
                        return Err(
                            SwigAuthenticateError::PermissionDeniedTokenAccountAuthorityNotSwig
                                .into(),
                        );
                    }
                    *balance = wsol_accounted_balance(*balance, reserve, account.lamports())?;
                    *lamports = TokenLamports::Wrapped { reserve };
                    WSOL_EXCLUDE_RANGES
                } else {
                    if account.is_owned_by(&SPL_TOKEN_2022_ID) {
                        *lamports = TokenLamports::NonNative2022 {
                            balance: account.lamports(),
                            data_len: u32::try_from(data.len())
                                .map_err(|_| ProgramError::InvalidAccountData)?,
                        };
                    }
                    TOKEN_EXCLUDE_RANGES
                };
                let fee_offset = transfer_fee_amount_offset(data, account.owner())?;
                token_fee_offsets
                    .get_mut(index)
                    .ok_or(SwigError::InvalidAccountsLength)?
                    .write(fee_offset);
                let hash =
                    hash_with_transfer_fee(data, account.owner(), exclude_ranges, fee_offset)?;
                Some(hash)
            },
            AccountClassification::SwigStakeAccount { .. } => {
                let data = unsafe { account.borrow_data_unchecked() };
                // Exclude stake balance field (bytes 184-192) but include owner
                let exclude_ranges = [STAKE_STATE_EXCLUDE_RANGE, STAKE_DELEGATION_EXCLUDE_RANGE];
                let hash = hash_except(&data, account.owner(), &exclude_ranges);
                Some(hash)
            },
            AccountClassification::None => {
                let data = unsafe { account.borrow_data_unchecked() };
                // For program scope, we need to get the actual program scope to know what to
                // exclude, and include owner in hash
                let account_key = unsafe { all_accounts.get_unchecked(index).key() };
                if let Some(program_scope) =
                    RoleMut::get_action_mut::<ProgramScope>(role.actions, account_key.as_ref())?
                {
                    let start = program_scope.balance_field_start as usize;
                    let end = program_scope.balance_field_end as usize;
                    if (start == 0 && end == 0) || (start < end && end <= data.len()) {
                        // Both snapshots and enforcement use this authenticated role.
                        *account_classifier = AccountClassification::ProgramScope {
                            balance: if start == 0 && end == 0 {
                                u128::from(account.lamports())
                            } else {
                                program_scope.read_account_balance(data)?
                            },
                            spent: 0,
                        };
                        let exclude_ranges = [start..end];
                        let hash = hash_except(&data, account.owner(), &exclude_ranges);
                        Some(hash)
                    } else {
                        return Err(SwigError::InvalidProgramScopeBalanceFields.into());
                    }
                } else {
                    // Scoped accounts already have role-specific integrity checks.
                    // Capture only accounts outside the acting role's scope.
                    isolation.snapshot(index)?;
                    #[cfg(not(feature = "program_scope_test"))]
                    if !((account.is_owned_by(&SPL_TOKEN_ID)
                        || account.is_owned_by(&SPL_TOKEN_2022_ID))
                        && data.len() >= TOKEN_ACCOUNT_BASE_DATA_LEN)
                    {
                        uninitialized_token_candidates[index / DESTINATION_LIMIT_BITS_PER_WORD] |=
                            1u64 << (index % DESTINATION_LIMIT_BITS_PER_WORD);
                    }
                    None
                }
            },
            _ => None,
        };

        if let Some(hash) = hash {
            if index >= MAX_ACCOUNT_SNAPSHOTS {
                return Err(SwigError::InvalidAccountsLength.into());
            }

            account_snapshots[index].write(hash);
        }
    }

    for ix in ix_iter {
        if let Ok(instruction) = ix {
            if !has_program_all_permission && instruction.uses_swig_signer {
                let program_id_bytes = instruction.program_id.as_ref();
                let has_permission = (has_program_curated_permission
                    && ProgramCurated::is_curated_program(
                        &program_id_bytes.try_into().unwrap_or([0; 32]),
                    ))
                    || RoleMut::get_action_mut::<Program>(role.actions, program_id_bytes)?
                        .is_some();

                if !has_permission {
                    return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
                }
            }

            reject_wallet_address_shape_mutation(
                &instruction,
                ctx.accounts.swig_wallet_address.key(),
            )?;

            let swig_wallet_address_balance_before = ctx.accounts.swig_wallet_address.lamports();
            instruction.execute(&[signer.into()])?;
            assert_system_account_invariants(ctx.accounts.swig_wallet_address)?;
            isolation.after_cpi()?;
            if claim.needs_scan() {
                claim.after_cpi(all_accounts)?;
            }

            let swig_wallet_address_balance_after = ctx.accounts.swig_wallet_address.lamports();
            if swig_wallet_address_balance_after < swig_wallet_address_balance_before {
                let amount_spent = swig_wallet_address_balance_before
                    .saturating_sub(swig_wallet_address_balance_after);
                if account_has_destination_limit(&destination_limits, 0) {
                    require_destination_debit(
                        sol_transfer(&instruction, ctx.accounts.swig_wallet_address.key()),
                        ctx.accounts.swig_wallet_address.key(),
                        amount_spent,
                    )?;
                }
                total_sol_spent = total_sol_spent
                    .checked_add(amount_spent)
                    .ok_or(ProgramError::ArithmeticOverflow)?;
            }

            // After execution, scan writable accounts once and update spent in-place
            for (account_index, classifier) in account_classifiers.iter_mut().enumerate() {
                let account = unsafe { all_accounts.get_unchecked(account_index) };

                if !account.is_writable() {
                    continue;
                }

                match classifier {
                    AccountClassification::SwigTokenAccount {
                        balance,
                        lamports,
                        spent,
                        ..
                    } => {
                        let data = unsafe { account.borrow_data_unchecked() };

                        if let TokenLamports::NonNative2022 { balance, data_len } = lamports {
                            let after = account.lamports();
                            let refund = if after == 0 && *balance != 0 {
                                minimum_balance(
                                    &pinocchio::sysvars::rent::Rent::get()?,
                                    *data_len as usize,
                                )
                            } else {
                                0
                            };
                            let debit = token_2022_sol_debit(*balance, after, refund);
                            *balance = after;
                            *data_len = u32::try_from(data.len())
                                .map_err(|_| ProgramError::InvalidAccountData)?;
                            if debit != 0 && !all_accounts[..account_index].contains(account) {
                                // The generic CPI path cannot attribute this SOL to a verified
                                // recipient. Use the dedicated close for destination-bound roles.
                                if account_has_destination_limit(&destination_limits, 0) {
                                    return Err(
                                        SwigAuthenticateError::PermissionDeniedMissingPermission
                                            .into(),
                                    );
                                }
                                total_sol_spent = total_sol_spent
                                    .checked_add(debit)
                                    .ok_or(ProgramError::ArithmeticOverflow)?;
                            }
                        }

                        // Closure consumes the remaining tracked balance, even
                        // when one outer CPI hides the intermediate transfer.
                        // For WSOL this includes unsynchronized lamport deposits.
                        if data.is_empty() || account.lamports() == 0 {
                            if account_has_destination_limit(&destination_limits, account_index) {
                                require_destination_debit(
                                    token_transfer(&instruction, account.key()),
                                    account.key(),
                                    *balance,
                                )?;
                            }
                            record_token_debit(balance, spent, 0)?;
                            continue;
                        }
                        if data.len() < TOKEN_BALANCE_RANGE.end {
                            continue;
                        }

                        let mut current = u64::from_le_bytes(unsafe {
                            data.get_unchecked(TOKEN_BALANCE_RANGE)
                                .try_into()
                                .unwrap_or([0; 8])
                        });

                        if let TokenLamports::Wrapped {
                            reserve: previous_reserve,
                        } = lamports
                        {
                            let reserve = read_native_reserve(account.owner(), data)?;
                            if reserve != *previous_reserve {
                                let required = minimum_balance(
                                    &pinocchio::sysvars::rent::Rent::get()?,
                                    data.len(),
                                );
                                validate_wsol_reserve_change(*previous_reserve, reserve, required)?;
                            }
                            // A SyncNative rent refresh changes amount and reserve
                            // together. Charge debits in the same units before and
                            // after CPI, including when a swap also runs in that CPI.
                            current = wsol_accounted_balance(current, reserve, account.lamports())?;
                            *previous_reserve = reserve;
                        }

                        if account_has_destination_limit(&destination_limits, account_index) {
                            require_destination_debit(
                                token_transfer(&instruction, account.key()),
                                account.key(),
                                balance.saturating_sub(current),
                            )?;
                        }
                        record_token_debit(balance, spent, current)?;
                    },
                    AccountClassification::SwigStakeAccount {
                        state: _,
                        balance,
                        lamports,
                        spent,
                    } => {
                        // Lamports are checked independently of the delegated
                        // stake amount: an undelegated stake account can be
                        // drained by a withdrawal while the delegated amount at
                        // STAKE_BALANCE_RANGE stays zero.
                        let current_lamports = account.lamports();
                        let lamports_spent = if current_lamports < *lamports {
                            *lamports - current_lamports
                        } else {
                            0
                        };
                        *lamports = current_lamports;

                        let data = unsafe { account.borrow_data_unchecked() };

                        let stake_spent = if data.len() < STAKE_BALANCE_RANGE.end {
                            0
                        } else {
                            let current = u64::from_le_bytes(unsafe {
                                data.get_unchecked(STAKE_BALANCE_RANGE)
                                    .try_into()
                                    .unwrap_or([0; 8])
                            });

                            // Absolute difference: StakeLimit is documented to
                            // apply to staking and unstaking alike, and its
                            // `run` takes |new - old|. Counting only decreases
                            // let a bounded role delegate without limit.
                            let stake_spent = current.abs_diff(*balance);

                            *balance = current;
                            stake_spent
                        };

                        // Take the larger of the two rather than the sum: a
                        // withdrawal from a delegated account reduces both, and
                        // summing would double-count it against the limit.
                        *spent = spent
                            .checked_add(lamports_spent.max(stake_spent))
                            .ok_or(ProgramError::ArithmeticOverflow)?;
                    },
                    AccountClassification::ProgramScope { balance, spent } => {
                        let account_key = account.key();
                        let Some(program_scope) = RoleMut::get_action_mut::<ProgramScope>(
                            role.actions,
                            account_key.as_ref(),
                        )?
                        else {
                            return Err(
                                SwigAuthenticateError::PermissionDeniedMissingPermission.into()
                            );
                        };

                        let data = unsafe { account.borrow_data_unchecked() };
                        let current = if program_scope.balance_field_start == 0
                            && program_scope.balance_field_end == 0
                        {
                            u128::from(account.lamports())
                        } else {
                            program_scope.read_account_balance(data)?
                        };

                        if current < *balance {
                            *spent = spent
                                .checked_add(*balance - current)
                                .ok_or(ProgramError::ArithmeticOverflow)?;
                        }

                        *balance = current;
                    },
                    AccountClassification::None => {
                        let owner = account.owner();
                        #[cfg(not(feature = "program_scope_test"))]
                        if owner == &SPL_TOKEN_ID || owner == &SPL_TOKEN_2022_ID {
                            let is_candidate = account_has_destination_limit(
                                &uninitialized_token_candidates,
                                account_index,
                            );
                            let data = unsafe { account.borrow_data_unchecked() };
                            if data.len() >= TOKEN_ACCOUNT_BASE_DATA_LEN
                                && (is_candidate
                                    || &data[TOKEN_AUTHORITY_RANGE]
                                        == ctx.accounts.swig_wallet_address.key()
                                    || &data[TOKEN_AUTHORITY_RANGE] == ctx.accounts.swig.key())
                            {
                                check_and_promote_created_token_account(
                                    account_index,
                                    account,
                                    ctx.accounts.swig.key(),
                                    ctx.accounts.swig_wallet_address.key(),
                                    role.actions,
                                    classifier,
                                    account_snapshots,
                                    &mut token_fee_offsets,
                                    &mut uninitialized_token_candidates,
                                    &mut destination_limits,
                                    &mut promoted_destination_limits,
                                )?;
                            }
                            continue;
                        }
                        if owner == &crate::STAKING_ID {
                            check_and_promote_created_stake_account(
                                account_index,
                                account,
                                ctx.accounts.swig.key(),
                                ctx.accounts.swig_wallet_address.key(),
                                classifier,
                                account_snapshots,
                            )?;
                        }
                    },
                    _ => {},
                }
            }
        } else {
            return Err(SwigError::InstructionExecutionError.into());
        }
    }

    // After execution, verify integrity and deduct actual spending from general limits.
    let actions = role.actions;
    for (index, account) in account_classifiers.iter_mut().enumerate() {
        match account {
            AccountClassification::ThisSwigV2 { .. } => {
                // SOL spend enforcement for the Swig config account:
                // 1. Verify writable Swig account data/owner did not change unexpectedly.
                // 2. If SOL was spent, charge a general SOL limit when present.
                // 3. Destination amounts were charged before CPI execution, and each
                //    actual debit was checked against its own recognized transfer.
                // 4. If SOL was spent but neither a general nor destination limit applies,
                //    reject the instruction.
                let account_info = unsafe { all_accounts.get_unchecked(index) };

                if account_info.is_writable() {
                    let data = unsafe { &account_info.borrow_data_unchecked() };
                    let current_hash = hash_except(&data, account_info.owner(), NO_EXCLUDE_RANGES);
                    let snapshot_hash = unsafe { account_snapshots[index].assume_init_ref() };
                    if *snapshot_hash != current_hash {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }
                }

                if total_sol_spent == 0 {
                    continue;
                }

                consume_general_sol_limit(
                    actions,
                    total_sol_spent,
                    slot,
                    account_has_destination_limit(&destination_limits, index),
                )?;

                continue;
            },
            AccountClassification::SwigTokenAccount {
                spent,
                lamports,
                mint: original_mint,
                ..
            } => {
                let account_info = unsafe { all_accounts.get_unchecked(index) };
                let data = unsafe { &account_info.borrow_data_unchecked() };

                // The on-chain token program resizes closed accounts to zero bytes,
                // while its native test processor retains zeroed data. Both forms
                // drain the account's lamports and assign it to the system program.
                let mint = if data.is_empty() || account_info.lamports() == 0 {
                    let has_close_permission =
                        RoleMut::get_action_mut::<CloseSwigAuthority>(actions, &[])?.is_some();
                    if !has_close_permission {
                        return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
                    }
                    if account_info.lamports() != 0 || account_info.owner() != &SYSTEM_PROGRAM_ID {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }

                    // Closing erases mint data but does not erase earlier debits.
                    // Use the pre-CPI identity for every token spending policy.
                    original_mint.as_slice()
                } else {
                    if data.len() < TOKEN_ACCOUNT_BASE_DATA_LEN {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }

                    if account_info.is_writable() {
                        let exclude_ranges = if matches!(lamports, TokenLamports::Wrapped { .. }) {
                            WSOL_EXCLUDE_RANGES
                        } else {
                            TOKEN_EXCLUDE_RANGES
                        };
                        let current_hash = hash_with_transfer_fee(
                            data,
                            account_info.owner(),
                            exclude_ranges,
                            // Every writable SwigTokenAccount saved this offset with its hash.
                            unsafe { *token_fee_offsets[index].assume_init_ref() },
                        )
                        .map_err(|_| SwigError::AccountDataModifiedUnexpectedly)?;
                        let snapshot_hash = unsafe { account_snapshots[index].assume_init_ref() };
                        if *snapshot_hash != current_hash {
                            return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                        }
                    }

                    let mint = unsafe { data.get_unchecked(TOKEN_MINT_RANGE) };
                    let state = unsafe { *data.get_unchecked(TOKEN_STATE_INDEX) };
                    let authority = unsafe { data.get_unchecked(TOKEN_AUTHORITY_RANGE) };

                    if authority != ctx.accounts.swig_wallet_address.key() {
                        return Err(
                            SwigAuthenticateError::PermissionDeniedTokenAccountAuthorityNotSwig
                                .into(),
                        );
                    }
                    if state != TOKEN_ACCOUNT_INITIALIZED_STATE {
                        return Err(
                            SwigAuthenticateError::PermissionDeniedTokenAccountNotInitialized
                                .into(),
                        );
                    }

                    mint
                };

                if account_has_destination_limit(&promoted_destination_limits, index)
                    && !all_accounts[..index].contains(account_info)
                {
                    charge_promoted_token_destination_limits(
                        actions,
                        slot,
                        sign_v2.instruction_payload,
                        all_accounts,
                        ctx.accounts.swig_wallet_address.key(),
                        account_info.key(),
                        mint,
                    )?;
                }

                let total_token_spent = *spent;
                if total_token_spent == 0 {
                    continue;
                }

                consume_general_token_limit(
                    actions,
                    mint,
                    total_token_spent,
                    slot,
                    account_has_destination_limit(&destination_limits, index),
                )?;

                continue;
            },
            AccountClassification::SwigStakeAccount { spent, .. } => {
                let account_info = unsafe { all_accounts.get_unchecked(index) };

                if account_info.is_writable() && account_info.lamports() == 0 {
                    let data = unsafe { account_info.borrow_data_unchecked() };
                    let closed = (account_info.is_owned_by(&crate::STAKING_ID)
                        && (data.is_empty() || data.get(..4) == Some(&[0; 4])))
                        || (account_info.is_owned_by(&crate::SYSTEM_PROGRAM_ID) && data.is_empty());
                    if closed && RoleMut::get_action_mut::<StakeAll>(actions, &[])?.is_some() {
                        continue;
                    }
                }
                if account_info.is_writable() {
                    let data = unsafe { &account_info.borrow_data_unchecked() };
                    if data.len() < STAKE_DELEGATION_EXCLUDE_RANGE.end {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }
                    let exclude_ranges =
                        [STAKE_STATE_EXCLUDE_RANGE, STAKE_DELEGATION_EXCLUDE_RANGE];
                    let current_hash = hash_except(&data, account_info.owner(), &exclude_ranges);
                    let snapshot_hash = unsafe { account_snapshots[index].assume_init_ref() };
                    if *snapshot_hash != current_hash {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }
                }

                let total_stake_spent = *spent;
                if total_stake_spent == 0 {
                    continue;
                }

                // StakeAll grants uncapped stake authority, so it short-circuits
                // the limit actions and needs no accounting.
                if RoleMut::get_action_mut::<StakeAll>(actions, &[])?.is_some() {
                    continue;
                }

                // Stake general limits follow the pair rule. (StakeAll
                // short-circuits above; locks cover only SOL and tokens, so
                // stake capacity reservations cannot occur.)
                let stake_one_shot_charged =
                    charge_general_stake_limit(actions, total_stake_spent)?;
                let stake_recurring_charged =
                    charge_general_stake_recurring_limit(actions, total_stake_spent, slot)?;
                if !stake_one_shot_charged && !stake_recurring_charged {
                    return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
                }
            },
            AccountClassification::SwigWalletAddress => {
                continue;
            },
            AccountClassification::ProgramScope { spent, .. } => {
                let account_info = unsafe { all_accounts.get_unchecked(index) };
                let Some(program_scope) =
                    RoleMut::get_action_mut::<ProgramScope>(actions, account_info.key().as_ref())?
                else {
                    return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
                };

                let data = unsafe { account_info.borrow_data_unchecked() };
                let balance_field_start = program_scope.balance_field_start as usize;
                let balance_field_end = program_scope.balance_field_end as usize;

                if (balance_field_end != 0 || balance_field_start != 0)
                    && (balance_field_start >= balance_field_end || balance_field_end > data.len())
                {
                    return Err(SwigError::InvalidProgramScopeBalanceFields.into());
                }

                if account_info.is_writable() {
                    let exclude_ranges = [balance_field_start..balance_field_end];
                    let current_hash = hash_except(&data, account_info.owner(), &exclude_ranges);
                    let snapshot_hash = unsafe { account_snapshots[index].assume_init_ref() };
                    if *snapshot_hash != current_hash {
                        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
                    }
                }

                let total_program_scope_spent = *spent;
                if total_program_scope_spent == 0 {
                    continue;
                }

                program_scope.run(total_program_scope_spent, Some(slot))?;
                continue;
            },
            _ => {},
        }
    }

    isolation.validate()?;
    // Limits were charged above. Capture the signer's locks with this
    // transaction's net outflow, then require its remaining locks to fit what
    // its limits still let it spend, so it cannot hold a reservation it could
    // never spend.
    if let Some(lock_guard) = lock_guard {
        lock_guard.settle(
            ctx.accounts.swig,
            all_accounts,
            ctx.accounts.swig_wallet_address,
        )?;
        lock_guard.check_signer_within_limits(
            ctx.accounts.swig,
            sign_v2.args.role_id,
            actions,
            slot,
        )?;
    }
    Ok(())
}

/// Inspects an unclassified writable account that is now owned by SPL Token or
/// Token-2022 after a CPI.
///
/// If the account is owned by the Swig wallet or config PDA, requires a clean
/// initial state (initialized, no delegate, no close authority) and promotes it
/// to `AccountClassification::SwigTokenAccount` with an integrity snapshot so
/// subsequent CPIs cannot mutate its authorities or spend/close it unchecked.
///
/// If the account was uninitialized at entry and is now owned by a third party,
/// verifies that it does not sit at the wallet's or config's canonical ATA
/// address (preventing `create_ata` + `SetAuthority(AccountOwner)` takeover).
#[cfg(not(feature = "program_scope_test"))]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn check_and_promote_created_token_account(
    index: usize,
    account: &AccountInfo,
    config_key: &Pubkey,
    wallet_key: &Pubkey,
    actions: &[u8],
    classifier: &mut AccountClassification,
    account_snapshots: &mut [MaybeUninit<[u8; 32]>; MAX_ACCOUNT_SNAPSHOTS],
    token_fee_offsets: &mut [MaybeUninit<Option<u16>>; MAX_ACCOUNT_SNAPSHOTS],
    uninitialized_token_candidates: &mut [u64; DESTINATION_LIMIT_WORD_COUNT],
    destination_limits: &mut [u64; DESTINATION_LIMIT_WORD_COUNT],
    promoted_destination_limits: &mut [u64; DESTINATION_LIMIT_WORD_COUNT],
) -> ProgramResult {
    let data = unsafe { account.borrow_data_unchecked() };
    if data.len() < TOKEN_ACCOUNT_BASE_DATA_LEN {
        return Ok(());
    }
    let state = data[TOKEN_STATE_INDEX];
    if state == 0 {
        return Ok(());
    }

    let owner = account.owner();
    let authority = &data[TOKEN_AUTHORITY_RANGE];
    let is_wallet_owned = authority == wallet_key || authority == config_key;

    let word_idx = index / DESTINATION_LIMIT_BITS_PER_WORD;
    let bit_mask = 1u64 << (index % DESTINATION_LIMIT_BITS_PER_WORD);

    if is_wallet_owned {
        if state != TOKEN_ACCOUNT_INITIALIZED_STATE
            || data[TOKEN_DELEGATE_OPTION_RANGE] != [0; 4]
            || data[TOKEN_CLOSE_AUTHORITY_OPTION_RANGE] != [0; 4]
        {
            return Err(SwigError::AccountDataModifiedUnexpectedly.into());
        }

        let mint: [u8; 32] = data[TOKEN_MINT_RANGE]
            .try_into()
            .map_err(|_| ProgramError::InvalidAccountData)?;
        let mut balance = u64::from_le_bytes(
            data[TOKEN_BALANCE_RANGE]
                .try_into()
                .map_err(|_| ProgramError::InvalidAccountData)?,
        );
        let mut lamports = TokenLamports::Untracked;

        let native_mint = if owner == &SPL_TOKEN_ID {
            Some(WSOL_MINT)
        } else if owner == &SPL_TOKEN_2022_ID {
            Some(TOKEN_2022_NATIVE_MINT)
        } else {
            None
        };
        let exclude_ranges = if native_mint.map(|m| m == mint).unwrap_or(false) {
            let reserve = read_native_reserve(owner, data)?;
            if authority != wallet_key {
                return Err(
                    SwigAuthenticateError::PermissionDeniedTokenAccountAuthorityNotSwig.into(),
                );
            }
            balance = wsol_accounted_balance(balance, reserve, account.lamports())?;
            lamports = TokenLamports::Wrapped { reserve };
            WSOL_EXCLUDE_RANGES
        } else {
            if owner == &SPL_TOKEN_2022_ID {
                lamports = TokenLamports::NonNative2022 {
                    balance: account.lamports(),
                    data_len: u32::try_from(data.len())
                        .map_err(|_| ProgramError::InvalidAccountData)?,
                };
            }
            TOKEN_EXCLUDE_RANGES
        };

        let fee_offset = transfer_fee_amount_offset(data, owner)?;
        if index >= MAX_ACCOUNT_SNAPSHOTS {
            return Err(SwigError::InvalidAccountsLength.into());
        }
        let hash = hash_with_transfer_fee(data, owner, exclude_ranges, fee_offset)?;
        token_fee_offsets[index].write(fee_offset);
        account_snapshots[index].write(hash);
        *classifier = AccountClassification::SwigTokenAccount {
            mint,
            balance,
            lamports,
            spent: 0,
        };
        if has_token_destination_limits(actions, &mint)? {
            destination_limits[word_idx] |= bit_mask;
            promoted_destination_limits[word_idx] |= bit_mask;
        }
        if let Some(word) = uninitialized_token_candidates.get_mut(word_idx) {
            *word &= !bit_mask;
        }
        return Ok(());
    }

    if uninitialized_token_candidates
        .get(word_idx)
        .is_some_and(|word| (word & bit_mask) != 0)
    {
        let mint = &data[TOKEN_MINT_RANGE];
        let (wallet_ata, _) = pinocchio::pubkey::find_program_address(
            &[wallet_key.as_ref(), owner.as_ref(), mint],
            &ASSOCIATED_TOKEN_PROGRAM_ID,
        );
        if account.key() == &wallet_ata {
            return Err(SwigError::AccountDataModifiedUnexpectedly.into());
        }
        let (config_ata, _) = pinocchio::pubkey::find_program_address(
            &[config_key.as_ref(), owner.as_ref(), mint],
            &ASSOCIATED_TOKEN_PROGRAM_ID,
        );
        if account.key() == &config_ata {
            return Err(SwigError::AccountDataModifiedUnexpectedly.into());
        }
        uninitialized_token_candidates[word_idx] &= !bit_mask;
    }

    Ok(())
}

/// Charges token destination limits for a wallet token account promoted mid-batch.
/// Mirrors `preflight_destination_limits` for `SwigTokenAccount`, running after the
/// config snapshot at index 0 has been verified.
#[inline(never)]
fn charge_promoted_token_destination_limits(
    actions: &mut [u8],
    slot: u64,
    instruction_payload: &[u8],
    all_accounts: &[AccountInfo],
    signer: &Pubkey,
    source_key: &Pubkey,
    mint: &[u8],
) -> ProgramResult {
    process_token_destinations(
        instruction_payload,
        source_key,
        all_accounts,
        signer,
        |destination, amount| {
            let mut combined_key = [0u8; 64];
            combined_key[..32].copy_from_slice(mint);
            combined_key[32..].copy_from_slice(destination.as_ref());
            let mut matched = false;

            if let Some(action) =
                RoleMut::get_action_mut::<TokenRecurringDestinationLimit>(actions, &combined_key)?
            {
                action.run(amount, slot)?;
                matched = true;
            }

            if let Some(action) =
                RoleMut::get_action_mut::<TokenDestinationLimit>(actions, &combined_key)?
            {
                action.run(amount)?;
                matched = true;
            }

            if matched {
                Ok(())
            } else {
                Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into())
            }
        },
    )
}

/// Inspects an unclassified writable account that is now owned by the Stake
/// program after a CPI.
///
/// If either the authorized staker or withdrawer is the Swig wallet or config
/// PDA, requires both authorities to match (preventing a limited role from
/// installing itself as staker on a newly created wallet stake account) and
/// promotes the account to `AccountClassification::SwigStakeAccount`.
#[inline(never)]
fn check_and_promote_created_stake_account(
    index: usize,
    account: &AccountInfo,
    config_key: &Pubkey,
    wallet_key: &Pubkey,
    classifier: &mut AccountClassification,
    account_snapshots: &mut [MaybeUninit<[u8; 32]>; MAX_ACCOUNT_SNAPSHOTS],
) -> ProgramResult {
    let data = unsafe { account.borrow_data_unchecked() };
    if data.len() < STAKE_ACCOUNT_DATA_LEN {
        return Ok(());
    }
    let state_value = u32::from_le_bytes(
        data[0..4]
            .try_into()
            .map_err(|_| ProgramError::InvalidAccountData)?,
    );
    if state_value == 0 {
        return Ok(());
    }

    let staker = &data[STAKE_STAKER_RANGE];
    let withdrawer = &data[STAKE_WITHDRAWER_RANGE];
    let staker_is_wallet = staker == wallet_key || staker == config_key;
    let withdrawer_is_wallet = withdrawer == wallet_key || withdrawer == config_key;
    if !staker_is_wallet && !withdrawer_is_wallet {
        return Ok(());
    }
    if staker != withdrawer {
        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
    }

    let state = match state_value {
        1 => StakeAccountState::Initialized,
        2 => StakeAccountState::Stake,
        3 => StakeAccountState::RewardsPool,
        _ => return Err(ProgramError::InvalidAccountData),
    };
    let stake_amount = u64::from_le_bytes(
        data[STAKE_BALANCE_RANGE]
            .try_into()
            .map_err(|_| ProgramError::InvalidAccountData)?,
    );

    if index >= MAX_ACCOUNT_SNAPSHOTS {
        return Err(SwigError::InvalidAccountsLength.into());
    }
    let exclude_ranges = [STAKE_STATE_EXCLUDE_RANGE, STAKE_DELEGATION_EXCLUDE_RANGE];
    let hash = hash_except(data, account.owner(), &exclude_ranges);
    account_snapshots[index].write(hash);

    *classifier = AccountClassification::SwigStakeAccount {
        state,
        balance: stake_amount,
        lamports: account.lamports(),
        spent: if matches!(state, StakeAccountState::Stake) {
            stake_amount
        } else {
            0
        },
    };
    Ok(())
}

/// Reads the wrapped-native reserve for a token account of either token
/// program. Both keep the legacy base layout with the reserve behind the
/// `is_native` COption tag at bytes 109..121, but Token-2022 accounts may
/// carry trailing extension data, so only the base prefix is validated there.
pub(super) fn read_native_reserve(owner: &Pubkey, data: &[u8]) -> Result<u64, ProgramError> {
    if owner == &SPL_TOKEN_ID {
        read_wsol_reserve(owner, data)
    } else {
        read_token_2022_native_reserve(data)
    }
}

/// The reserve exception is limited to the wrapped-native mints. For the
/// legacy program this is the exact 165-byte layout; check every byte of the
/// option tag either way, since the pinned zero-copy token accessor only
/// inspects its first byte and is not a canonical option decoder.
pub(super) fn read_wsol_reserve(owner: &Pubkey, data: &[u8]) -> Result<u64, ProgramError> {
    if owner != &SPL_TOKEN_ID
        || data.len() != TOKEN_ACCOUNT_BASE_DATA_LEN
        || data[TOKEN_MINT_RANGE] != WSOL_MINT
        || data[TOKEN_STATE_INDEX] != TOKEN_ACCOUNT_INITIALIZED_STATE
        || data[109..113] != [1, 0, 0, 0]
    {
        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
    }
    Ok(u64::from_le_bytes(
        data[TOKEN_NATIVE_RESERVE_RANGE]
            .try_into()
            .map_err(|_| SwigError::AccountDataModifiedUnexpectedly)?,
    ))
}

fn validate_wsol_reserve_change(before: u64, after: u64, required: u64) -> ProgramResult {
    // Accounts need not be synchronized in every transaction. If a refresh did
    // occur, accept only the network's current minimum, in either direction.
    if after != before && after != required {
        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
    }
    Ok(())
}

pub(super) fn wsol_accounted_balance(
    amount: u64,
    reserve: u64,
    lamports: u64,
) -> Result<u64, ProgramError> {
    let accounted = amount
        .checked_add(reserve)
        .ok_or(SwigError::AccountDataModifiedUnexpectedly)?;
    // Validate token bookkeeping, but include unsynchronized SOL in spending.
    if accounted > lamports {
        return Err(SwigError::AccountDataModifiedUnexpectedly.into());
    }
    Ok(lamports)
}

// Track gross debits across CPI boundaries; credits cannot erase prior spend.
fn record_token_debit(balance: &mut u64, spent: &mut u64, current: u64) -> ProgramResult {
    let debit = balance.saturating_sub(current);
    let total = spent
        .checked_add(debit)
        .ok_or(SwigError::AccountDataModifiedUnexpectedly)?;
    *spent = total;
    *balance = current;
    Ok(())
}

fn reject_wallet_address_shape_mutation(
    instruction: &swig_compact_instructions::InstructionHolder,
    wallet: &Pubkey,
) -> ProgramResult {
    if *instruction.program_id != SYSTEM_PROGRAM_ID || instruction.data.len() < 4 {
        return Ok(());
    }

    let discriminator = u32::from_le_bytes([
        instruction.data[0],
        instruction.data[1],
        instruction.data[2],
        instruction.data[3],
    ]);
    let target_index = match discriminator {
        SYSTEM_CREATE_ACCOUNT_DISCRIMINATOR | SYSTEM_CREATE_ACCOUNT_WITH_SEED_DISCRIMINATOR => 1,
        SYSTEM_ASSIGN_DISCRIMINATOR
        | SYSTEM_INITIALIZE_NONCE_DISCRIMINATOR
        | SYSTEM_ALLOCATE_DISCRIMINATOR
        | SYSTEM_ALLOCATE_WITH_SEED_DISCRIMINATOR
        | SYSTEM_ASSIGN_WITH_SEED_DISCRIMINATOR
        | SYSTEM_UPGRADE_NONCE_DISCRIMINATOR => 0,
        _ => return Ok(()),
    };

    if instruction
        .accounts
        .get(target_index)
        .is_some_and(|account| account.pubkey == wallet)
    {
        return Err(SwigError::WalletAddressInvariantViolation.into());
    }

    Ok(())
}

/// Checks if the role has any SOL destination limits configured.
///
/// # Arguments
/// * `actions_data` - The raw action bytes for the role
///
/// # Returns
/// * `Result<bool, ProgramError>` - True if any SOL destination limits exist
pub(super) fn has_sol_destination_limits(actions_data: &[u8]) -> Result<bool, ProgramError> {
    let mut cursor = 0;
    while cursor < actions_data.len() {
        if cursor + Action::LEN > actions_data.len() {
            break;
        }

        let action =
            unsafe { Action::load_unchecked(&actions_data[cursor..cursor + Action::LEN])? };

        let permission = action.permission()?;
        if permission == Permission::SolDestinationLimit
            || permission == Permission::SolRecurringDestinationLimit
        {
            return Ok(true);
        }

        cursor = action.boundary() as usize;
    }

    Ok(false)
}

/// Checks if the role has token destination limits configured for a mint.
pub(super) fn has_token_destination_limits(
    actions_data: &[u8],
    token_mint: &[u8],
) -> Result<bool, ProgramError> {
    let mut cursor = 0;
    while cursor < actions_data.len() {
        if cursor + Action::LEN > actions_data.len() {
            break;
        }

        let action =
            unsafe { Action::load_unchecked(&actions_data[cursor..cursor + Action::LEN])? };
        let permission = action.permission()?;
        let action_start = cursor + Action::LEN;
        let boundary = action.boundary() as usize;

        if (permission == Permission::TokenDestinationLimit
            || permission == Permission::TokenRecurringDestinationLimit)
            && boundary >= action_start + 32
            && actions_data.len() >= action_start + 32
            && token_mint == &actions_data[action_start..action_start + 32]
        {
            return Ok(true);
        }

        cursor = boundary;
    }

    Ok(false)
}

/// Charges the debit against the role's stake one-shot limit, if present.
/// Returns whether an action was found and charged.
#[inline]
fn charge_general_stake_limit(actions: &mut [u8], amount: u64) -> Result<bool, ProgramError> {
    match RoleMut::get_action_mut::<StakeLimit>(actions, &[])? {
        Some(action) => {
            action.run(amount)?;
            Ok(true)
        },
        None => Ok(false),
    }
}

/// Charges the debit against the role's stake recurring limit, if present.
/// Returns whether an action was found and charged.
#[inline]
fn charge_general_stake_recurring_limit(
    actions: &mut [u8],
    amount: u64,
    slot: u64,
) -> Result<bool, ProgramError> {
    match RoleMut::get_action_mut::<StakeRecurringLimit>(actions, &[])? {
        Some(action) => {
            action.run(amount, slot)?;
            Ok(true)
        },
        None => Ok(false),
    }
}

/// Only closing an account releases its refundable rent. While it is open,
/// every observed lamport decrease is independent of its token balance.
pub(super) fn token_2022_sol_debit(before: u64, after: u64, rent: u64) -> u64 {
    if after == 0 {
        before.saturating_sub(rent)
    } else {
        before.saturating_sub(after)
    }
}

pub(super) fn consume_sol_destination_limit(
    actions: &mut [u8],
    destination: &Pubkey,
    amount: u64,
    slot: u64,
) -> ProgramResult {
    let mut matched = false;
    if let Some(limit) =
        RoleMut::get_action_mut::<SolRecurringDestinationLimit>(actions, destination)?
    {
        limit.run(amount, slot)?;
        matched = true;
    }
    if let Some(limit) = RoleMut::get_action_mut::<SolDestinationLimit>(actions, destination)? {
        limit.run(amount)?;
        matched = true;
    }
    if !matched {
        return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
    }
    Ok(())
}

pub(super) fn consume_general_sol_limit(
    actions: &mut [u8],
    spent: u64,
    slot: u64,
    has_destination_limit: bool,
) -> ProgramResult {
    let mut general_limit_applied = false;
    if let Some(action) = RoleMut::get_action_mut::<SolLimit>(actions, &[])? {
        action.run(spent)?;
        general_limit_applied = true;
    }
    if let Some(action) = RoleMut::get_action_mut::<SolRecurringLimit>(actions, &[])? {
        action.run(spent, slot)?;
        general_limit_applied = true;
    }

    if !general_limit_applied && !has_destination_limit {
        return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
    }

    Ok(())
}

#[inline(always)]
fn consume_general_token_limit(
    actions: &mut [u8],
    mint: &[u8],
    spent: u64,
    slot: u64,
    has_destination_limit: bool,
) -> ProgramResult {
    let mut general_limit_applied = false;
    if let Some(action) = RoleMut::get_action_mut::<TokenLimit>(actions, mint)? {
        action.run(spent)?;
        general_limit_applied = true;
    }
    if let Some(action) = RoleMut::get_action_mut::<TokenRecurringLimit>(actions, mint)? {
        action.run(spent, slot)?;
        general_limit_applied = true;
    }

    if !general_limit_applied && !has_destination_limit {
        return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
    }

    Ok(())
}

// Division selects the u64 word; remainder selects the account's bit within it.
// A set bit means this account requires destination-limit enforcement.
// Preflight bounds account indexes by MAX_ACCOUNTS before these lookups.
#[inline(always)]
fn account_has_destination_limit(
    destination_limits: &[u64; DESTINATION_LIMIT_WORD_COUNT],
    account_index: usize,
) -> bool {
    let word_index = account_index / DESTINATION_LIMIT_BITS_PER_WORD;
    let bit_mask = 1u64 << (account_index % DESTINATION_LIMIT_BITS_PER_WORD);
    destination_limits[word_index] & bit_mask != 0
}

// Destination accounting is independent of observed debits, including self-transfers.
// Finish these config mutations before taking the protected-account snapshots.
#[inline(always)]
fn preflight_destination_limits(
    actions: &mut [u8],
    slot: u64,
    instruction_payload: &[u8],
    all_accounts: &[AccountInfo],
    signer: &Pubkey,
    classifiers: &[AccountClassification],
) -> Result<[u64; DESTINATION_LIMIT_WORD_COUNT], ProgramError> {
    if classifiers.len() > MAX_ACCOUNTS || classifiers.len() > all_accounts.len() {
        return Err(SwigError::InvalidAccountsLength.into());
    }
    let mut destination_limits = [0u64; DESTINATION_LIMIT_WORD_COUNT];
    for (index, classifier) in classifiers.iter().enumerate() {
        match classifier {
            AccountClassification::ThisSwigV2 { .. } => {
                if has_sol_destination_limits(actions)? {
                    // Mark wallet SOL for destination checks after each CPI.
                    // Division selects the word; remainder selects the bit.
                    // Shifting 1 creates its mask; OR sets the bit while preserving
                    // every other account's flag.
                    destination_limits[index / DESTINATION_LIMIT_BITS_PER_WORD] |=
                        1u64 << (index % DESTINATION_LIMIT_BITS_PER_WORD);
                    process_sol_transfers(
                        instruction_payload,
                        signer,
                        all_accounts,
                        signer,
                        |destination_pubkey, amount| {
                            consume_sol_destination_limit(actions, destination_pubkey, amount, slot)
                        },
                    )?;
                }
            },
            AccountClassification::SwigTokenAccount { mint, .. } => {
                if has_token_destination_limits(actions, mint)? {
                    // Mark this token account for destination checks after each CPI.
                    // Division selects the word; remainder selects the bit.
                    // Shifting 1 creates its mask; OR sets the bit while preserving
                    // every other account's flag.
                    destination_limits[index / DESTINATION_LIMIT_BITS_PER_WORD] |=
                        1u64 << (index % DESTINATION_LIMIT_BITS_PER_WORD);
                    process_token_destinations(
                        instruction_payload,
                        all_accounts[index].key(),
                        all_accounts,
                        signer,
                        |destination, amount| {
                            let mut combined_key = [0u8; 64];
                            combined_key[..32].copy_from_slice(mint);
                            combined_key[32..].copy_from_slice(destination.as_ref());
                            let mut matched = false;

                            if let Some(action) = RoleMut::get_action_mut::<
                                TokenRecurringDestinationLimit,
                            >(
                                actions, &combined_key
                            )? {
                                action.run(amount, slot)?;
                                matched = true;
                            }

                            if let Some(action) = RoleMut::get_action_mut::<TokenDestinationLimit>(
                                actions,
                                &combined_key,
                            )? {
                                action.run(amount)?;
                                matched = true;
                            }

                            if matched {
                                Ok(())
                            } else {
                                Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into())
                            }
                        },
                    )?;
                }
            },
            _ => {},
        }
    }
    Ok(destination_limits)
}

// A transfer elsewhere in the batch cannot explain this CPI's debit. Self-transfers
// consume destination quota but cannot explain any balance loss.
#[inline(always)]
fn require_destination_debit(
    transfer: Option<(&Pubkey, u64)>,
    source: &Pubkey,
    debit: u64,
) -> ProgramResult {
    if debit == 0 {
        return Ok(());
    }
    match transfer {
        Some((destination, amount)) if destination != source && amount == debit => Ok(()),
        _ => Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into()),
    }
}

/// Processes SOL transfer destinations and amounts from instruction payload
/// using a callback. This zero-copy approach avoids allocations by calling the
/// provided function for each transfer.
///
/// # Arguments
/// * `instruction_payload` - The raw instruction payload bytes
/// * `source_account` - The source account (Swig wallet) to look for
/// * `all_accounts` - All accounts in the transaction
/// * `signer` - The signer pubkey for the transaction
/// * `callback` - Function called for each SOL transfer found
///
/// # Returns
/// * `Result<(), ProgramError>` - Success or error status
fn process_sol_transfers<F>(
    instruction_payload: &[u8],
    source_account: &Pubkey,
    all_accounts: &[AccountInfo],
    signer: &Pubkey,
    mut callback: F,
) -> Result<(), ProgramError>
where
    F: FnMut(&Pubkey, u64) -> Result<(), ProgramError>,
{
    let source_account_bytes = source_account.as_ref();
    let restricted_keys: &[&Pubkey] = &[];
    let mut instruction_iter =
        InstructionIterator::new(all_accounts, instruction_payload, signer, restricted_keys)?;

    while let Some(instruction) = instruction_iter.next_inspection() {
        let instruction = instruction?;

        if *instruction.program_id != crate::SYSTEM_PROGRAM_ID {
            continue;
        }

        if instruction.data.len() < SYSTEM_TRANSFER_DATA_LEN {
            continue;
        }

        let discriminator = u32::from_le_bytes([
            instruction.data[0],
            instruction.data[1],
            instruction.data[2],
            instruction.data[3],
        ]);

        if discriminator != SYSTEM_TRANSFER_DISCRIMINATOR {
            continue;
        }

        if instruction.indexes.len() < 2 {
            continue;
        }

        if all_accounts[instruction.indexes[0] as usize].key() != source_account_bytes {
            continue;
        }

        let destination_pubkey = all_accounts[instruction.indexes[1] as usize].key();
        let amount = u64::from_le_bytes([
            instruction.data[4],
            instruction.data[5],
            instruction.data[6],
            instruction.data[7],
            instruction.data[8],
            instruction.data[9],
            instruction.data[10],
            instruction.data[11],
        ]);

        callback(destination_pubkey, amount)?;
    }

    Ok(())
}

fn sol_transfer<'a>(
    instruction: &'a InstructionHolder,
    source: &Pubkey,
) -> Option<(&'a Pubkey, u64)> {
    if *instruction.program_id != SYSTEM_PROGRAM_ID
        || instruction.data.len() < SYSTEM_TRANSFER_DATA_LEN
        || instruction.accounts.len() < 2
        || instruction.accounts[0].pubkey != source
        || instruction.data[..4] != SYSTEM_TRANSFER_DISCRIMINATOR.to_le_bytes()
    {
        return None;
    }
    let amount = u64::from_le_bytes(instruction.data[4..12].try_into().ok()?);
    Some((instruction.accounts[1].pubkey, amount))
}

/// Processes token destination accounts from instruction payload using a
/// callback. This zero-copy approach avoids allocations by calling the provided
/// function for each destination.
///
/// # Arguments
/// * `instruction_payload` - The raw instruction payload bytes
/// * `source_account` - The source token account to look for
/// * `all_accounts` - All accounts in the transaction
/// * `signer` - The signer pubkey for the transaction
/// * `callback` - Function called for each token destination found
///
/// # Returns
/// * `Result<(), ProgramError>` - Success or error status
fn process_token_destinations<F>(
    instruction_payload: &[u8],
    source_account: &Pubkey,
    all_accounts: &[AccountInfo],
    signer: &Pubkey,
    mut callback: F,
) -> Result<(), ProgramError>
where
    F: FnMut(&Pubkey, u64) -> Result<(), ProgramError>,
{
    let source_account_bytes = source_account.as_ref();
    let restricted_keys: &[&Pubkey] = &[];
    let mut instruction_iter =
        InstructionIterator::new(all_accounts, instruction_payload, signer, restricted_keys)?;

    while let Some(instruction) = instruction_iter.next_inspection() {
        let instruction = instruction?;

        let Some((destination_index, amount)) =
            token_transfer_amount(instruction.program_id, instruction.data)
        else {
            continue;
        };
        if instruction.indexes.len() <= destination_index
            || all_accounts[instruction.indexes[0] as usize].key() != source_account_bytes
        {
            continue;
        }
        let destination_pubkey =
            all_accounts[instruction.indexes[destination_index] as usize].key();
        callback(destination_pubkey, amount)?;
    }

    Ok(())
}

/// Returns the destination meta index and gross source debit.
fn token_transfer_amount(program_id: &Pubkey, data: &[u8]) -> Option<(usize, u64)> {
    if program_id != &SPL_TOKEN_ID && program_id != &SPL_TOKEN_2022_ID {
        return None;
    }
    let (destination, offset) = match data {
        [TOKEN_TRANSFER_DISCRIMINATOR, ..] if data.len() >= TOKEN_TRANSFER_DATA_LEN => (1, 1),
        [TOKEN_TRANSFER_CHECKED_DISCRIMINATOR, ..]
            if data.len() >= TOKEN_TRANSFER_CHECKED_DATA_LEN =>
        {
            (2, 1)
        },
        // TransferFeeExtension / TransferCheckedWithFee: amount, decimals, fee.
        [26, 1, ..] if program_id == &SPL_TOKEN_2022_ID && data.len() >= 19 => (2, 2),
        _ => return None,
    };
    let amount = u64::from_le_bytes(data.get(offset..offset + 8)?.try_into().ok()?);
    Some((destination, amount))
}

#[inline(always)]
fn token_transfer<'a>(
    instruction: &'a InstructionHolder,
    source: &Pubkey,
) -> Option<(&'a Pubkey, u64)> {
    let (destination_index, amount) =
        token_transfer_amount(instruction.program_id, instruction.data)?;
    if instruction.accounts.len() <= destination_index || instruction.accounts[0].pubkey != source {
        return None;
    }
    Some((instruction.accounts[destination_index].pubkey, amount))
}

#[cfg(test)]
mod destination_transfer_tests {
    include!("../../tests/unit/sign_v2_destination_transfers.rs");
}

#[cfg(test)]
mod wsol_rent_tests {
    include!("../../tests/unit/sign_v2_token_debits.rs");

    use super::*;

    fn native_data() -> [u8; TOKEN_ACCOUNT_BASE_DATA_LEN] {
        let mut data = [0; TOKEN_ACCOUNT_BASE_DATA_LEN];
        data[TOKEN_MINT_RANGE].copy_from_slice(&WSOL_MINT);
        data[TOKEN_STATE_INDEX] = TOKEN_ACCOUNT_INITIALIZED_STATE;
        data[109..113].copy_from_slice(&[1, 0, 0, 0]);
        data[TOKEN_NATIVE_RESERVE_RANGE].copy_from_slice(&2_039_280u64.to_le_bytes());
        data
    }

    #[test]
    fn reserve_refresh_must_be_unchanged_or_current() {
        for (before, after, required) in [
            (2_039_280, 2_039_280, 1_855_569),
            (2_039_280, 1_855_569, 1_855_569),
            (1_855_569, 2_039_280, 2_039_280),
        ] {
            validate_wsol_reserve_change(before, after, required).unwrap();
        }
        for after in [0, 1_855_568, 1_855_570, u64::MAX] {
            assert_eq!(
                validate_wsol_reserve_change(2_039_280, after, 1_855_569),
                Err(SwigError::AccountDataModifiedUnexpectedly.into()),
            );
        }
    }

    #[test]
    fn native_identity_requires_exact_layout_owner_mint_state_and_option_tag() {
        let data = native_data();
        assert_eq!(read_wsol_reserve(&SPL_TOKEN_ID, &data).unwrap(), 2_039_280);
        for owner in [SYSTEM_PROGRAM_ID, SPL_TOKEN_2022_ID] {
            assert!(read_wsol_reserve(&owner, &data).is_err());
        }
        assert!(read_wsol_reserve(&SPL_TOKEN_ID, &data[..164]).is_err());
        let mut extended = data.to_vec();
        extended.push(0);
        assert!(read_wsol_reserve(&SPL_TOKEN_ID, &extended).is_err());
        for (offset, value) in [
            (0, 255),
            (108, 0),
            (108, 2),
            (109, 0),
            (109, 2),
            (110, 1),
            (111, 1),
            (112, 1),
        ] {
            let mut invalid = data;
            invalid[offset] = value;
            assert_eq!(
                read_wsol_reserve(&SPL_TOKEN_ID, &invalid),
                Err(SwigError::AccountDataModifiedUnexpectedly.into())
            );
        }
    }

    #[test]
    fn accounted_native_balance_is_backed_and_reserve_neutral() {
        let lamports = 1_002_039_280;
        let before = wsol_accounted_balance(1_000_000_000, 2_039_280, lamports).unwrap();
        let after = wsol_accounted_balance(1_000_183_711, 1_855_569, lamports).unwrap();
        assert_eq!(before, after);
        // Additional SOL can be present before SyncNative accounts for it.
        assert_eq!(wsol_accounted_balance(10, 20, 40).unwrap(), 40);
        assert!(wsol_accounted_balance(10, 20, 29).is_err());
        assert!(wsol_accounted_balance(u64::MAX, 1, u64::MAX).is_err());
    }
}

#[cfg(test)]
mod token_2022_sol_tests {
    include!("../../tests/unit/sign_v2_token_2022_surplus.rs");
}
