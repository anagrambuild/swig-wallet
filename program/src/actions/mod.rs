//! Action processing module for the Swig wallet program.
//!
//! This module contains the implementation of all instruction processing logic
//! for the Swig wallet program. Each action corresponds to a specific
//! instruction type and handles the validation and execution of that
//! instruction's business logic.

pub mod add_authority_v1;
pub mod add_authorization_lock_v1;
pub mod close_sub_account_v1;
pub mod close_sub_account_v2;
pub mod close_swig_v1;
pub mod close_token_account_v1;
pub mod create_reserved_v1;
pub mod create_session_v1;
pub mod create_sub_account_v1;
pub mod create_sub_account_v2;
pub mod create_v1;
pub mod migrate_to_wallet_address_v1;
pub mod remove_authority_v1;
pub mod remove_authorization_lock_v1;
pub mod replace_authority_v1;
pub mod set_rent_claimer_v1;
pub mod sign_v2;
pub(crate) mod sub_account_lifecycle;
pub mod sub_account_sign_v1;
pub mod sub_account_sign_v2;
pub mod toggle_sub_account_v1;
pub mod toggle_sub_account_v2;
pub mod transfer_assets_v1;
pub mod update_authority_v1;
pub mod withdraw_from_sub_account_v1;
pub mod withdraw_from_sub_account_v2;

use num_enum::FromPrimitive;
use pinocchio::{account_info::AccountInfo, msg, program_error::ProgramError, ProgramResult};
use swig_assertions::{
    check_self_owned, check_stack_height, check_top_level_or_signers, find_self_pda,
};
use swig_state::{
    swig::{swig_account_seeds, Swig},
    Discriminator, Transmutable,
};

use self::{
    add_authority_v1::*, add_authorization_lock_v1::*, close_sub_account_v1::*,
    close_sub_account_v2::*, close_swig_v1::*, close_token_account_v1::*, create_session_v1::*,
    create_sub_account_v1::*, create_sub_account_v2::*, create_v1::*,
    migrate_to_wallet_address_v1::*, remove_authority_v1::*, remove_authorization_lock_v1::*,
    replace_authority_v1::*, set_rent_claimer_v1::*, sign_v2::*, sub_account_sign_v1::*,
    sub_account_sign_v2::*, toggle_sub_account_v1::*, toggle_sub_account_v2::*,
    transfer_assets_v1::*, update_authority_v1::*, withdraw_from_sub_account_v1::*,
    withdraw_from_sub_account_v2::*,
};
use crate::{
    error::SwigError,
    instruction::{
        accounts::{
            AddAuthorityV1Accounts, AddAuthorizationLockV1Accounts, CloseSubAccountV1Accounts,
            CloseSubAccountV2Accounts, CloseSwigV1Accounts, CloseTokenAccountV1Accounts,
            CreateReservedV1Accounts, CreateSessionV1Accounts, CreateSubAccountV1Accounts,
            CreateSubAccountV2Accounts, CreateV1Accounts, MigrateToWalletAddressV1Accounts,
            RemoveAuthorityV1Accounts, RemoveAuthorizationLockV1Accounts,
            ReplaceAuthorityV1Accounts, SetRentClaimerV1Accounts, SignV2Accounts,
            SubAccountSignV1Accounts, SubAccountSignV2Accounts, ToggleSubAccountV1Accounts,
            ToggleSubAccountV2Accounts, TransferAssetsV1Accounts, UpdateAuthorityV1Accounts,
            WithdrawFromSubAccountV1Accounts, WithdrawFromSubAccountV2Accounts,
        },
        SwigInstruction,
    },
    AccountClassification,
};

// TODO: Remove once authorized CPI signers have migrated their apps.
const AUTHORIZED_CPI_SIGNERS: [[u8; 32]; 3] = [
    pinocchio_pubkey::pubkey!("X4o2kSLzqEQjnAzhq3L3BW92aawMV2n2F37EXd2GMpy"),
    pinocchio_pubkey::pubkey!("HSrst4iSVPLuKtV8qzmFDLkHTNhKPf5rjg5D8tL6KVCX"),
    pinocchio_pubkey::pubkey!("DeXterR2kQm8AvRHnNPatWkE46TfAcMeBDjb6FySoAb8"),
];

/// Main entry point for processing Swig wallet instructions.
///
/// This function dispatches the instruction to the appropriate handler based
/// on its discriminator. It validates the instruction data format and ensures
/// all required accounts are present.
///
/// # Arguments
/// * `accounts` - List of accounts involved in the instruction
/// * `account_classification` - Classification of each account's type and role
/// * `data` - Raw instruction data
///
/// # Returns
/// * `ProgramResult` - Success or error status
#[inline(always)]
pub fn process_action(
    accounts: &[AccountInfo],
    account_classification: &mut [AccountClassification],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let discriminator = unsafe { *(data.get_unchecked(..2).as_ptr() as *const u16) };
    let ix = SwigInstruction::from_primitive(discriminator);
    // Sign instructions stay CPI-blocked. Everything else requires an authorized
    // signer for inbound CPI until those apps migrate.
    if matches!(
        ix,
        SwigInstruction::SignV2
            | SwigInstruction::SubAccountSignV1
            | SwigInstruction::SubAccountSignV2
    ) {
        check_stack_height(1, SwigError::Cpi)?;
    } else {
        check_top_level_or_signers(accounts, &AUTHORIZED_CPI_SIGNERS, SwigError::Cpi)?;
    }
    // V1 sub-account PDAs use ["sub-account", swig.id, role_id], so only
    // canonical ["swig", swig.id] configs may access them. Alternate and
    // reserved configs are intentionally rejected: configs with the same
    // stored ID would otherwise share V1 child addresses.
    // Reserved wallets must use V2 sub-accounts, whose PDAs bind to the actual
    // config address. All sub-account paths consume config account 0.
    let requires_canonical_config = matches!(
        ix,
        SwigInstruction::CreateSubAccountV1
            | SwigInstruction::WithdrawFromSubAccountV1
            | SwigInstruction::SubAccountSignV1
            | SwigInstruction::ToggleSubAccountV1
            | SwigInstruction::CloseSubAccountV1
    );
    if requires_canonical_config
        || matches!(
            ix,
            SwigInstruction::CreateSubAccountV2
                | SwigInstruction::WithdrawFromSubAccountV2
                | SwigInstruction::SubAccountSignV2
                | SwigInstruction::ToggleSubAccountV2
                | SwigInstruction::CloseSubAccountV2
        )
    {
        let account = accounts.first().ok_or(SwigError::InvalidAccountsLength)?;
        check_self_owned(account, SwigError::OwnerMismatchSwigAccount)?;
        let data = account.try_borrow_data()?;
        if data.len() < Swig::LEN || data[0] != Discriminator::SwigConfigAccount as u8 {
            return Err(SwigError::InvalidSwigAccountDiscriminator.into());
        }
        if requires_canonical_config {
            let swig = unsafe { Swig::load_unchecked(&data[..Swig::LEN])? };
            let bump = find_self_pda(
                &swig_account_seeds(&swig.id),
                account.key(),
                SwigError::InvalidSeedSwigAccount,
            )?;
            if swig.bump != bump {
                return Err(SwigError::InvalidSeedSwigAccount.into());
            }
        }
    }
    match ix {
        SwigInstruction::CreateV1 => process_create_v1(accounts, data),
        SwigInstruction::CreateReservedV1 => create_reserved_v1::create_reserved_v1(
            CreateReservedV1Accounts::context(accounts)?,
            data,
        ),
        SwigInstruction::DeprecatedSignV1 => {
            msg!(
                "DEPRECATED. Use SignV2 instead. https://build.onswig.com/examples/v2_features \
                 for more details"
            );
            Err(ProgramError::InvalidInstructionData)
        },
        SwigInstruction::SignV2 => process_sign_v2(accounts, account_classification, data),
        SwigInstruction::AddAuthorityV1 => process_add_authority_v1(accounts, data),
        SwigInstruction::RemoveAuthorityV1 => process_remove_authority_v1(accounts, data),
        SwigInstruction::UpdateAuthorityV1 => process_update_authority_v1(accounts, data),
        SwigInstruction::CreateSessionV1 => process_create_session_v1(accounts, data),
        SwigInstruction::CreateSubAccountV1 => process_create_sub_account_v1(accounts, data),
        SwigInstruction::WithdrawFromSubAccountV1 => {
            process_withdraw_from_sub_account_v1(accounts, account_classification, data)
        },
        SwigInstruction::SubAccountSignV1 => {
            process_sub_account_sign_v1(accounts, account_classification, data)
        },
        SwigInstruction::ToggleSubAccountV1 => process_toggle_sub_account_v1(accounts, data),
        SwigInstruction::CreateSubAccountV2 => process_create_sub_account_v2(accounts, data),
        SwigInstruction::ToggleSubAccountV2 => process_toggle_sub_account_v2(accounts, data),
        SwigInstruction::SubAccountSignV2 => {
            process_sub_account_sign_v2(accounts, account_classification, data)
        },
        SwigInstruction::WithdrawFromSubAccountV2 => {
            process_withdraw_from_sub_account_v2(accounts, account_classification, data)
        },
        SwigInstruction::MigrateToWalletAddressV1 => {
            process_migrate_to_wallet_address_v1(accounts, data)
        },
        SwigInstruction::TransferAssetsV1 => {
            process_transfer_assets_v1(accounts, account_classification, data)
        },
        SwigInstruction::CloseTokenAccountV1 => process_close_token_account_v1(accounts, data),
        SwigInstruction::CloseSubAccountV1 => process_close_sub_account_v1(accounts, data),
        SwigInstruction::CloseSubAccountV2 => process_close_sub_account_v2(accounts, data),
        SwigInstruction::CloseSwigV1 => process_close_swig_v1(accounts, data),
        SwigInstruction::ReplaceAuthorityV1 => process_replace_authority_v1(accounts, data),
        SwigInstruction::SetRentClaimerV1 | SwigInstruction::ValidateRentClaimerV1 => {
            process_set_rent_claimer_v1(accounts, data)
        },
        SwigInstruction::AddAuthorizationLockV1 => {
            process_add_authorization_lock_v1(accounts, data)
        },
        SwigInstruction::RemoveAuthorizationLockV1 => {
            process_remove_authorization_lock_v1(accounts, data)
        },
    }
}

/// Processes a CreateV1 instruction.
///
/// Creates a new Swig wallet account with initial settings.
fn process_create_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CreateV1Accounts::context(accounts)?;
    create_v1(account_ctx, data)
}

/// Processes a SubAccountSignV1 instruction.
///
/// Signs and executes a transaction from a sub-account.
fn process_sub_account_sign_v1(
    accounts: &[AccountInfo],
    account_classification: &[AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = SubAccountSignV1Accounts::context(accounts)?;
    sub_account_sign_v1(account_ctx, accounts, data, account_classification)
}

/// Processes a SignV2 instruction.
///
/// Signs and executes a transaction using the wallet's authority.
fn process_sign_v2(
    accounts: &[AccountInfo],
    account_classification: &mut [AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = SignV2Accounts::context(accounts)?;
    // Keep integrity-hash scratch separate from sign_v2's isolation guard.
    let mut account_snapshots = [core::mem::MaybeUninit::uninit(); MAX_ACCOUNT_SNAPSHOTS];
    sign_v2(
        account_ctx,
        accounts,
        data,
        account_classification,
        &mut account_snapshots,
    )
}

/// Processes an AddAuthorityV1 instruction.
///
/// Adds a new authority to the wallet with specified permissions.
fn process_add_authority_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = AddAuthorityV1Accounts::context(accounts)?;
    add_authority_v1(account_ctx, data, accounts)
}

/// Processes a RemoveAuthorityV1 instruction.
///
/// Removes an existing authority from the wallet.
fn process_remove_authority_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = RemoveAuthorityV1Accounts::context(accounts)?;
    remove_authority_v1(account_ctx, data, accounts)
}

/// Processes an UpdateAuthorityV1 instruction.
///
/// Updates an existing authority in the wallet with new permissions.
fn process_update_authority_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = UpdateAuthorityV1Accounts::context(accounts)?;
    update_authority_v1(account_ctx, data, accounts)
}

#[inline(never)]
fn process_replace_authority_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = ReplaceAuthorityV1Accounts::context(accounts)?;
    replace_authority_v1(account_ctx, data, accounts)
}

/// Processes a CreateSessionV1 instruction.
///
/// Creates a new temporary session for an authority.
fn process_create_session_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CreateSessionV1Accounts::context(accounts)?;
    create_session_v1(account_ctx, data, accounts)
}

/// Processes a CreateSubAccountV1 instruction.
///
/// Creates a new sub-account under the wallet.
fn process_create_sub_account_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CreateSubAccountV1Accounts::context(accounts)?;
    create_sub_account_v1(account_ctx, data, accounts)
}

/// Processes a CloseSubAccountV1 instruction.
///
/// Closes a disabled V1 sub-account and updates the parent's active-child
/// count.
fn process_close_sub_account_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CloseSubAccountV1Accounts::context(accounts)?;
    close_sub_account_v1(account_ctx, data, accounts)
}

/// Processes a WithdrawFromSubAccountV1 instruction.
///
/// Withdraws funds from a sub-account to the main wallet.
fn process_withdraw_from_sub_account_v1(
    accounts: &[AccountInfo],
    account_classification: &[AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = WithdrawFromSubAccountV1Accounts::context(accounts)?;
    withdraw_from_sub_account_v1(account_ctx, accounts, data, account_classification)
}

/// Processes a ToggleSubAccountV1 instruction.
///
/// Enables or disables a sub-account.
fn process_toggle_sub_account_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = ToggleSubAccountV1Accounts::context(accounts)?;
    toggle_sub_account_v1(account_ctx, data, accounts)
}

/// Processes a CreateSubAccountV2 instruction.
///
/// Creates a new counter-identified V2 sub-account.
fn process_create_sub_account_v2(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CreateSubAccountV2Accounts::context(accounts)?;
    create_sub_account_v2(account_ctx, data, accounts)
}

/// Processes a ToggleSubAccountV2 instruction.
///
/// Flips the enabled kill-switch on a V2 sub-account.
fn process_toggle_sub_account_v2(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = ToggleSubAccountV2Accounts::context(accounts)?;
    toggle_sub_account_v2(account_ctx, data, accounts)
}

/// Processes a SubAccountSignV2 instruction.
///
/// Signs and executes a transaction as a V2 sub-account asset account.
fn process_sub_account_sign_v2(
    accounts: &[AccountInfo],
    account_classification: &[AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = SubAccountSignV2Accounts::context(accounts)?;
    sub_account_sign_v2(account_ctx, accounts, data, account_classification)
}

/// Processes a WithdrawFromSubAccountV2 instruction.
///
/// Withdraws assets from a V2 sub-account to the swig wallet address.
fn process_withdraw_from_sub_account_v2(
    accounts: &[AccountInfo],
    account_classification: &[AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = WithdrawFromSubAccountV2Accounts::context(accounts)?;
    withdraw_from_sub_account_v2(account_ctx, accounts, data, account_classification)
}

/// Processes a MigrateToWalletAddressV1 instruction.
///
/// Migrates a Swig account to support wallet address feature.
fn process_migrate_to_wallet_address_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = MigrateToWalletAddressV1Accounts::context(accounts)?;
    migrate_to_wallet_address_v1(account_ctx, data, accounts)
}

/// Processes a TransferAssetsV1 instruction.
///
/// Transfers all assets from swig account to swig wallet address.
fn process_transfer_assets_v1(
    accounts: &[AccountInfo],
    account_classification: &[AccountClassification],
    data: &[u8],
) -> ProgramResult {
    let account_ctx = TransferAssetsV1Accounts::context(accounts)?;
    transfer_assets_v1(account_ctx, accounts, data, account_classification)
}

/// Processes a CloseTokenAccountV1 instruction.
///
/// Closes a single token account owned by the swig wallet.
fn process_close_token_account_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CloseTokenAccountV1Accounts::context(accounts)?;
    close_token_account_v1(account_ctx, accounts, data)
}

/// Processes a CloseSwigV1 instruction.
///
/// Closes the swig account and returns all lamports to destination.
fn process_close_swig_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CloseSwigV1Accounts::context(accounts)?;
    close_swig_v1(account_ctx, accounts, data)
}

/// Processes a CloseSubAccountV2 instruction.
fn process_close_sub_account_v2(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = CloseSubAccountV2Accounts::context(accounts)?;
    close_sub_account_v2(account_ctx, data, accounts)
}

/// Processes a SetRentClaimerV1 instruction.
fn process_set_rent_claimer_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = SetRentClaimerV1Accounts::context(accounts)?;
    set_rent_claimer_v1(account_ctx, data, accounts)
}

/// Processes an AddAuthorizationLockV1 instruction.
#[inline(never)]
fn process_add_authorization_lock_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = AddAuthorizationLockV1Accounts::context(accounts)?;
    add_authorization_lock_v1(account_ctx, data, accounts)
}

/// Processes a RemoveAuthorizationLockV1 instruction.
#[inline(never)]
fn process_remove_authorization_lock_v1(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let account_ctx = RemoveAuthorizationLockV1Accounts::context(accounts)?;
    remove_authorization_lock_v1(account_ctx, data, accounts)
}
