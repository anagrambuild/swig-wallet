use pinocchio::{
    account_info::AccountInfo,
    program_error::ProgramError,
    sysvars::{
        clock::Clock,
        instructions::{Instructions, INSTRUCTIONS_ID},
        Sysvar,
    },
};
use swig_state::{
    action::{
        oracle_limit::OracleLimit, oracle_recurring_limit::OracleRecurringLimit, Action, Permission,
    },
    oracle_quote::{quote_entries, signed_message, usd_micros, ED25519_PROGRAM_ID},
    role::RoleMut,
    SwigAuthenticateError, Transmutable,
};

use crate::{
    developer_account::{validate_developer_account, DeveloperTier},
    error::SwigError,
};

pub fn has_oracle_limit(actions_data: &[u8]) -> Result<bool, ProgramError> {
    let mut cursor = 0;
    while cursor < actions_data.len() {
        if cursor + Action::LEN > actions_data.len() {
            break;
        }

        let action =
            unsafe { Action::load_unchecked(&actions_data[cursor..cursor + Action::LEN])? };

        let permission = action.permission()?;
        if permission == Permission::OracleLimit || permission == Permission::OracleRecurringLimit {
            return Ok(true);
        }

        cursor = action.boundary() as usize;
    }

    Ok(false)
}

pub fn load_quote(all_accounts: &[AccountInfo], slot: u64) -> Result<&[u8], ProgramError> {
    let [.., instructions, developer_account, developer_signer] = all_accounts else {
        return Err(SwigError::MissingOracleLimitAccounts.into());
    };
    if instructions.key() != &INSTRUCTIONS_ID {
        return Err(SwigError::MissingOracleLimitAccounts.into());
    }
    validate_developer_account(
        developer_account,
        developer_signer,
        DeveloperTier::Pro,
        Clock::get()?.unix_timestamp,
    )?;

    let sysvar_data = unsafe { instructions.borrow_data_unchecked() };
    let ixs = unsafe { Instructions::new_unchecked(sysvar_data) };
    let mut index = ixs.load_current_index() as usize;
    while index > 0 {
        index -= 1;
        let instruction = ixs.load_instruction_at(index)?;
        if instruction.get_program_id() == &ED25519_PROGRAM_ID {
            let data = instruction.get_instruction_data();
            // The bytes live in the sysvar account, not in `instruction`.
            let data = unsafe { core::slice::from_raw_parts(data.as_ptr(), data.len()) };
            return quote_entries(signed_message(data)?, slot);
        }
    }

    Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMissing.into())
}

pub fn charge(
    actions: &mut [u8],
    entries: &[u8],
    mint: &[u8],
    spent: u64,
    slot: u64,
) -> Result<(), ProgramError> {
    let usd_micros = usd_micros(entries, mint, spent)?;
    if let Some(action) = RoleMut::get_action_mut::<OracleLimit>(actions, &[])? {
        action.run(usd_micros)?;
    }
    if let Some(action) = RoleMut::get_action_mut::<OracleRecurringLimit>(actions, &[])? {
        action.run(usd_micros, slot)?;
    }

    Ok(())
}
