use pinocchio::{
    account_info::AccountInfo, program_error::ProgramError, sysvars::instructions::INSTRUCTIONS_ID,
};
use swig_state::{
    action::{Action, Permission},
    Transmutable,
};

use crate::error::SwigError;

pub fn has_oracle_limit(actions_data: &[u8]) -> Result<bool, ProgramError> {
    let mut cursor = 0;
    while cursor < actions_data.len() {
        if cursor + Action::LEN > actions_data.len() {
            break;
        }

        let action =
            unsafe { Action::load_unchecked(&actions_data[cursor..cursor + Action::LEN])? };

        let permission = action.permission()?;
        if permission == Permission::OracleLimit {
            return Ok(true);
        }

        cursor = action.boundary() as usize;
    }

    Ok(false)
}

pub fn check_tail(all_accounts: &[AccountInfo]) -> Result<(), ProgramError> {
    let [.., instructions, _, _] = all_accounts else {
        return Err(SwigError::MissingOracleLimitAccounts.into());
    };
    if instructions.key() != &INSTRUCTIONS_ID {
        return Err(SwigError::MissingOracleLimitAccounts.into());
    }

    Ok(())
}
