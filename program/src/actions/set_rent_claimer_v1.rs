use no_padding::NoPadding;
use pinocchio::{
    account_info::AccountInfo,
    program_error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::Transfer;
use swig_assertions::{check_bytes_match, check_self_owned};
use swig_state::{
    action::{
        all::All,
        close_swig_authority::CloseSwigAuthority,
        sub_account::{SubAccount, CLOSED_SUB_ACCOUNT},
        Action, Permission,
    },
    swig::{
        sub_account_v2_asset_seeds, sub_account_v2_state_seeds, swig_wallet_address_seeds, Swig,
    },
    tail::{
        rent_claimer,
        rent_claimer_validation::{self, RentClaimerValidation, CHILDREN_PER_BATCH},
    },
    Discriminator, IntoBytes, SwigAuthenticateError, Transmutable,
};

use crate::{
    error::SwigError,
    instruction::{
        accounts::{Context, SetRentClaimerV1Accounts},
        SwigInstruction,
    },
};

#[repr(C, align(8))]
#[derive(Debug, NoPadding)]
pub struct SetRentClaimerV1Args {
    pub discriminator: SwigInstruction,
    pub _padding: [u8; 2],
    pub role_id: u32,
    pub rent_claimer: [u8; 32],
}

impl SetRentClaimerV1Args {
    pub fn new(role_id: u32, rent_claimer: [u8; 32]) -> Self {
        Self {
            discriminator: SwigInstruction::SetRentClaimerV1,
            _padding: [0; 2],
            role_id,
            rent_claimer,
        }
    }

    pub fn new_validation(role_id: u32, rent_claimer: [u8; 32]) -> Self {
        Self {
            discriminator: SwigInstruction::ValidateRentClaimerV1,
            _padding: [0; 2],
            role_id,
            rent_claimer,
        }
    }
}

impl Transmutable for SetRentClaimerV1Args {
    const LEN: usize = core::mem::size_of::<Self>();
}

impl IntoBytes for SetRentClaimerV1Args {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        Ok(unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) })
    }
}

pub struct SetRentClaimerV1<'a> {
    pub args: &'a SetRentClaimerV1Args,
    pub authority_payload: &'a [u8],
    pub data_payload: &'a [u8],
}

impl<'a> SetRentClaimerV1<'a> {
    pub fn from_instruction_bytes(data: &'a [u8]) -> Result<Self, ProgramError> {
        if data.len() < SetRentClaimerV1Args::LEN {
            return Err(SwigError::InvalidSwigSetRentClaimerInstructionDataTooShort.into());
        }
        let (args_data, authority_payload) = data.split_at(SetRentClaimerV1Args::LEN);
        let args = unsafe { SetRentClaimerV1Args::load_unchecked(args_data)? };
        Ok(Self {
            args,
            authority_payload,
            data_payload: args_data,
        })
    }
}

pub fn set_rent_claimer_v1(
    ctx: Context<SetRentClaimerV1Accounts>,
    data: &[u8],
    all_accounts: &[AccountInfo],
) -> ProgramResult {
    check_self_owned(ctx.accounts.swig, SwigError::OwnerMismatchSwigAccount)?;
    check_bytes_match(
        ctx.accounts.system_program.key(),
        &pinocchio_system::ID,
        32,
        SwigError::InvalidSystemProgram,
    )?;

    if !ctx.accounts.payer.is_signer() || !ctx.accounts.payer.is_writable() {
        return Err(SwigError::PayerMustBeWritableSigner.into());
    }
    let set_ix = SetRentClaimerV1::from_instruction_bytes(data)?;
    let validation_only = match set_ix.args.discriminator {
        SwigInstruction::ValidateRentClaimerV1 => true,
        SwigInstruction::SetRentClaimerV1 => false,
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    if set_ix.args.rent_claimer == [0u8; 32] {
        return Err(SwigError::InvalidRentClaimerValue.into());
    }
    if &set_ix.args.rent_claimer == ctx.accounts.swig.key() {
        return Err(SwigError::InvalidRentClaimerValue.into());
    }

    let swig_account_data = unsafe { ctx.accounts.swig.borrow_mut_data_unchecked() };
    if swig_account_data.first() != Some(&(Discriminator::SwigConfigAccount as u8)) {
        return Err(SwigError::InvalidSwigAccountDiscriminator.into());
    }
    crate::require_swig_v2(swig_account_data)?;
    let old_len = swig_account_data.len();

    let entry = {
        let parts = Swig::split_parts_mut(swig_account_data)?;

        let (wallet_address, _) = pinocchio::pubkey::find_program_address(
            &swig_wallet_address_seeds(ctx.accounts.swig.key().as_ref()),
            &crate::ID,
        );
        if set_ix.args.rent_claimer == wallet_address {
            return Err(SwigError::InvalidRentClaimerValue.into());
        }

        let (acting_role, _) = swig_state::authority::counter::authenticate_role(
            parts.roles,
            set_ix.args.role_id,
            all_accounts,
            set_ix.authority_payload,
            set_ix.data_payload,
            false,
        )?
        .ok_or(SwigError::InvalidAuthorityNotFoundByRoleId)?;

        let has_all = acting_role.get_action::<All>(&[])?.is_some();
        let has_close = acting_role.get_action::<CloseSwigAuthority>(&[])?.is_some();
        if !has_all && !has_close {
            return Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into());
        }

        if rent_claimer::read_strict(parts.tail)?.is_some() {
            return Err(SwigError::RentClaimerAlreadySet.into());
        }

        let mut role_offset = 0;
        for _ in 0..parts.state.roles {
            let role = Swig::get_mut_role_at(role_offset, parts.roles)?;
            role_offset = usize::try_from(role.position.boundary())
                .map_err(|_| ProgramError::InvalidAccountData)?;
            let mut actions = &*role.actions;
            while !actions.is_empty() {
                let header_bytes = actions
                    .get(..Action::LEN)
                    .ok_or(ProgramError::InvalidAccountData)?;
                // Action contains only integers; its length was checked above.
                let header = unsafe { (header_bytes.as_ptr() as *const Action).read_unaligned() };
                let data_end = Action::LEN
                    .checked_add(usize::from(header.length()))
                    .ok_or(ProgramError::InvalidAccountData)?;
                let body = actions
                    .get(Action::LEN..data_end)
                    .ok_or(ProgramError::InvalidAccountData)?;
                if header.permission()? == Permission::SubAccount {
                    if body.len() != SubAccount::LEN {
                        return Err(ProgramError::InvalidAccountData);
                    }
                    // The stored V1 address also covers historical noncanonical bumps.
                    let (child_address, _) = body.split_at(32);
                    if child_address != CLOSED_SUB_ACCOUNT
                        && child_address == set_ix.args.rent_claimer
                    {
                        return Err(SwigError::InvalidRentClaimerValue.into());
                    }
                }
                actions = actions
                    .get(data_end..)
                    .ok_or(ProgramError::InvalidAccountData)?;
            }
        }

        let progress = rent_claimer_validation::read(parts.tail)?;
        if progress
            .is_some_and(|progress| progress.next_sub_account_id > parts.state.sub_account_counter)
        {
            return Err(ProgramError::InvalidAccountData);
        }
        let start_id = match progress {
            Some(progress) if progress.recipient == set_ix.args.rent_claimer => {
                progress.next_sub_account_id
            },
            _ => 0,
        };
        let remaining = parts
            .state
            .sub_account_counter
            .checked_sub(start_id)
            .ok_or(ProgramError::InvalidAccountData)?;
        if !validation_only && remaining > CHILDREN_PER_BATCH {
            return Err(SwigError::RentClaimerValidationIncomplete.into());
        }
        let end_id = start_id
            .checked_add(remaining.min(CHILDREN_PER_BATCH))
            .ok_or(ProgramError::InvalidAccountData)?;

        // Permissions can be revoked while the child remains live. The monotonic
        // allocator, rather than the remaining role scopes, covers every V2 id.
        for subacc_id in start_id..end_id {
            let id_le = subacc_id.to_le_bytes();
            for seeds in [
                sub_account_v2_state_seeds(ctx.accounts.swig.key(), &id_le),
                sub_account_v2_asset_seeds(ctx.accounts.swig.key(), &id_le),
            ] {
                let (child, _) = pinocchio::pubkey::find_program_address(&seeds, &crate::ID);
                if set_ix.args.rent_claimer == child {
                    return Err(SwigError::InvalidRentClaimerValue.into());
                }
            }
        }
        let entry = if validation_only {
            rent_claimer_validation::entry(&RentClaimerValidation {
                recipient: set_ix.args.rent_claimer,
                next_sub_account_id: end_id,
            })
        } else {
            rent_claimer::entry(&set_ix.args.rent_claimer)
        };
        if rent_claimer_validation::replace(parts.tail, &entry)? {
            return Ok(());
        }
        entry
    };

    let new_len = old_len
        .checked_add(rent_claimer::ENTRY_LEN)
        .ok_or(ProgramError::InvalidAccountData)?;
    ctx.accounts.swig.resize(new_len)?;

    let current_lamports = ctx.accounts.swig.lamports();
    let cost = crate::util::rent::growth_cost(&Rent::get()?, current_lamports, old_len, new_len);
    if cost > 0 {
        Transfer {
            from: ctx.accounts.payer,
            to: ctx.accounts.swig,
            lamports: cost,
        }
        .invoke()?;
    }

    let swig_account_data = unsafe { ctx.accounts.swig.borrow_mut_data_unchecked() };
    swig_account_data
        .get_mut(old_len..new_len)
        .ok_or(ProgramError::InvalidAccountData)?
        .copy_from_slice(&entry);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_instruction_bytes_rejects_short_data() {
        let data = vec![0u8; SetRentClaimerV1Args::LEN - 1];
        assert!(matches!(
            SetRentClaimerV1::from_instruction_bytes(&data),
            Err(ProgramError::Custom(code))
                if code == SwigError::InvalidSwigSetRentClaimerInstructionDataTooShort as u32
        ));
    }
}
