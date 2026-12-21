/// Module for creating a new Swig wallet account with initial settings and
/// authorities. This module handles the creation of new wallet accounts with
/// specified authority types and associated actions.
use no_padding::NoPadding;
use pinocchio::{
    msg,
    program_error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, Transfer};
use swig_assertions::{
    check_self_pda, check_system_owner, check_writable_signer, check_zero_data, find_self_pda,
};
use swig_state::{
    action::{all::All, manage_authority::ManageAuthority, ActionLoader, Actionable},
    authority::{authority_type_to_length, AuthorityType},
    role::Position,
    swig::{
        swig_account_seeds, swig_account_signer, swig_wallet_address_seeds_with_bump,
        swig_wallet_address_signer, Swig, SwigBuilder,
    },
    IntoBytes, Transmutable,
};

use crate::{
    error::SwigError,
    instruction::{
        accounts::{Context, CreateV1Accounts},
        SwigInstruction,
    },
};

/// Arguments for creating a new Swig wallet account.
///
/// # Fields
/// * `discriminator` - The instruction type identifier
/// * `authority_type` - Type of authority to be created
/// * `authority_data_len` - Length of the authority data
/// * `bump` - Bump seed for PDA derivation
/// * `wallet_address_bump` - Bump seed for wallet address PDA derivation
/// * `id` - Unique identifier for the wallet
#[repr(C, align(8))]
#[derive(Debug, NoPadding)]
pub struct CreateV1Args {
    discriminator: SwigInstruction,
    pub authority_type: u16,
    pub authority_data_len: u16,
    pub bump: u8,
    pub wallet_address_bump: u8,
    pub id: [u8; 32],
}

impl CreateV1Args {
    /// Creates a new instance of CreateV1Args.
    ///
    /// # Arguments
    /// * `id` - Unique identifier for the wallet
    /// * `bump` - Bump seed for PDA derivation
    /// * `wallet_address_bump` - Bump seed for wallet address PDA derivation
    /// * `authority_type` - Type of authority to create
    /// * `authority_data_len` - Length of the authority data
    pub fn new(
        id: [u8; 32],
        bump: u8,
        authority_type: AuthorityType,
        authority_data_len: u16,
        wallet_address_bump: u8,
    ) -> Self {
        Self {
            discriminator: SwigInstruction::CreateV1,
            id,
            bump,
            authority_type: authority_type as u16,
            authority_data_len,
            wallet_address_bump,
        }
    }
}

impl Transmutable for CreateV1Args {
    const LEN: usize = core::mem::size_of::<Self>();
}

impl IntoBytes for CreateV1Args {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        Ok(unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) })
    }
}

/// Struct representing the complete create wallet instruction data.
///
/// # Fields
/// * `args` - The creation arguments
/// * `authority_data` - Raw authority data
/// * `actions` - Raw actions data
pub struct CreateV1<'a> {
    pub args: &'a CreateV1Args,
    pub authority_data: &'a [u8],
    pub actions: &'a [u8],
}

impl<'a> CreateV1<'a> {
    /// Parses the instruction data bytes into a CreateV1 instance.
    ///
    /// # Arguments
    /// * `bytes` - Raw instruction data bytes
    ///
    /// # Returns
    /// * `Result<Self, ProgramError>` - Parsed instruction or error
    pub fn from_instruction_bytes(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.len() < CreateV1Args::LEN {
            return Err(SwigError::InvalidSwigCreateInstructionDataTooShort.into());
        }
        let (args, rest) = unsafe { bytes.split_at_unchecked(CreateV1Args::LEN) };
        let args = unsafe { CreateV1Args::load_unchecked(args)? };
        let authority_data_len = args.authority_data_len as usize;
        if authority_data_len > rest.len() {
            return Err(SwigError::InvalidSwigCreateInstructionDataTooShort.into());
        }
        let (authority_data, actions) = unsafe { rest.split_at_unchecked(authority_data_len) };
        Ok(Self {
            args,
            authority_data,
            actions,
        })
    }

    /// Retrieves a specific action from the actions data.
    ///
    /// # Type Parameters
    /// * `T` - The action type to retrieve
    ///
    /// # Returns
    /// * `Result<Option<&'a T>, ProgramError>` - The action if found
    pub fn get_action<T: Actionable<'a>>(&'a self) -> Result<Option<&'a T>, ProgramError> {
        ActionLoader::find_action::<T>(self.actions)
    }
}

/// Creates a new Swig wallet account with the specified configuration.
///
/// # Arguments
/// * `ctx` - The account context for the creation
/// * `create` - Raw creation instruction data
///
/// # Returns
/// * `ProgramResult` - Success or error status
#[inline(always)]
pub fn create_v1(ctx: Context<CreateV1Accounts>, create: &[u8]) -> ProgramResult {
    // The payer must always be a writable signer. When both PDAs are already
    // funded to rent exemption, every system CPI here either is skipped or only
    // needs the Swig PDA's signature, so nothing else enforces the payer's
    // flags. The account context metadata alone is not validated at runtime.
    check_writable_signer(ctx.accounts.payer, SwigError::PayerMustBeWritableSigner)?;
    check_system_owner(ctx.accounts.swig, SwigError::OwnerMismatchSwigAccount)?;
    check_zero_data(ctx.accounts.swig, SwigError::AccountNotEmptySwigAccount)?;

    let mut create_v1 = CreateV1::from_instruction_bytes(create)?;
    // Direct compressed keys leave the wire action stream unaligned.
    // u64 storage supplies eight-byte alignment; trim padding to preserve the wire length.
    let action_words;
    if !create_v1.actions.as_ptr().cast::<u64>().is_aligned() {
        action_words = bytemuck::pod_collect_to_vec::<u8, u64>(create_v1.actions);
        create_v1.actions = &bytemuck::cast_slice(&action_words)[..create_v1.actions.len()];
    }
    let bump = find_self_pda(
        &swig_account_seeds(&create_v1.args.id),
        ctx.accounts.swig.key(),
        SwigError::InvalidSeedSwigAccount,
    )?;
    if create_v1.args.bump != bump {
        return Err(SwigError::InvalidSeedSwigAccount.into());
    }

    // Validate swig wallet address account
    check_system_owner(
        ctx.accounts.swig_wallet_address,
        SwigError::OwnerMismatchSwigAccount,
    )?;
    check_zero_data(
        ctx.accounts.swig_wallet_address,
        SwigError::AccountNotEmptySwigAccount,
    )?;

    let wallet_address_bump = find_self_pda(
        &swig_state::swig::swig_wallet_address_seeds(ctx.accounts.swig.key().as_ref()),
        ctx.accounts.swig_wallet_address.key(),
        SwigError::InvalidSeedSwigAccount,
    )?;
    if create_v1.args.wallet_address_bump != wallet_address_bump {
        return Err(SwigError::InvalidSeedSwigAccount.into());
    }

    let manage_authority_action = create_v1.get_action::<ManageAuthority>()?;
    let all_action = create_v1.get_action::<All>()?;
    if manage_authority_action.is_none() && all_action.is_none() {
        msg!("Root authority type must had one of the following actions: ManageAuthority or All");
        return Err(SwigError::InvalidAuthorityType.into());
    }
    // A newly created Swig has not issued any V2 sub-account ids yet.
    ActionLoader::validate_v2_actions(create_v1.actions, 0)?;
    ActionLoader::validate_destination_limit_duplicates(create_v1.actions)?;
    let authority_type = AuthorityType::try_from(create_v1.args.authority_type)?;
    let authority_length = authority_type_to_length(&authority_type)?;
    let account_size = core::alloc::Layout::from_size_align(
        Swig::LEN + Position::LEN + authority_length + create_v1.actions.len(),
        core::mem::size_of::<u64>(),
    )
    .map_err(|_| SwigError::InvalidAlignment)?
    .pad_to_align()
    .size();
    let rent = Rent::get()?;
    let lamports_needed = crate::util::rent::minimum_balance(&rent, account_size);
    let swig = Swig::new(create_v1.args.id, bump, wallet_address_bump);

    // Initialize the program-owned Swig account. Anyone can transfer SOL to
    // this predictable PDA before creation, and `CreateAccount` rejects such a
    // pre-funded destination, which would permanently brick creation. Top up,
    // allocate, and assign separately so pre-funding cannot brick creation.
    // This is safe because the checks above guarantee the account is
    // uninitialized: `check_system_owner` rejects closed Swig accounts (they
    // remain owned by this program after close) and any populated account,
    // `check_zero_data` rejects allocated data, and only this program can sign
    // for the PDA to `Allocate`/`Assign` it.
    let current_lamports = unsafe { *ctx.accounts.swig.borrow_lamports_unchecked() };

    // Only transfer additional lamports if needed for rent exemption
    let lamports_to_transfer = lamports_needed.saturating_sub(current_lamports);
    if lamports_to_transfer > 0 {
        Transfer {
            from: ctx.accounts.payer,
            to: ctx.accounts.swig,
            lamports: lamports_to_transfer,
        }
        .invoke()?;
    }

    let swig_bump_seed = [swig.bump];
    let swig_signer_seeds = swig_account_signer(&swig.id, &swig_bump_seed);
    let swig_signers = [swig_signer_seeds.as_slice().into()];
    Allocate {
        account: ctx.accounts.swig,
        space: account_size as u64,
    }
    .invoke_signed(&swig_signers)?;
    Assign {
        account: ctx.accounts.swig,
        owner: &crate::ID,
    }
    .invoke_signed(&swig_signers)?;

    // Transfer lamports to the swig_wallet_address via CPI to system program
    // This creates a system program owned account by transferring SOL to it
    let wallet_address_rent_exemption = crate::util::rent::minimum_balance(&rent, 0); // 0 space for system account

    // Get current lamports in wallet address account
    let current_wallet_lamports =
        unsafe { *ctx.accounts.swig_wallet_address.borrow_lamports_unchecked() };

    // Only transfer if the account needs more lamports for rent exemption
    let wallet_lamports_to_transfer = if current_wallet_lamports >= wallet_address_rent_exemption {
        0
    } else {
        wallet_address_rent_exemption - current_wallet_lamports
    };

    if wallet_lamports_to_transfer > 0 {
        // Use CPI to system program for clean lamport transfer
        pinocchio_system::instructions::Transfer {
            from: ctx.accounts.payer,
            to: ctx.accounts.swig_wallet_address,
            lamports: wallet_lamports_to_transfer,
        }
        .invoke()?;
    }

    let swig_data = unsafe { ctx.accounts.swig.borrow_mut_data_unchecked() };
    let mut swig_builder = SwigBuilder::create(swig_data, swig)?;

    swig_builder.add_role(authority_type, create_v1.authority_data, create_v1.actions)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_instruction_bytes_rejects_short_authority_payload() {
        let args = CreateV1Args::new([0; 32], 1, AuthorityType::Ed25519, 32, 1);
        let mut data = args.into_bytes().unwrap().to_vec();
        data.extend_from_slice(&[1, 2]);

        assert!(matches!(
            CreateV1::from_instruction_bytes(&data),
            Err(ProgramError::Custom(code))
                if code == SwigError::InvalidSwigCreateInstructionDataTooShort as u32
        ));
    }
}
