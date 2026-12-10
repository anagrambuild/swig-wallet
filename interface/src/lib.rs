mod authority;
mod replace_authority;
pub mod reservation;

pub use replace_authority::ReplaceAuthorityInstruction;
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
};
pub use swig;
use swig::actions::{
    add_authority_v1::AddAuthorityV1Args,
    add_authorization_lock_v1::AddAuthorizationLockV1Args,
    close_sub_account_v1::CloseSubAccountV1Args,
    close_sub_account_v2::CloseSubAccountV2Args,
    close_swig_v1::CloseSwigV1Args,
    close_token_account_v1::CloseTokenAccountV1Args,
    create_session_v1::CreateSessionV1Args,
    create_sub_account_v1::CreateSubAccountV1Args,
    create_sub_account_v2::CreateSubAccountV2Args,
    create_v1::CreateV1Args,
    remove_authority_v1::RemoveAuthorityV1Args,
    remove_authorization_lock_v1::RemoveAuthorizationLockV1Args,
    set_rent_claimer_v1::SetRentClaimerV1Args,
    sub_account_sign_v1::SubAccountSignV1Args,
    sub_account_sign_v2::SubAccountSignV2Args,
    toggle_sub_account_v1::ToggleSubAccountV1Args,
    toggle_sub_account_v2::ToggleSubAccountV2Args,
    transfer_assets_v1::TransferAssetsV1Args,
    update_authority_v1::{AuthorityUpdateOperation, UpdateAuthorityV1Args},
    withdraw_from_sub_account_v1::WithdrawFromSubAccountV1Args,
    withdraw_from_sub_account_v2::WithdrawFromSubAccountV2Args,
};
pub use swig_compact_instructions::*;
use swig_state::{
    action::{
        all::All,
        all_but_manage_authority::AllButManageAuthority,
        close_swig_authority::CloseSwigAuthority,
        manage_authority::ManageAuthority,
        manage_authorization_locks::ManageAuthorizationLocks,
        oracle_limit::OracleLimit,
        oracle_recurring_limit::OracleRecurringLimit,
        program::Program,
        program_all::ProgramAll,
        program_curated::ProgramCurated,
        program_scope::ProgramScope,
        replace_authority::ReplaceAuthority,
        sol_destination_limit::SolDestinationLimit,
        sol_limit::SolLimit,
        sol_recurring_destination_limit::SolRecurringDestinationLimit,
        sol_recurring_limit::SolRecurringLimit,
        stake_all::StakeAll,
        stake_limit::StakeLimit,
        stake_recurring_limit::StakeRecurringLimit,
        sub_account::SubAccount,
        sub_account_v2::{
            SubAccountV2All, SubAccountV2Create, SubAccountV2Sign, SubAccountV2Toggle,
            SubAccountV2Withdraw,
        },
        token_destination_limit::TokenDestinationLimit,
        token_limit::TokenLimit,
        token_recurring_destination_limit::TokenRecurringDestinationLimit,
        token_recurring_limit::TokenRecurringLimit,
        Action, Permission,
    },
    authority::AuthorityType,
    swig::{swig_account_seeds, swig_wallet_address_seeds},
    IntoBytes, Transmutable,
};

pub enum ClientAction {
    TokenLimit(TokenLimit),
    TokenDestinationLimit(TokenDestinationLimit),
    TokenRecurringLimit(TokenRecurringLimit),
    TokenRecurringDestinationLimit(TokenRecurringDestinationLimit),
    SolLimit(SolLimit),
    SolRecurringLimit(SolRecurringLimit),
    SolDestinationLimit(SolDestinationLimit),
    SolRecurringDestinationLimit(SolRecurringDestinationLimit),
    OracleLimit(OracleLimit),
    OracleRecurringLimit(OracleRecurringLimit),
    Program(Program),
    ProgramAll(ProgramAll),
    ProgramCurated(ProgramCurated),
    ProgramScope(ProgramScope),
    All(All),
    AllButManageAuthority(AllButManageAuthority),
    ManageAuthority(ManageAuthority),
    ReplaceAuthority(ReplaceAuthority),
    ManageAuthorizationLocks(ManageAuthorizationLocks),
    CloseSwigAuthority(CloseSwigAuthority),
    SubAccount(SubAccount),
    SubAccountV2Create(SubAccountV2Create),
    SubAccountV2All(SubAccountV2All),
    SubAccountV2Sign(SubAccountV2Sign),
    SubAccountV2Withdraw(SubAccountV2Withdraw),
    SubAccountV2Toggle(SubAccountV2Toggle),
    StakeLimit(StakeLimit),
    StakeRecurringLimit(StakeRecurringLimit),
    StakeAll(StakeAll),
}

impl ClientAction {
    pub fn write(&self, data: &mut Vec<u8>) -> Result<(), anyhow::Error> {
        let (permission, length) = match self {
            ClientAction::TokenLimit(_) => (Permission::TokenLimit, TokenLimit::LEN),
            ClientAction::TokenDestinationLimit(_) => (
                Permission::TokenDestinationLimit,
                TokenDestinationLimit::LEN,
            ),
            ClientAction::TokenRecurringLimit(_) => {
                (Permission::TokenRecurringLimit, TokenRecurringLimit::LEN)
            },
            ClientAction::TokenRecurringDestinationLimit(_) => (
                Permission::TokenRecurringDestinationLimit,
                TokenRecurringDestinationLimit::LEN,
            ),
            ClientAction::SolLimit(_) => (Permission::SolLimit, SolLimit::LEN),
            ClientAction::SolRecurringLimit(_) => {
                (Permission::SolRecurringLimit, SolRecurringLimit::LEN)
            },
            ClientAction::SolDestinationLimit(_) => {
                (Permission::SolDestinationLimit, SolDestinationLimit::LEN)
            },
            ClientAction::SolRecurringDestinationLimit(_) => (
                Permission::SolRecurringDestinationLimit,
                SolRecurringDestinationLimit::LEN,
            ),
            ClientAction::OracleLimit(_) => (Permission::OracleLimit, OracleLimit::LEN),
            ClientAction::OracleRecurringLimit(_) => {
                (Permission::OracleRecurringLimit, OracleRecurringLimit::LEN)
            },
            ClientAction::Program(_) => (Permission::Program, Program::LEN),
            ClientAction::ProgramAll(_) => (Permission::ProgramAll, ProgramAll::LEN),
            ClientAction::ProgramCurated(_) => (Permission::ProgramCurated, ProgramCurated::LEN),
            ClientAction::ProgramScope(_) => (Permission::ProgramScope, ProgramScope::LEN),
            ClientAction::All(_) => (Permission::All, All::LEN),
            ClientAction::AllButManageAuthority(_) => (
                Permission::AllButManageAuthority,
                AllButManageAuthority::LEN,
            ),
            ClientAction::ManageAuthority(_) => (Permission::ManageAuthority, ManageAuthority::LEN),
            ClientAction::ManageAuthorizationLocks(_) => (
                Permission::ManageAuthorizationLocks,
                ManageAuthorizationLocks::LEN,
            ),
            ClientAction::ReplaceAuthority(_) => {
                (Permission::ReplaceAuthority, ReplaceAuthority::LEN)
            },
            ClientAction::CloseSwigAuthority(_) => {
                (Permission::CloseSwigAuthority, CloseSwigAuthority::LEN)
            },
            ClientAction::SubAccount(_) => (Permission::SubAccount, SubAccount::LEN),
            ClientAction::SubAccountV2Create(_) => {
                (Permission::SubAccountV2Create, SubAccountV2Create::LEN)
            },
            ClientAction::SubAccountV2All(_) => (Permission::SubAccountV2All, SubAccountV2All::LEN),
            ClientAction::SubAccountV2Sign(_) => {
                (Permission::SubAccountV2Sign, SubAccountV2Sign::LEN)
            },
            ClientAction::SubAccountV2Withdraw(_) => {
                (Permission::SubAccountV2Withdraw, SubAccountV2Withdraw::LEN)
            },
            ClientAction::SubAccountV2Toggle(_) => {
                (Permission::SubAccountV2Toggle, SubAccountV2Toggle::LEN)
            },
            ClientAction::StakeLimit(_) => (Permission::StakeLimit, StakeLimit::LEN),
            ClientAction::StakeRecurringLimit(_) => {
                (Permission::StakeRecurringLimit, StakeRecurringLimit::LEN)
            },
            ClientAction::StakeAll(_) => (Permission::StakeAll, StakeAll::LEN),
        };
        let offset = data.len() as u32;
        let header = Action::new(
            permission,
            length as u16,
            offset + Action::LEN as u32 + length as u32,
        );
        let header_bytes = header
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize header {:?}", e))?;
        data.extend_from_slice(header_bytes);
        let bytes_res = match self {
            ClientAction::TokenLimit(action) => action.into_bytes(),
            ClientAction::TokenDestinationLimit(action) => action.into_bytes(),
            ClientAction::TokenRecurringLimit(action) => action.into_bytes(),
            ClientAction::TokenRecurringDestinationLimit(action) => action.into_bytes(),
            ClientAction::SolLimit(action) => action.into_bytes(),
            ClientAction::SolRecurringLimit(action) => action.into_bytes(),
            ClientAction::SolDestinationLimit(action) => action.into_bytes(),
            ClientAction::SolRecurringDestinationLimit(action) => action.into_bytes(),
            ClientAction::OracleLimit(action) => action.into_bytes(),
            ClientAction::OracleRecurringLimit(action) => action.into_bytes(),
            ClientAction::Program(action) => action.into_bytes(),
            ClientAction::ProgramAll(action) => action.into_bytes(),
            ClientAction::ProgramCurated(action) => action.into_bytes(),
            ClientAction::ProgramScope(action) => action.into_bytes(),
            ClientAction::All(action) => action.into_bytes(),
            ClientAction::AllButManageAuthority(action) => action.into_bytes(),
            ClientAction::ManageAuthority(action) => action.into_bytes(),
            ClientAction::ReplaceAuthority(action) => action.into_bytes(),
            ClientAction::ManageAuthorizationLocks(action) => action.into_bytes(),
            ClientAction::CloseSwigAuthority(action) => action.into_bytes(),
            ClientAction::SubAccount(action) => action.into_bytes(),
            ClientAction::SubAccountV2Create(action) => action.into_bytes(),
            ClientAction::SubAccountV2All(action) => action.into_bytes(),
            ClientAction::SubAccountV2Sign(action) => action.into_bytes(),
            ClientAction::SubAccountV2Withdraw(action) => action.into_bytes(),
            ClientAction::SubAccountV2Toggle(action) => action.into_bytes(),
            ClientAction::StakeLimit(action) => action.into_bytes(),
            ClientAction::StakeRecurringLimit(action) => action.into_bytes(),
            ClientAction::StakeAll(action) => action.into_bytes(),
        };
        data.extend_from_slice(
            bytes_res.map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?,
        );
        Ok(())
    }
}

pub fn program_id() -> Pubkey {
    swig::ID.into()
}

pub const PROGRAM_ID: [u8; 32] = swig::ID;

/// Derives a legacy config address using `["swig", id]`. A reserved commitment
/// is also stored as an ID, but belongs to a different namespace: use the
/// reservation's addresses, or `swig_state::swig::config_seeds` for account
/// data.
pub fn swig_key_bytes(id: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&swig_account_seeds(id), &program_id()).0
}

pub fn swig_wallet_address(config_address: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &swig_wallet_address_seeds(config_address.as_ref()),
        &program_id(),
    )
    .0
}

/// Builds the authority payload for ProgramExec instructions.
///
/// When `target_ix_index` is `None`, produces a 1-byte payload (legacy
/// behavior: authenticate against `current_index - 1`).
/// When `Some(idx)`, produces a 2-byte payload that explicitly specifies which
/// transaction instruction index to authenticate against.
fn build_program_exec_authority_payload(
    instruction_sysvar_index: u8,
    target_ix_index: Option<u8>,
) -> Vec<u8> {
    match target_ix_index {
        Some(idx) => vec![instruction_sysvar_index, idx],
        None => vec![instruction_sysvar_index],
    }
}

pub struct AuthorityConfig<'a> {
    pub authority_type: AuthorityType,
    pub authority: &'a [u8],
}

pub struct CreateInstruction;
impl CreateInstruction {
    pub fn new(
        swig_account: Pubkey,
        swig_bump_seed: u8,
        payer: Pubkey,
        swig_wallet_address: Pubkey,
        wallet_address_bump: u8,
        initial_authority: AuthorityConfig,
        actions: Vec<ClientAction>,
        id: [u8; 32],
    ) -> anyhow::Result<Instruction> {
        let create = CreateV1Args::new(
            id,
            swig_bump_seed,
            initial_authority.authority_type,
            initial_authority.authority.len() as u16,
            wallet_address_bump,
        );
        let mut write = Vec::new();
        write.extend_from_slice(
            create
                .into_bytes()
                .map_err(|e| anyhow::anyhow!("Failed to serialize create {:?}", e))?,
        );
        write.extend_from_slice(initial_authority.authority);
        let mut action_bytes = Vec::new();
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }
        write.append(&mut action_bytes);
        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts: vec![
                AccountMeta::new(swig_account, false),
                AccountMeta::new(payer, true),
                AccountMeta::new(swig_wallet_address, false),
                AccountMeta::new(solana_system_interface::program::ID, false),
            ],
            data: write,
        })
    }
}

pub struct AddAuthorityInstruction;
impl AddAuthorityInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        acting_role_id: u32,
        new_authority_config: AuthorityConfig,
        actions: Vec<ClientAction>,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let mut write = Vec::new();
        let mut action_bytes = Vec::new();
        let num_actions = actions.len() as u8;
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }
        let args = AddAuthorityV1Args::new(
            acting_role_id,
            new_authority_config.authority_type,
            new_authority_config.authority.len() as u16,
            action_bytes.len() as u16,
            num_actions,
        );

        write.extend_from_slice(args.into_bytes().unwrap());
        write.extend_from_slice(new_authority_config.authority);
        write.extend_from_slice(&action_bytes);
        write.extend_from_slice(&[3]);
        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: write,
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        new_authority_config: AuthorityConfig,
        actions: Vec<ClientAction>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let mut action_bytes = Vec::new();
        let num_actions = actions.len() as u8;
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }
        let args = AddAuthorityV1Args::new(
            acting_role_id,
            new_authority_config.authority_type,
            new_authority_config.authority.len() as u16,
            action_bytes.len() as u16,
            num_actions,
        );
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let mut signature_bytes = Vec::new();
        signature_bytes.extend_from_slice(arg_bytes);
        signature_bytes.extend_from_slice(new_authority_config.authority);
        signature_bytes.extend_from_slice(&action_bytes);
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            &signature_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [
                arg_bytes,
                new_authority_config.authority,
                &action_bytes,
                &authority_payload,
            ]
            .concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        public_key: &[u8; 33],
        new_authority_config: AuthorityConfig,
        actions: Vec<ClientAction>,
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let mut action_bytes = Vec::new();
        let num_actions = actions.len() as u8;
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }

        let args = AddAuthorityV1Args::new(
            acting_role_id,
            new_authority_config.authority_type,
            new_authority_config.authority.len() as u16,
            action_bytes.len() as u16,
            num_actions,
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let mut data_to_besigned_bytes = Vec::new();
        data_to_besigned_bytes.extend_from_slice(args_bytes);
        data_to_besigned_bytes.extend_from_slice(new_authority_config.authority);
        data_to_besigned_bytes.extend_from_slice(&action_bytes);
        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            &data_to_besigned_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [
                args_bytes,
                new_authority_config.authority,
                &action_bytes,
                &authorization.authority_payload,
            ]
            .concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        new_authority_config: AuthorityConfig,
        actions: Vec<ClientAction>,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let mut action_bytes = Vec::new();
        let num_actions = actions.len() as u8;
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }

        let args = AddAuthorityV1Args::new(
            acting_role_id,
            new_authority_config.authority_type,
            new_authority_config.authority.len() as u16,
            action_bytes.len() as u16,
            num_actions,
        );

        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [
                arg_bytes,
                new_authority_config.authority,
                &action_bytes,
                &authority_payload,
            ]
            .concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        new_authority_config: AuthorityConfig,
        actions: Vec<ClientAction>,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let mut action_bytes = Vec::new();
        let num_actions = actions.len() as u8;
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }

        let args = AddAuthorityV1Args::new(
            acting_role_id,
            new_authority_config.authority_type,
            new_authority_config.authority.len() as u16,
            action_bytes.len() as u16,
            num_actions,
        );

        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [
                arg_bytes,
                new_authority_config.authority,
                &action_bytes,
                &authority_payload,
            ]
            .concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

pub struct SignV2Instruction;
impl SignV2Instruction {
    pub fn new_ed25519(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority: Pubkey,
        inner_instruction: Instruction,
        role_id: u32,
    ) -> anyhow::Result<Instruction> {
        Self::new_ed25519_with_signers(
            swig_account,
            swig_wallet_address,
            authority,
            inner_instruction,
            role_id,
            &[],
        )
    }

    pub fn new_ed25519_with_signers(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority: Pubkey,
        inner_instruction: Instruction,
        role_id: u32,
        transaction_signers: &[Pubkey],
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let (mut accounts, ixs) =
            compact_instructions(swig_wallet_address, accounts, vec![inner_instruction])?;
        for account in &mut accounts {
            if transaction_signers
                .iter()
                .any(|signer| signer == &account.pubkey)
            {
                account.is_signer = true;
            }
        }
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = swig::actions::sign_v2::SignV2Args::new(role_id, instruction_payload_len);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &ix_bytes, &[2]].concat(),
        })
    }

    pub fn new_program_exec(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        inner_instruction: Instruction,
        role_id: u32,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(payer, true),
        ];

        let (mut accounts, ixs) =
            compact_instructions(swig_wallet_address, accounts, vec![inner_instruction])?;

        // Add instructions sysvar AFTER compact_instructions to ensure stable index
        if accounts.len() >= MAX_ACCOUNTS {
            return Err(CompactInstructionError::TooManyAccounts.into());
        }
        let instruction_sysvar_index = u8::try_from(accounts.len())?;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = swig::actions::sign_v2::SignV2Args::new(role_id, instruction_payload_len);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let sign_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &ix_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, sign_ix])
    }

    pub fn new_program_exec_with_ix_index(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        inner_instruction: Instruction,
        role_id: u32,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(payer, true),
        ];

        let (mut accounts, ixs) =
            compact_instructions(swig_wallet_address, accounts, vec![inner_instruction])?;

        if accounts.len() >= MAX_ACCOUNTS {
            return Err(CompactInstructionError::TooManyAccounts.into());
        }
        let instruction_sysvar_index = u8::try_from(accounts.len())?;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = swig::actions::sign_v2::SignV2Args::new(role_id, instruction_payload_len);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let sign_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &ix_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, sign_ix])
    }

    pub fn new_ed25519_with_oracle_limit(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority: Pubkey,
        inner_instruction: Instruction,
        role_id: u32,
        transaction_signers: &[Pubkey],
        oracle_limit: &OracleLimitAccounts,
    ) -> anyhow::Result<Instruction> {
        let mut instruction = Self::new_ed25519_with_signers(
            swig_account,
            swig_wallet_address,
            authority,
            inner_instruction,
            role_id,
            transaction_signers,
        )?;
        instruction.accounts.push(AccountMeta::new_readonly(
            solana_sdk::sysvar::instructions::ID,
            false,
        ));
        oracle_limit.append(&mut instruction.accounts)?;
        Ok(instruction)
    }

    pub fn new_program_exec_with_oracle_limit(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        inner_instruction: Instruction,
        role_id: u32,
        target_ix_index: Option<u8>,
        transaction_signers: &[Pubkey],
        oracle_limit: &OracleLimitAccounts,
    ) -> anyhow::Result<Vec<Instruction>> {
        let mut instructions = match target_ix_index {
            Some(target_ix_index) => Self::new_program_exec_with_ix_index(
                swig_account,
                swig_wallet_address,
                payer,
                preceding_instruction,
                inner_instruction,
                role_id,
                target_ix_index,
            )?,
            None => Self::new_program_exec(
                swig_account,
                swig_wallet_address,
                payer,
                preceding_instruction,
                inner_instruction,
                role_id,
            )?,
        };
        let sign_ix = instructions
            .last_mut()
            .ok_or_else(|| anyhow::anyhow!("ProgramExec builder returned no instructions"))?;
        for account in &mut sign_ix.accounts {
            if transaction_signers
                .iter()
                .any(|signer| signer == &account.pubkey)
            {
                account.is_signer = true;
            }
        }
        oracle_limit.append(&mut sign_ix.accounts)?;
        Ok(instructions)
    }

    pub fn new_secp256k1<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        Self::new_secp256k1_with_signers(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            &[],
        )
    }

    pub fn new_secp256k1_with_signers<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        transaction_signers: &[Pubkey],
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        Self::build_secp256k1(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            transaction_signers,
            None,
        )
    }

    pub fn new_secp256k1_with_oracle_limit<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        transaction_signers: &[Pubkey],
        oracle_limit: &OracleLimitAccounts,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        Self::build_secp256k1(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            transaction_signers,
            Some(oracle_limit),
        )
    }

    fn build_secp256k1<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        transaction_signers: &[Pubkey],
        oracle_limit: Option<&OracleLimitAccounts>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let (mut accounts, ixs) =
            compact_instructions(swig_wallet_address, accounts, vec![inner_instruction])?;
        for account in &mut accounts {
            if transaction_signers
                .iter()
                .any(|signer| signer == &account.pubkey)
            {
                account.is_signer = true;
            }
        }
        if let Some(oracle_limit) = oracle_limit {
            accounts.push(AccountMeta::new_readonly(
                solana_sdk::sysvar::instructions::ID,
                false,
            ));
            oracle_limit.append(&mut accounts)?;
        }
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = swig::actions::sign_v2::SignV2Args::new(role_id, instruction_payload_len);

        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            &ix_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &ix_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_secp256r1<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        Self::new_secp256r1_with_signers(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            public_key,
            &[],
        )
    }

    pub fn new_secp256r1_with_signers<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        public_key: &[u8; 33],
        transaction_signers: &[Pubkey],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        Self::build_secp256r1(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            public_key,
            transaction_signers,
            None,
        )
    }

    pub fn new_secp256r1_with_oracle_limit<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        public_key: &[u8; 33],
        transaction_signers: &[Pubkey],
        oracle_limit: &OracleLimitAccounts,
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        Self::build_secp256r1(
            swig_account,
            swig_wallet_address,
            authority_payload_fn,
            current_slot,
            counter,
            inner_instruction,
            role_id,
            public_key,
            transaction_signers,
            Some(oracle_limit),
        )
    }

    fn build_secp256r1<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        inner_instruction: Instruction,
        role_id: u32,
        public_key: &[u8; 33],
        transaction_signers: &[Pubkey],
        oracle_limit: Option<&OracleLimitAccounts>,
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        // secp256r1 allows one instructions sysvar; with an oracle limit, the tail's.
        if oracle_limit.is_none() {
            accounts.push(AccountMeta::new_readonly(
                solana_sdk::sysvar::instructions::ID,
                false,
            ));
        }
        let (mut accounts, ixs) =
            compact_instructions(swig_wallet_address, accounts, vec![inner_instruction])?;
        for account in &mut accounts {
            if transaction_signers
                .iter()
                .any(|signer| signer == &account.pubkey)
            {
                account.is_signer = true;
            }
        }
        if let Some(oracle_limit) = oracle_limit {
            accounts.push(AccountMeta::new_readonly(
                solana_sdk::sysvar::instructions::ID,
                false,
            ));
            oracle_limit.append(&mut accounts)?;
        }
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = swig::actions::sign_v2::SignV2Args::new(role_id, instruction_payload_len);

        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            &ix_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &ix_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }
}

/// Payer and optional rent-refund recipient for authority resizing.
/// The claimer is appended after authority accounts before signing.
#[derive(Clone, Copy)]
pub struct AuthorityRentAccounts {
    pub payer: Pubkey,
    /// Must be funded enough to remain rent-exempt after receiving the refund.
    pub rent_claimer: Option<Pubkey>,
}

impl AuthorityRentAccounts {
    fn append_claimer(&self, accounts: &mut Vec<AccountMeta>) {
        if let Some(claimer) = self.rent_claimer {
            if let Some(account) = accounts
                .iter_mut()
                .find(|account| account.pubkey == claimer)
            {
                account.is_writable = true;
            } else {
                accounts.push(AccountMeta::new(claimer, false));
            }
        }
    }
}

impl From<Pubkey> for AuthorityRentAccounts {
    fn from(payer: Pubkey) -> Self {
        Self {
            payer,
            rent_claimer: None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct OracleLimitAccounts {
    pub developer_account: Pubkey,
    pub developer_signer: Pubkey,
    /// True when the signer pays the fee or another instruction writes it; inner writes are added.
    pub developer_signer_writable: bool,
}

impl OracleLimitAccounts {
    fn append(&self, accounts: &mut Vec<AccountMeta>) -> anyhow::Result<()> {
        if accounts.len() + 2 > MAX_ACCOUNTS {
            return Err(CompactInstructionError::TooManyAccounts.into());
        }
        let is_writable = self.developer_signer_writable
            || accounts
                .iter()
                .any(|account| account.pubkey == self.developer_signer && account.is_writable);
        for account in accounts
            .iter_mut()
            .filter(|account| account.pubkey == self.developer_signer)
        {
            account.is_signer = true;
            account.is_writable = is_writable;
        }
        accounts.push(AccountMeta::new_readonly(self.developer_account, false));
        accounts.push(AccountMeta {
            pubkey: self.developer_signer,
            is_signer: true,
            is_writable,
        });
        Ok(())
    }
}

pub struct RemoveAuthorityInstruction;
impl RemoveAuthorityInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        authority: Pubkey,
        acting_role_id: u32,
        authority_to_remove_id: u32,
    ) -> anyhow::Result<Instruction> {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        payer.append_claimer(&mut accounts);

        let args = RemoveAuthorityV1Args::new(acting_role_id, authority_to_remove_id, 1);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &[3]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_remove_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        payer.append_claimer(&mut accounts);
        let args = RemoveAuthorityV1Args::new(acting_role_id, authority_to_remove_id, 65);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            arg_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_remove_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        payer.append_claimer(&mut accounts);
        let args = RemoveAuthorityV1Args::new(acting_role_id, authority_to_remove_id, 17); // 17 bytes for secp256r1 authority payload
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            arg_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        authority_to_remove_id: u32,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));
        payer.append_claimer(&mut accounts);

        let args = RemoveAuthorityV1Args::new(acting_role_id, authority_to_remove_id, 1);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        authority_to_remove_id: u32,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));
        payer.append_claimer(&mut accounts);

        let args = RemoveAuthorityV1Args::new(acting_role_id, authority_to_remove_id, 1);
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}
pub enum UpdateAuthorityData {
    ReplaceAll(Vec<ClientAction>),
    AddActions(Vec<ClientAction>),
    RemoveActionsByType(Vec<u8>),
    RemoveActionsByIndex(Vec<u16>),
}

impl UpdateAuthorityData {
    fn to_operation_and_data(self) -> anyhow::Result<(AuthorityUpdateOperation, Vec<u8>)> {
        match self {
            UpdateAuthorityData::ReplaceAll(actions) => Ok((
                AuthorityUpdateOperation::ReplaceAll,
                Self::serialize_actions(actions)?,
            )),
            UpdateAuthorityData::AddActions(actions) => Ok((
                AuthorityUpdateOperation::AddActions,
                Self::serialize_actions(actions)?,
            )),
            UpdateAuthorityData::RemoveActionsByType(action_types) => {
                Ok((AuthorityUpdateOperation::RemoveActionsByType, action_types))
            },
            UpdateAuthorityData::RemoveActionsByIndex(indices) => {
                let mut index_bytes = Vec::new();
                for index in indices {
                    index_bytes.extend_from_slice(&index.to_le_bytes());
                }
                Ok((AuthorityUpdateOperation::RemoveActionsByIndex, index_bytes))
            },
        }
    }

    fn serialize_actions(actions: Vec<ClientAction>) -> anyhow::Result<Vec<u8>> {
        let mut action_bytes = Vec::new();
        for action in actions {
            action
                .write(&mut action_bytes)
                .map_err(|e| anyhow::anyhow!("Failed to serialize action {:?}", e))?;
        }
        Ok(action_bytes)
    }
}

pub struct UpdateAuthorityInstruction;
impl UpdateAuthorityInstruction {
    /// Update authority using Ed25519 signature.
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        authority: Pubkey,
        acting_role_id: u32,
        authority_to_update_id: u32,
        update_data: UpdateAuthorityData,
    ) -> anyhow::Result<Instruction> {
        let (operation, operation_data) = update_data.to_operation_and_data()?;
        Self::build_ed25519_instruction(
            swig_account,
            payer,
            authority,
            acting_role_id,
            authority_to_update_id,
            operation,
            operation_data,
        )
    }

    fn build_ed25519_instruction(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        authority: Pubkey,
        acting_role_id: u32,
        authority_to_update_id: u32,
        operation: AuthorityUpdateOperation,
        operation_data: Vec<u8>,
    ) -> anyhow::Result<Instruction> {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        payer.append_claimer(&mut accounts);

        // Encode operation type in the first byte of the data
        let mut encoded_data = Vec::new();
        encoded_data.push(operation as u8);
        encoded_data.extend_from_slice(&operation_data);

        let args = UpdateAuthorityV1Args::new(
            acting_role_id,
            authority_to_update_id,
            encoded_data.len() as u16,
            0, // num_actions will be calculated by the program
        );

        let mut write = Vec::new();
        write.extend_from_slice(args.into_bytes().unwrap());
        write.extend_from_slice(&encoded_data);
        write.extend_from_slice(&[3]); // Ed25519 authority type

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: write,
        })
    }

    /// Update authority using Secp256k1 signature.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_update_id: u32,
        update_data: UpdateAuthorityData,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let (operation, operation_data) = update_data.to_operation_and_data()?;
        Self::build_secp256k1_instruction(
            swig_account,
            payer,
            authority_payload_fn,
            current_slot,
            counter,
            acting_role_id,
            authority_to_update_id,
            operation,
            operation_data,
        )
    }

    fn build_secp256k1_instruction<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_update_id: u32,
        operation: AuthorityUpdateOperation,
        operation_data: Vec<u8>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        payer.append_claimer(&mut accounts);

        // Encode operation type in the first byte of the data
        let mut encoded_data = Vec::new();
        encoded_data.push(operation as u8);
        encoded_data.extend_from_slice(&operation_data);

        let args = UpdateAuthorityV1Args::new(
            acting_role_id,
            authority_to_update_id,
            encoded_data.len() as u16,
            0, // num_actions will be calculated by the program
        );
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let mut signature_bytes = Vec::new();
        signature_bytes.extend_from_slice(arg_bytes);
        signature_bytes.extend_from_slice(&encoded_data);
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            &signature_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &encoded_data, &authority_payload].concat(),
        })
    }

    /// Update authority using Secp256r1 signature.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_update_id: u32,
        update_data: UpdateAuthorityData,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let (operation, operation_data) = update_data.to_operation_and_data()?;
        Self::build_secp256r1_instruction(
            swig_account,
            payer,
            authority_payload_fn,
            current_slot,
            counter,
            acting_role_id,
            authority_to_update_id,
            operation,
            operation_data,
            public_key,
        )
    }

    fn build_secp256r1_instruction<F>(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        acting_role_id: u32,
        authority_to_update_id: u32,
        operation: AuthorityUpdateOperation,
        operation_data: Vec<u8>,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        payer.append_claimer(&mut accounts);

        // Encode operation type in the first byte of the data
        let mut encoded_data = Vec::new();
        encoded_data.push(operation as u8);
        encoded_data.extend_from_slice(&operation_data);

        let args = UpdateAuthorityV1Args::new(
            acting_role_id,
            authority_to_update_id,
            encoded_data.len() as u16,
            0, // num_actions will be calculated by the program
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let mut data_to_be_signed_bytes = Vec::new();
        data_to_be_signed_bytes.extend_from_slice(args_bytes);
        data_to_be_signed_bytes.extend_from_slice(&encoded_data);
        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            &data_to_be_signed_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &encoded_data, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        authority_to_update_id: u32,
        update_data: UpdateAuthorityData,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));
        payer.append_claimer(&mut accounts);

        let (operation, operation_data) = update_data.to_operation_and_data()?;

        // Encode operation type in the first byte of the data
        let mut encoded_data = Vec::new();
        encoded_data.push(operation as u8);
        encoded_data.extend_from_slice(&operation_data);

        let args = UpdateAuthorityV1Args::new(
            acting_role_id,
            authority_to_update_id,
            encoded_data.len() as u16,
            0, // num_actions will be calculated by the program
        );
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &encoded_data, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: impl Into<AuthorityRentAccounts>,
        preceding_instruction: Instruction,
        acting_role_id: u32,
        authority_to_update_id: u32,
        update_data: UpdateAuthorityData,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let payer = payer.into();
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));
        payer.append_claimer(&mut accounts);

        let (operation, operation_data) = update_data.to_operation_and_data()?;

        let mut encoded_data = Vec::new();
        encoded_data.push(operation as u8);
        encoded_data.extend_from_slice(&operation_data);

        let args = UpdateAuthorityV1Args::new(
            acting_role_id,
            authority_to_update_id,
            encoded_data.len() as u16,
            0,
        );
        let arg_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [arg_bytes, &encoded_data, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

pub struct CreateSessionInstruction;

impl CreateSessionInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        role_id: u32,
        session_key: Pubkey,
        session_duration: u64,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(authority, true),
        ];

        let create_session_args =
            CreateSessionV1Args::new(role_id, session_duration, session_key.to_bytes());
        let args_bytes = create_session_args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &[2]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        session_key: Pubkey,
        session_duration: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let create_session_args =
            CreateSessionV1Args::new(role_id, session_duration, session_key.to_bytes());
        let args_bytes = create_session_args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        session_key: Pubkey,
        session_duration: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let create_session_args =
            CreateSessionV1Args::new(role_id, session_duration, session_key.to_bytes());
        let args_bytes = create_session_args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        session_duration: u64,
        session_key: Pubkey,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let create_session_args =
            CreateSessionV1Args::new(role_id, session_duration, session_key.to_bytes());
        let args_bytes = create_session_args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        session_duration: u64,
        session_key: Pubkey,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let create_session_args =
            CreateSessionV1Args::new(role_id, session_duration, session_key.to_bytes());
        let args_bytes = create_session_args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: Pubkey::from(swig::ID),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

// Sub-account instruction structures
pub struct CreateSubAccountInstruction;

impl CreateSubAccountInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        role_id: u32,
        sub_account_bump: u8,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let args = CreateSubAccountV1Args::new(role_id, sub_account_bump);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[4]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        role_id: u32,
        sub_account_bump: u8,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = CreateSubAccountV1Args::new(role_id, sub_account_bump);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        role_id: u32,
        sub_account_bump: u8,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let args = CreateSubAccountV1Args::new(role_id, sub_account_bump);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        role_id: u32,
        sub_account_bump: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = CreateSubAccountV1Args::new(role_id, sub_account_bump);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        role_id: u32,
        sub_account_bump: u8,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = CreateSubAccountV1Args::new(role_id, sub_account_bump);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

pub struct WithdrawFromSubAccountInstruction;

impl WithdrawFromSubAccountInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(authority, true),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[3]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_token_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        sub_account_token: Pubkey,
        swig_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(authority, true),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(sub_account_token, false),
            AccountMeta::new(swig_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[3]].concat(),
        })
    }

    pub fn new_token_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        sub_account_token: Pubkey,
        swig_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(sub_account_token, false),
            AccountMeta::new(swig_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        amount: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_token_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        sub_account_token: Pubkey,
        swig_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        amount: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(sub_account_token, false),
            AccountMeta::new(swig_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_token_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        sub_account_token: Pubkey,
        swig_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        amount: u64,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(sub_account_token, false),
            AccountMeta::new(swig_token, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        amount: u64,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_token_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        sub_account_token: Pubkey,
        swig_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        amount: u64,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(sub_account_token, false),
            AccountMeta::new(swig_token, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = WithdrawFromSubAccountV1Args::new(role_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

pub struct SubAccountSignInstruction;

impl SubAccountSignInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        sub_account: Pubkey,
        authority: Pubkey,
        role_id: u32,
        instructions: Vec<Instruction>,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new_readonly(swig_account, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV1Args::new(role_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &[3]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        sub_account: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        instructions: Vec<Instruction>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new_readonly(swig_account, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV1Args::new(role_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            &ix_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        sub_account: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        instructions: Vec<Instruction>,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new_readonly(swig_account, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV1Args::new(role_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            &ix_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        sub_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        instructions: Vec<Instruction>,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new_readonly(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV1Args::new(role_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        sub_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        instructions: Vec<Instruction>,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new_readonly(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV1Args::new(role_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

pub struct ToggleSubAccountInstruction;

impl ToggleSubAccountInstruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        role_id: u32,
        auth_role_id: u32,
        enabled: bool,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let args = ToggleSubAccountV1Args::new(role_id, auth_role_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[3]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        role_id: u32,
        auth_role_id: u32,
        enabled: bool,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
        ];

        let args = ToggleSubAccountV1Args::new(role_id, auth_role_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account: Pubkey,
        role_id: u32,
        auth_role_id: u32,
        enabled: bool,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let args = ToggleSubAccountV1Args::new(role_id, auth_role_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        role_id: u32,
        auth_role_id: u32,
        enabled: bool,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
        ];

        // Add instructions sysvar at a stable index
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = ToggleSubAccountV1Args::new(role_id, auth_role_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        sub_account: Pubkey,
        role_id: u32,
        auth_role_id: u32,
        enabled: bool,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(sub_account, false),
        ];

        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_ID, false));

        let args = ToggleSubAccountV1Args::new(role_id, auth_role_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

const TRANSFER_ASSETS_V1_CANONICAL_PREFIX_LEN: usize = 5;
const TRANSFER_ASSETS_V1_SPL_MIGRATION_LEN: usize = 3;

/// One SPL-token migration appended to a `TransferAssetsV1` instruction.
///
/// Builders encode each migration as a writable source account, a writable
/// destination account, and a read-only token program account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferAssetsV1SplMigration {
    pub source: Pubkey,
    pub destination: Pubkey,
    pub token_program: Pubkey,
}

impl TransferAssetsV1SplMigration {
    pub fn new(source: Pubkey, destination: Pubkey, token_program: Pubkey) -> Self {
        Self {
            source,
            destination,
            token_program,
        }
    }
}

/// Authority-specific builders normalize into this account layout before
/// serializing or signing the instruction.
struct TransferAssetsV1AccountLayout<'a> {
    swig_account: Pubkey,
    swig_wallet_address: Pubkey,
    payer: Pubkey,
    authority_context: AccountMeta,
    spl_migrations: &'a [TransferAssetsV1SplMigration],
}

impl TransferAssetsV1AccountLayout<'_> {
    fn into_accounts(self) -> anyhow::Result<Vec<AccountMeta>> {
        let capacity = self
            .spl_migrations
            .len()
            .checked_mul(TRANSFER_ASSETS_V1_SPL_MIGRATION_LEN)
            .and_then(|tail_len| tail_len.checked_add(TRANSFER_ASSETS_V1_CANONICAL_PREFIX_LEN))
            .ok_or_else(|| anyhow::anyhow!("TransferAssetsV1 account count overflow"))?;
        let mut accounts = Vec::with_capacity(capacity);
        accounts.extend([
            AccountMeta::new(self.swig_account, false),
            AccountMeta::new(self.swig_wallet_address, false),
            AccountMeta::new(self.payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            self.authority_context,
        ]);
        for migration in self.spl_migrations {
            accounts.extend([
                AccountMeta::new(migration.source, false),
                AccountMeta::new(migration.destination, false),
                AccountMeta::new_readonly(migration.token_program, false),
            ]);
        }
        Ok(accounts)
    }
}

pub struct TransferAssetsV1Instruction;

impl TransferAssetsV1Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        role_id: u32,
    ) -> anyhow::Result<Instruction> {
        Self::new_with_ed25519_authority_and_migrations(
            swig_account,
            swig_wallet_address,
            payer,
            authority,
            role_id,
            &[],
        )
    }

    pub fn new_with_ed25519_authority_and_migrations(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        role_id: u32,
        spl_migrations: &[TransferAssetsV1SplMigration],
    ) -> anyhow::Result<Instruction> {
        let accounts = TransferAssetsV1AccountLayout {
            swig_account,
            swig_wallet_address,
            payer,
            authority_context: AccountMeta::new_readonly(authority, true),
            spl_migrations,
        }
        .into_accounts()?;

        let args = TransferAssetsV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[4]].concat(), // Ed25519 authority index
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        Self::new_with_secp256k1_authority_and_migrations(
            swig_account,
            swig_wallet_address,
            payer,
            authority_payload_fn,
            current_slot,
            counter,
            role_id,
            &[],
        )
    }

    pub fn new_with_secp256k1_authority_and_migrations<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        spl_migrations: &[TransferAssetsV1SplMigration],
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = TransferAssetsV1AccountLayout {
            swig_account,
            swig_wallet_address,
            payer,
            // Secp256k1 has no runtime authority account. Shank optional
            // accounts use the invoking program ID as their sentinel.
            authority_context: AccountMeta::new_readonly(program_id(), false),
            spl_migrations,
        }
        .into_accounts()?;

        let args = TransferAssetsV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        Self::new_with_secp256r1_authority_and_migrations(
            swig_account,
            swig_wallet_address,
            payer,
            authority_payload_fn,
            current_slot,
            counter,
            role_id,
            public_key,
            &[],
        )
    }

    pub fn new_with_secp256r1_authority_and_migrations<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        public_key: &[u8; 33],
        spl_migrations: &[TransferAssetsV1SplMigration],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = TransferAssetsV1AccountLayout {
            swig_account,
            swig_wallet_address,
            payer,
            authority_context: AccountMeta::new_readonly(
                solana_sdk::sysvar::instructions::ID,
                false,
            ),
            spl_migrations,
        }
        .into_accounts()?;

        let args = TransferAssetsV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        // Create the main instruction
        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }

    pub fn new_with_program_exec(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::new_with_program_exec_and_migrations(
            swig_account,
            swig_wallet_address,
            payer,
            preceding_instruction,
            role_id,
            &[],
        )
    }

    pub fn new_with_program_exec_and_migrations(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        spl_migrations: &[TransferAssetsV1SplMigration],
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let instruction_sysvar_index = 4;
        let accounts = TransferAssetsV1AccountLayout {
            swig_account,
            swig_wallet_address,
            payer,
            authority_context: AccountMeta::new_readonly(INSTRUCTIONS_ID, false),
            spl_migrations,
        }
        .into_accounts()?;

        let args = TransferAssetsV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, None);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        // Return both instructions - preceding instruction must come first
        Ok(vec![preceding_instruction, main_ix])
    }

    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::new_with_program_exec_ix_index_and_migrations(
            swig_account,
            swig_wallet_address,
            payer,
            preceding_instruction,
            role_id,
            target_ix_index,
            &[],
        )
    }

    pub fn new_with_program_exec_ix_index_and_migrations(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        role_id: u32,
        target_ix_index: u8,
        spl_migrations: &[TransferAssetsV1SplMigration],
    ) -> anyhow::Result<Vec<Instruction>> {
        use solana_sdk::sysvar::instructions::ID as INSTRUCTIONS_ID;

        let instruction_sysvar_index = 4;
        let accounts = TransferAssetsV1AccountLayout {
            swig_account,
            swig_wallet_address,
            payer,
            authority_context: AccountMeta::new_readonly(INSTRUCTIONS_ID, false),
            spl_migrations,
        }
        .into_accounts()?;

        let args = TransferAssetsV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, Some(target_ix_index));

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };

        Ok(vec![preceding_instruction, main_ix])
    }
}

/// Instruction builder for setting an immutable rent claimer on a swig wallet.
pub struct SetRentClaimerV1Instruction;

impl SetRentClaimerV1Instruction {
    /// Create a set rent-claimer instruction with Ed25519 authority.
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        role_id: u32,
        rent_claimer: [u8; 32],
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let args = SetRentClaimerV1Args::new(role_id, rent_claimer);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[3]].concat(),
        })
    }

    /// Create a set rent-claimer instruction with Secp256k1 authority.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        rent_claimer: [u8; 32],
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = SetRentClaimerV1Args::new(role_id, rent_claimer);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Create a set rent-claimer instruction with Secp256r1 authority.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        rent_claimer: [u8; 32],
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let args = SetRentClaimerV1Args::new(role_id, rent_claimer);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }
}

/// Instruction builder for closing a single token account owned by the swig
/// wallet.
pub struct CloseTokenAccountV1Instruction;

impl CloseTokenAccountV1Instruction {
    /// Create a close token account instruction with Ed25519 authority.
    ///
    /// # Arguments
    /// * `swig_account` - The swig wallet account
    /// * `swig_wallet_address` - The swig wallet address PDA
    /// * `authority` - The authority with All, AllButManageAuthority,
    ///   ManageAuthority, or CloseSwigAuthority permission
    /// * `token_account` - The token account to close (must have zero balance)
    /// * `destination` - Where to send the rent
    /// * `token_program` - SPL Token or Token-2022 program
    /// * `role_id` - The role ID of the authority
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority: Pubkey,
        destination: Pubkey,
        token_program: Pubkey,
        token_accounts: Vec<Pubkey>,
        role_id: u32,
    ) -> anyhow::Result<Instruction> {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            // AccountMeta::new(token_account, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let token_account_index = accounts.len();

        let token_account_metas: Vec<AccountMeta> = token_accounts
            .into_iter()
            .map(|t| AccountMeta::new(t, false))
            .collect();

        accounts.extend(token_account_metas);

        let args = CloseTokenAccountV1Args::new(role_id, token_account_index as u16);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[4]].concat(), // Ed25519 authority index
        })
    }

    /// Create a close token account instruction with Secp256k1 authority.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        destination: Pubkey,
        token_program: Pubkey,
        token_accounts: Vec<Pubkey>,
        role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            // AccountMeta::new(token_account, false),
            AccountMeta::new_readonly(token_program, false),
        ];

        let token_account_index = accounts.len();

        let token_account_metas: Vec<AccountMeta> = token_accounts
            .into_iter()
            .map(|t| AccountMeta::new(t, false))
            .collect();

        accounts.extend(token_account_metas);

        let args = CloseTokenAccountV1Args::new(role_id, token_account_index as u16);

        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Create a close token account instruction with Secp256r1 authority.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        destination: Pubkey,
        token_program: Pubkey,
        token_accounts: Vec<Pubkey>,
        role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let token_account_index = accounts.len();

        let token_account_metas: Vec<AccountMeta> = token_accounts
            .into_iter()
            .map(|t| AccountMeta::new(t, false))
            .collect();

        accounts.extend(token_account_metas);

        let args = CloseTokenAccountV1Args::new(role_id, token_account_index as u16);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }
}

/// Instruction builder for closing a swig wallet account.
pub struct CloseSwigV1Instruction;

impl CloseSwigV1Instruction {
    /// Create a close swig instruction with Ed25519 authority.
    ///
    /// # Arguments
    /// * `swig_account` - The swig wallet account to close
    /// * `swig_wallet_address` - The swig wallet address PDA
    /// * `authority` - The authority with All or ManageAuthority permission
    /// * `destination` - Where to send all SOL and rent
    /// * `role_id` - The role ID of the authority
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        authority: Pubkey,
        destination: Pubkey,
        role_id: u32,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];

        let args = CloseSwigV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[4]].concat(), // Ed25519 authority index
        })
    }

    /// Create a close swig instruction with Secp256k1 authority.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        destination: Pubkey,
        role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];

        let args = CloseSwigV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Create a close swig instruction with Secp256r1 authority.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        swig_wallet_address: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        destination: Pubkey,
        role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];

        let args = CloseSwigV1Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };

        Ok(vec![authorization.verification_instruction, main_ix])
    }
}

/// Instruction builder for closing a disabled V1 sub-account.
pub struct CloseSubAccountV1Instruction;

fn optional_rent_claimer_destination_meta(destination: Option<Pubkey>) -> AccountMeta {
    match destination {
        Some(destination) => AccountMeta::new(destination, false),
        None => AccountMeta::new_readonly(program_id(), false),
    }
}

impl CloseSubAccountV1Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        authority: Pubkey,
        auth_role_id: u32,
        sub_account_role_id: u32,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let args = CloseSubAccountV1Args::new(auth_role_id, sub_account_role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[6]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        auth_role_id: u32,
        sub_account_role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = CloseSubAccountV1Args::new(auth_role_id, sub_account_role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        auth_role_id: u32,
        sub_account_role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let args = CloseSubAccountV1Args::new(auth_role_id, sub_account_role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

/// Instruction builder for closing a disabled V2 state/asset PDA pair.
pub struct CloseSubAccountV2Instruction;

impl CloseSubAccountV2Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        authority: Pubkey,
        auth_role_id: u32,
        subacc_id: u32,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let args = CloseSubAccountV2Args::new(auth_role_id, subacc_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[7]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        auth_role_id: u32,
        subacc_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = CloseSubAccountV2Args::new(auth_role_id, subacc_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer_destination: Option<Pubkey>,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        auth_role_id: u32,
        subacc_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            optional_rent_claimer_destination_meta(rent_claimer_destination),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let args = CloseSubAccountV2Args::new(auth_role_id, subacc_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

/// Instruction builders for V2 sub-accounts (Ed25519, Secp256k1, Secp256r1).
///
/// The authority-payload construction mirrors the V1 builders: Ed25519 appends
/// the signer account index; Secp256k1 appends `slot ++ counter ++ signature`;
/// Secp256r1 emits a precompile verify instruction plus a `slot ++ counter ++
/// sysvar_index` payload.
pub struct CreateSubAccountV2Instruction;

impl CreateSubAccountV2Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        role_id: u32,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let args = CreateSubAccountV2Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        // Ed25519 authority payload is the index of the authority signer account.
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[5]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        role_id: u32,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = CreateSubAccountV2Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        role_id: u32,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let args = CreateSubAccountV2Args::new(role_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

pub struct ToggleSubAccountV2Instruction;

impl ToggleSubAccountV2Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        auth_role_id: u32,
        subacc_id: u32,
        enabled: bool,
    ) -> anyhow::Result<Instruction> {
        // The payer is writable to match the instruction's declared accounts and
        // the Secp variants below. Those cannot use `new_readonly`: the signed
        // account payload is built from these metas client-side but rebuilt from
        // the runtime `AccountInfo` on-chain, and a fee-paying account is always
        // writable at runtime, so the two would disagree.
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let args = ToggleSubAccountV2Args::new(auth_role_id, subacc_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[3]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        auth_role_id: u32,
        subacc_id: u32,
        enabled: bool,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
        ];
        let args = ToggleSubAccountV2Args::new(auth_role_id, subacc_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        auth_role_id: u32,
        subacc_id: u32,
        enabled: bool,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new(sub_account_state, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let args = ToggleSubAccountV2Args::new(auth_role_id, subacc_id, enabled);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

pub struct SubAccountSignV2Instruction;

impl SubAccountSignV2Instruction {
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        authority: Pubkey,
        role_id: u32,
        subacc_id: u32,
        instructions: Vec<Instruction>,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(authority, true),
        ];
        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV2Args::new(role_id, subacc_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &[4]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        subacc_id: u32,
        instructions: Vec<Instruction>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV2Args::new(role_id, subacc_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let data_payload = [args_bytes, &ix_bytes].concat();
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            &data_payload,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &ix_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        role_id: u32,
        subacc_id: u32,
        instructions: Vec<Instruction>,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
        ];
        let (accounts, ixs) =
            compact_instructions_sub_account(swig_account, sub_account, accounts, instructions)?;
        let ix_bytes = ixs.into_bytes()?;
        let instruction_payload_len = u16::try_from(ix_bytes.len())?;
        let args = SubAccountSignV2Args::new(role_id, subacc_id, instruction_payload_len);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let data_prefix = [args_bytes, &ix_bytes].concat();
        authority::secp256r1::build_instructions(
            accounts,
            &data_prefix,
            &data_prefix,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

pub struct WithdrawFromSubAccountV2Instruction;

impl WithdrawFromSubAccountV2Instruction {
    /// Builds a SOL withdrawal.
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(authority, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        // Authority context (the Ed25519 signer) is at index 5.
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[5]].concat(),
        })
    }

    /// Builds a token withdrawal with all token accounts included before the
    /// instruction is signed.
    #[allow(clippy::too_many_arguments)]
    pub fn new_token_with_ed25519_authority(
        swig_account: Pubkey,
        authority: Pubkey,
        payer: Pubkey,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        source_token: Pubkey,
        destination_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction> {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(authority, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(source_token, false),
            AccountMeta::new(destination_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[5]].concat(),
        })
    }

    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            // authority_context placeholder for Secp256k1
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Builds a Secp256k1 token withdrawal. Token accounts are part of the
    /// authenticated account payload and cannot be appended after signing.
    #[allow(clippy::too_many_arguments)]
    pub fn new_token_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        source_token: Pubkey,
        destination_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(source_token, false),
            AccountMeta::new(destination_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;
        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            // authority_context is the instructions sysvar for Secp256r1 (index 5)
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }

    /// Builds a Secp256r1 token withdrawal. Token accounts are part of the
    /// authenticated account payload and cannot be appended after signing.
    #[allow(clippy::too_many_arguments)]
    pub fn new_token_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        sub_account_state: Pubkey,
        sub_account: Pubkey,
        swig_wallet_address: Pubkey,
        source_token: Pubkey,
        destination_token: Pubkey,
        token_program: Pubkey,
        role_id: u32,
        subacc_id: u32,
        amount: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(sub_account_state, false),
            AccountMeta::new(sub_account, false),
            AccountMeta::new(swig_wallet_address, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new(source_token, false),
            AccountMeta::new(destination_token, false),
            AccountMeta::new_readonly(token_program, false),
        ];
        let args = WithdrawFromSubAccountV2Args::new(role_id, subacc_id, amount);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;
        authority::secp256r1::build_instructions(
            accounts,
            args_bytes,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_inner_instruction() -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: Vec::new(),
            data: vec![1, 2, 3],
        }
    }

    #[test]
    fn sign_v2_rejects_compact_payload_larger_than_u16() {
        let inner_instruction = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: Vec::new(),
            data: vec![0; usize::from(u16::MAX)],
        };

        assert!(SignV2Instruction::new_ed25519(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            inner_instruction,
            0,
        )
        .is_err());
    }

    #[test]
    fn program_exec_reserves_account_for_instructions_sysvar() {
        fn inner_instruction(account_count: usize) -> Instruction {
            Instruction {
                program_id: Pubkey::new_unique(),
                accounts: (0..account_count)
                    .map(|_| AccountMeta::new_readonly(Pubkey::new_unique(), false))
                    .collect(),
                data: Vec::new(),
            }
        }

        let swig_account = Pubkey::new_unique();
        let swig_wallet_address = Pubkey::new_unique();
        let payer = Pubkey::new_unique();

        let instructions = SignV2Instruction::new_program_exec(
            swig_account,
            swig_wallet_address,
            payer,
            test_inner_instruction(),
            inner_instruction(249),
            0,
        )
        .unwrap();
        assert_eq!(instructions[1].accounts.len(), MAX_ACCOUNTS);

        let error = SignV2Instruction::new_program_exec(
            swig_account,
            swig_wallet_address,
            payer,
            test_inner_instruction(),
            inner_instruction(250),
            0,
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<CompactInstructionError>(),
            Some(&CompactInstructionError::TooManyAccounts)
        );

        let instructions = SignV2Instruction::new_program_exec_with_ix_index(
            swig_account,
            swig_wallet_address,
            payer,
            test_inner_instruction(),
            inner_instruction(249),
            0,
            0,
        )
        .unwrap();
        assert_eq!(instructions[1].accounts.len(), MAX_ACCOUNTS);

        let error = SignV2Instruction::new_program_exec_with_ix_index(
            swig_account,
            swig_wallet_address,
            payer,
            test_inner_instruction(),
            inner_instruction(250),
            0,
            0,
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<CompactInstructionError>(),
            Some(&CompactInstructionError::TooManyAccounts)
        );
    }

    #[test]
    fn oracle_limit_tail_fits_within_max_accounts() {
        fn inner_instruction(account_count: usize) -> Instruction {
            Instruction {
                program_id: Pubkey::new_unique(),
                accounts: (0..account_count)
                    .map(|_| AccountMeta::new_readonly(Pubkey::new_unique(), false))
                    .collect(),
                data: Vec::new(),
            }
        }

        let oracle_limit = OracleLimitAccounts {
            developer_account: Pubkey::new_unique(),
            developer_signer: Pubkey::new_unique(),
            developer_signer_writable: false,
        };
        let sign = |account_count: usize| {
            SignV2Instruction::new_ed25519_with_oracle_limit(
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                Pubkey::new_unique(),
                inner_instruction(account_count),
                0,
                &[],
                &oracle_limit,
            )
        };

        let instruction = sign(247).unwrap();
        let tail: Vec<Pubkey> = instruction.accounts[MAX_ACCOUNTS - 3..]
            .iter()
            .map(|account| account.pubkey)
            .collect();
        assert_eq!(instruction.accounts.len(), MAX_ACCOUNTS);
        assert_eq!(
            tail,
            [
                solana_sdk::sysvar::instructions::ID,
                oracle_limit.developer_account,
                oracle_limit.developer_signer,
            ]
        );

        let error = sign(248).unwrap_err();
        assert_eq!(
            error.downcast_ref::<CompactInstructionError>(),
            Some(&CompactInstructionError::TooManyAccounts)
        );
    }

    #[test]
    fn oracle_limit_developer_signer_metas_share_their_flags() {
        let developer_signer = Pubkey::new_unique();
        for developer_signer_writable in [false, true] {
            for inner_writable in [false, true] {
                let oracle_limit = OracleLimitAccounts {
                    developer_account: Pubkey::new_unique(),
                    developer_signer,
                    developer_signer_writable,
                };
                let inner_instruction = Instruction {
                    program_id: Pubkey::new_unique(),
                    accounts: vec![AccountMeta {
                        pubkey: developer_signer,
                        is_signer: false,
                        is_writable: inner_writable,
                    }],
                    data: Vec::new(),
                };
                let secp256k1 = SignV2Instruction::new_secp256k1_with_oracle_limit(
                    Pubkey::new_unique(),
                    Pubkey::new_unique(),
                    |_: &[u8]| [0; 65],
                    0,
                    1,
                    inner_instruction.clone(),
                    0,
                    &[],
                    &oracle_limit,
                )
                .unwrap();
                let secp256r1 = SignV2Instruction::new_secp256r1_with_oracle_limit(
                    Pubkey::new_unique(),
                    Pubkey::new_unique(),
                    |_: &[u8]| [0; 64],
                    0,
                    1,
                    inner_instruction,
                    0,
                    &[0; 33],
                    &[],
                    &oracle_limit,
                )
                .unwrap();
                for accounts in [&secp256k1.accounts, &secp256r1[1].accounts] {
                    let flags: Vec<(bool, bool)> = accounts
                        .iter()
                        .filter(|account| account.pubkey == developer_signer)
                        .map(|account| (account.is_signer, account.is_writable))
                        .collect();
                    assert_eq!(
                        flags,
                        [(true, developer_signer_writable || inner_writable); 2]
                    );
                }
            }
        }
    }

    #[test]
    fn sub_account_sign_rejects_compact_payload_larger_than_u16() {
        let inner_instruction = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: Vec::new(),
            data: vec![0; usize::from(u16::MAX)],
        };

        assert!(SubAccountSignInstruction::new_with_ed25519_authority(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            0,
            vec![inner_instruction.clone()],
        )
        .is_err());

        assert!(SubAccountSignV2Instruction::new_with_ed25519_authority(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            0,
            0,
            vec![inner_instruction],
        )
        .is_err());
    }

    #[test]
    fn sub_account_sign_v2_secp_payloads_bind_role_id() {
        let swig = Pubkey::new_unique();
        let state = Pubkey::new_unique();
        let asset = Pubkey::new_unique();

        let mut k1_role_1 = [0u8; 32];
        SubAccountSignV2Instruction::new_with_secp256k1_authority(
            swig,
            state,
            asset,
            |payload| {
                k1_role_1.copy_from_slice(payload);
                [0u8; 65]
            },
            10,
            1,
            1,
            0,
            vec![test_inner_instruction()],
        )
        .unwrap();

        let mut k1_role_2 = [0u8; 32];
        SubAccountSignV2Instruction::new_with_secp256k1_authority(
            swig,
            state,
            asset,
            |payload| {
                k1_role_2.copy_from_slice(payload);
                [0u8; 65]
            },
            10,
            1,
            2,
            0,
            vec![test_inner_instruction()],
        )
        .unwrap();
        assert_ne!(k1_role_1, k1_role_2);

        let public_key = [2u8; 33];
        let mut r1_role_1 = [0u8; 32];
        SubAccountSignV2Instruction::new_with_secp256r1_authority(
            swig,
            state,
            asset,
            |payload| {
                r1_role_1.copy_from_slice(payload);
                [0u8; 64]
            },
            10,
            1,
            1,
            0,
            vec![test_inner_instruction()],
            &public_key,
        )
        .unwrap();

        let mut r1_role_2 = [0u8; 32];
        SubAccountSignV2Instruction::new_with_secp256r1_authority(
            swig,
            state,
            asset,
            |payload| {
                r1_role_2.copy_from_slice(payload);
                [0u8; 64]
            },
            10,
            1,
            2,
            0,
            vec![test_inner_instruction()],
            &public_key,
        )
        .unwrap();
        assert_ne!(r1_role_1, r1_role_2);
    }

    #[test]
    fn toggle_sub_account_v2_secp_payer_is_writable() {
        let swig = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let state = Pubkey::new_unique();

        let k1 = ToggleSubAccountV2Instruction::new_with_secp256k1_authority(
            swig,
            payer,
            |_| [0u8; 65],
            10,
            1,
            state,
            1,
            0,
            false,
        )
        .unwrap();
        assert!(k1.accounts[1].is_writable);

        let r1 = ToggleSubAccountV2Instruction::new_with_secp256r1_authority(
            swig,
            payer,
            |_| [0u8; 64],
            10,
            1,
            state,
            1,
            0,
            false,
            &[2u8; 33],
        )
        .unwrap();
        assert!(r1[1].accounts[1].is_writable);
    }

    fn assert_transfer_assets_layout(
        instruction: &Instruction,
        swig: Pubkey,
        wallet: Pubkey,
        payer: Pubkey,
        authority_context: AccountMeta,
        migration: TransferAssetsV1SplMigration,
    ) {
        assert_eq!(
            instruction.accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(solana_system_interface::program::ID, false),
                authority_context,
                AccountMeta::new(migration.source, false),
                AccountMeta::new(migration.destination, false),
                AccountMeta::new_readonly(migration.token_program, false),
            ]
        );
    }

    #[test]
    fn transfer_assets_v1_builders_normalize_before_authentication() {
        let swig = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let migration = TransferAssetsV1SplMigration::new(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );

        let ed25519 = TransferAssetsV1Instruction::new_with_ed25519_authority_and_migrations(
            swig,
            wallet,
            payer,
            authority,
            0,
            &[migration],
        )
        .unwrap();
        assert_transfer_assets_layout(
            &ed25519,
            swig,
            wallet,
            payer,
            AccountMeta::new_readonly(authority, true),
            migration,
        );

        let mut k1_payload_with_migration = [0u8; 32];
        let secp256k1 = TransferAssetsV1Instruction::new_with_secp256k1_authority_and_migrations(
            swig,
            wallet,
            payer,
            |payload| {
                k1_payload_with_migration.copy_from_slice(payload);
                [0u8; 65]
            },
            10,
            1,
            0,
            &[migration],
        )
        .unwrap();
        assert_transfer_assets_layout(
            &secp256k1,
            swig,
            wallet,
            payer,
            AccountMeta::new_readonly(program_id(), false),
            migration,
        );
        let k1_authority_payload = &secp256k1.data[TransferAssetsV1Args::LEN..];
        assert_eq!(k1_authority_payload.len(), 77);
        assert_eq!(&k1_authority_payload[..8], &10u64.to_le_bytes());
        assert_eq!(&k1_authority_payload[8..12], &1u32.to_le_bytes());

        let mut k1_payload_without_migration = [0u8; 32];
        let secp256k1_without_migration =
            TransferAssetsV1Instruction::new_with_secp256k1_authority(
                swig,
                wallet,
                payer,
                |payload| {
                    k1_payload_without_migration.copy_from_slice(payload);
                    [0u8; 65]
                },
                10,
                1,
                0,
            )
            .unwrap();
        assert_eq!(secp256k1_without_migration.accounts.len(), 5);
        assert_eq!(
            secp256k1_without_migration.accounts[4],
            AccountMeta::new_readonly(program_id(), false)
        );
        assert_ne!(k1_payload_with_migration, k1_payload_without_migration);

        let mut r1_payload_with_migration = [0u8; 32];
        let secp256r1 = TransferAssetsV1Instruction::new_with_secp256r1_authority_and_migrations(
            swig,
            wallet,
            payer,
            |payload| {
                r1_payload_with_migration.copy_from_slice(payload);
                [0u8; 64]
            },
            10,
            1,
            0,
            &[2u8; 33],
            &[migration],
        )
        .unwrap();
        assert_transfer_assets_layout(
            &secp256r1[1],
            swig,
            wallet,
            payer,
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            migration,
        );
        let r1_authority_payload = &secp256r1[1].data[TransferAssetsV1Args::LEN..];
        assert_eq!(r1_authority_payload.len(), 17);
        assert_eq!(&r1_authority_payload[..8], &10u64.to_le_bytes());
        assert_eq!(&r1_authority_payload[8..12], &1u32.to_le_bytes());
        assert_eq!(r1_authority_payload[12], 4);
        assert_eq!(&r1_authority_payload[13..17], &[0u8; 4]);

        let mut r1_payload_without_migration = [0u8; 32];
        TransferAssetsV1Instruction::new_with_secp256r1_authority(
            swig,
            wallet,
            payer,
            |payload| {
                r1_payload_without_migration.copy_from_slice(payload);
                [0u8; 64]
            },
            10,
            1,
            0,
            &[2u8; 33],
        )
        .unwrap();
        assert_ne!(r1_payload_with_migration, r1_payload_without_migration);

        let program_exec = TransferAssetsV1Instruction::new_with_program_exec_and_migrations(
            swig,
            wallet,
            payer,
            test_inner_instruction(),
            0,
            &[migration],
        )
        .unwrap();
        assert_transfer_assets_layout(
            &program_exec[1],
            swig,
            wallet,
            payer,
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            migration,
        );

        let program_exec_ix_index =
            TransferAssetsV1Instruction::new_with_program_exec_ix_index_and_migrations(
                swig,
                wallet,
                payer,
                test_inner_instruction(),
                0,
                0,
                &[migration],
            )
            .unwrap();
        assert_transfer_assets_layout(
            &program_exec_ix_index[1],
            swig,
            wallet,
            payer,
            AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            migration,
        );

        let program_exec = TransferAssetsV1Instruction::new_with_program_exec(
            swig,
            wallet,
            payer,
            test_inner_instruction(),
            0,
        )
        .unwrap();
        assert_eq!(
            program_exec[1].accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(solana_system_interface::program::ID, false),
                AccountMeta::new_readonly(solana_sdk::sysvar::instructions::ID, false),
            ]
        );
    }

    #[test]
    fn authorization_lock_builders_put_config_and_wallet_first() {
        let swig = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let asset = Pubkey::new_unique();
        let claimer = Pubkey::new_unique();
        let mint = Pubkey::new_unique().to_bytes();
        let system = solana_system_interface::program::ID;
        let sysvar = solana_sdk::sysvar::instructions::ID;

        let add = AddAuthorizationLockV1Instruction::new_with_ed25519_authority(
            swig, payer, authority, wallet, asset, 1, mint, 10, 100,
        )
        .unwrap();
        assert_eq!(
            add.accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new_readonly(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(system, false),
                AccountMeta::new_readonly(asset, false),
                AccountMeta::new_readonly(Pubkey::new_from_array(mint), false),
                AccountMeta::new_readonly(authority, true),
            ]
        );
        assert_eq!(*add.data.last().unwrap(), 6);

        let add = AddAuthorizationLockV1Instruction::new_with_program_exec_ix_index(
            swig,
            payer,
            test_inner_instruction(),
            wallet,
            wallet,
            1,
            [0; 32],
            10,
            100,
            0,
        )
        .unwrap();
        assert_eq!(
            add[1].accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new_readonly(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(system, false),
                AccountMeta::new_readonly(wallet, false),
                AccountMeta::new_readonly(sysvar, false),
            ]
        );
        assert_eq!(&add[1].data[AddAuthorizationLockV1Args::LEN..], &[5, 0]);

        let remove = RemoveAuthorizationLockV1Instruction::new_with_ed25519_authority(
            swig,
            payer,
            authority,
            wallet,
            1,
            0,
            Some(claimer),
        )
        .unwrap();
        assert_eq!(
            remove.accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new_readonly(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(system, false),
                AccountMeta::new(claimer, false),
                AccountMeta::new_readonly(authority, true),
            ]
        );
        assert_eq!(*remove.data.last().unwrap(), 5);

        let remove = RemoveAuthorizationLockV1Instruction::new_with_program_exec(
            swig,
            payer,
            test_inner_instruction(),
            wallet,
            1,
            0,
            None,
        )
        .unwrap();
        assert_eq!(
            remove[1].accounts,
            vec![
                AccountMeta::new(swig, false),
                AccountMeta::new_readonly(wallet, false),
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(system, false),
                AccountMeta::new_readonly(sysvar, false),
            ]
        );
        assert_eq!(&remove[1].data[RemoveAuthorizationLockV1Args::LEN..], &[4]);
    }
}

/// Instruction builders for authorization locks.
///
/// A lock reserves `amount` of `asset_account` until `expiry_slot`. For native
/// SOL pass the swig wallet address as the asset account and an all-zero mint;
/// for tokens pass a token account owned by the swig wallet address and its
/// mint.
///
/// Account layout: swig, swig wallet address, payer, system program, asset
/// account, then the mint for token locks, then authority accounts.
pub struct AddAuthorizationLockV1Instruction;

impl AddAuthorizationLockV1Instruction {
    /// Token locks also pass the mint, which Token-2022 locks require so the
    /// program can reject mints with a permanent delegate.
    fn accounts(
        swig_account: Pubkey,
        payer: Pubkey,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        mint: [u8; 32],
    ) -> Vec<AccountMeta> {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(swig_wallet_address, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(asset_account, false),
        ];
        if mint != [0u8; 32] {
            accounts.push(AccountMeta::new_readonly(
                Pubkey::new_from_array(mint),
                false,
            ));
        }
        accounts
    }

    /// Create an add-lock instruction signed by an Ed25519 authority.
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
    ) -> anyhow::Result<Instruction> {
        let mut accounts = Self::accounts(
            swig_account,
            payer,
            swig_wallet_address,
            asset_account,
            mint,
        );
        let authority_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(authority, true));

        let args = AddAuthorizationLockV1Args::new(
            acting_role_id,
            asset_account.to_bytes(),
            mint,
            amount,
            expiry_slot,
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[authority_index]].concat(),
        })
    }

    /// Create an add-lock instruction signed by a Secp256k1 authority.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = Self::accounts(
            swig_account,
            payer,
            swig_wallet_address,
            asset_account,
            mint,
        );
        let args = AddAuthorizationLockV1Args::new(
            acting_role_id,
            asset_account.to_bytes(),
            mint,
            amount,
            expiry_slot,
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Create an add-lock instruction signed by a Secp256r1 authority. Returns
    /// the precompile verification instruction followed by the lock instruction.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let mut accounts = Self::accounts(
            swig_account,
            payer,
            swig_wallet_address,
            asset_account,
            mint,
        );
        accounts.push(AccountMeta::new_readonly(
            solana_sdk::sysvar::instructions::ID,
            false,
        ));
        let args = AddAuthorizationLockV1Args::new(
            acting_role_id,
            asset_account.to_bytes(),
            mint,
            amount,
            expiry_slot,
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };
        Ok(vec![authorization.verification_instruction, main_ix])
    }

    /// Create an add-lock instruction authorized by a ProgramExec authority.
    /// The preceding instruction must pass the swig and the swig wallet
    /// address as its first two accounts.
    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::program_exec(
            swig_account,
            payer,
            preceding_instruction,
            swig_wallet_address,
            asset_account,
            acting_role_id,
            mint,
            amount,
            expiry_slot,
            None,
        )
    }

    /// Like [`Self::new_with_program_exec`], but authenticates against the
    /// transaction instruction at `target_ix_index`.
    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::program_exec(
            swig_account,
            payer,
            preceding_instruction,
            swig_wallet_address,
            asset_account,
            acting_role_id,
            mint,
            amount,
            expiry_slot,
            Some(target_ix_index),
        )
    }

    fn program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        asset_account: Pubkey,
        acting_role_id: u32,
        mint: [u8; 32],
        amount: u64,
        expiry_slot: u64,
        target_ix_index: Option<u8>,
    ) -> anyhow::Result<Vec<Instruction>> {
        let mut accounts = Self::accounts(
            swig_account,
            payer,
            swig_wallet_address,
            asset_account,
            mint,
        );
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(
            solana_sdk::sysvar::instructions::ID,
            false,
        ));

        let args = AddAuthorizationLockV1Args::new(
            acting_role_id,
            asset_account.to_bytes(),
            mint,
            amount,
            expiry_slot,
        );
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, target_ix_index);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };
        Ok(vec![preceding_instruction, main_ix])
    }
}

/// Instruction builders for releasing or pruning an authorization lock.
///
/// Account layout: swig, swig wallet address, payer, system program, then the
/// rent claimer when one is configured, then authority accounts.
pub struct RemoveAuthorizationLockV1Instruction;

impl RemoveAuthorizationLockV1Instruction {
    fn accounts(
        swig_account: Pubkey,
        payer: Pubkey,
        swig_wallet_address: Pubkey,
        rent_claimer: Option<Pubkey>,
    ) -> Vec<AccountMeta> {
        let mut accounts = vec![
            AccountMeta::new(swig_account, false),
            AccountMeta::new_readonly(swig_wallet_address, false),
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
        ];
        if let Some(rent_claimer) = rent_claimer {
            accounts.push(AccountMeta::new(rent_claimer, false));
        }
        accounts
    }

    /// Create a remove-lock instruction signed by an Ed25519 authority. Pass
    /// the wallet's rent claimer when one is configured.
    pub fn new_with_ed25519_authority(
        swig_account: Pubkey,
        payer: Pubkey,
        authority: Pubkey,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
    ) -> anyhow::Result<Instruction> {
        let mut accounts = Self::accounts(swig_account, payer, swig_wallet_address, rent_claimer);
        let authority_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(authority, true));

        let args = RemoveAuthorizationLockV1Args::new(acting_role_id, lock_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &[authority_index]].concat(),
        })
    }

    /// Create a remove-lock instruction signed by a Secp256k1 authority.
    pub fn new_with_secp256k1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
    ) -> anyhow::Result<Instruction>
    where
        F: FnMut(&[u8]) -> [u8; 65],
    {
        let accounts = Self::accounts(swig_account, payer, swig_wallet_address, rent_claimer);
        let args = RemoveAuthorizationLockV1Args::new(acting_role_id, lock_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload = authority::secp256k1::build_authority_payload(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
        )?;

        Ok(Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        })
    }

    /// Create a remove-lock instruction signed by a Secp256r1 authority.
    pub fn new_with_secp256r1_authority<F>(
        swig_account: Pubkey,
        payer: Pubkey,
        mut authority_payload_fn: F,
        current_slot: u64,
        counter: u32,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
        public_key: &[u8; 33],
    ) -> anyhow::Result<Vec<Instruction>>
    where
        F: FnMut(&[u8]) -> [u8; 64],
    {
        let mut accounts = Self::accounts(swig_account, payer, swig_wallet_address, rent_claimer);
        accounts.push(AccountMeta::new_readonly(
            solana_sdk::sysvar::instructions::ID,
            false,
        ));
        let args = RemoveAuthorizationLockV1Args::new(acting_role_id, lock_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authorization = authority::secp256r1::build_authorization(
            &accounts,
            args_bytes,
            current_slot,
            counter,
            &mut authority_payload_fn,
            public_key,
        )?;

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authorization.authority_payload].concat(),
        };
        Ok(vec![authorization.verification_instruction, main_ix])
    }

    /// Create a remove-lock instruction authorized by a ProgramExec authority.
    /// The preceding instruction must pass the swig and the swig wallet
    /// address as its first two accounts.
    pub fn new_with_program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::program_exec(
            swig_account,
            payer,
            preceding_instruction,
            swig_wallet_address,
            acting_role_id,
            lock_id,
            rent_claimer,
            None,
        )
    }

    /// Like [`Self::new_with_program_exec`], but authenticates against the
    /// transaction instruction at `target_ix_index`.
    pub fn new_with_program_exec_ix_index(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
        target_ix_index: u8,
    ) -> anyhow::Result<Vec<Instruction>> {
        Self::program_exec(
            swig_account,
            payer,
            preceding_instruction,
            swig_wallet_address,
            acting_role_id,
            lock_id,
            rent_claimer,
            Some(target_ix_index),
        )
    }

    fn program_exec(
        swig_account: Pubkey,
        payer: Pubkey,
        preceding_instruction: Instruction,
        swig_wallet_address: Pubkey,
        acting_role_id: u32,
        lock_id: u32,
        rent_claimer: Option<Pubkey>,
        target_ix_index: Option<u8>,
    ) -> anyhow::Result<Vec<Instruction>> {
        let mut accounts = Self::accounts(swig_account, payer, swig_wallet_address, rent_claimer);
        let instruction_sysvar_index = accounts.len() as u8;
        accounts.push(AccountMeta::new_readonly(
            solana_sdk::sysvar::instructions::ID,
            false,
        ));

        let args = RemoveAuthorizationLockV1Args::new(acting_role_id, lock_id);
        let args_bytes = args
            .into_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize args {:?}", e))?;

        let authority_payload =
            build_program_exec_authority_payload(instruction_sysvar_index, target_ix_index);

        let main_ix = Instruction {
            program_id: program_id(),
            accounts,
            data: [args_bytes, &authority_payload].concat(),
        };
        Ok(vec![preceding_instruction, main_ix])
    }
}
