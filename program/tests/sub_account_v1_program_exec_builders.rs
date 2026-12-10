#![cfg(not(feature = "program_scope_test"))]

mod common;

use common::*;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm_token::spl_token;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction, InstructionError},
    message::{v0, VersionedMessage},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::{TransactionError, VersionedTransaction},
};
use swig_interface::{
    AuthorityConfig, ClientAction, CreateInstruction, CreateSubAccountInstruction,
    SubAccountSignInstruction, WithdrawFromSubAccountInstruction,
};
use swig_state::{
    action::{all::All, sub_account::SubAccount},
    authority::{programexec::ProgramExecAuthority, AuthorityType},
    swig::{sub_account_seeds, swig_account_seeds, swig_wallet_address_seeds},
};

const APPROVER: Pubkey = Pubkey::from_str_const("BXAu5ZWHnGun2XZjUZ9nqwiZ5dNVmofPGYdMC4rx4qLV");
const PREFIX: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const AMOUNT: u64 = 1000;

struct ProgramExecChild {
    context: SwigTestContext,
    config: Pubkey,
    wallet: Pubkey,
    child: Pubkey,
    approval_state: Pubkey,
}

impl ProgramExecChild {
    fn new() -> anyhow::Result<Self> {
        let mut context = setup_test_context()?;
        context
            .svm
            .add_program_from_file(APPROVER, "../target/deploy/test_program_authority.so")?;
        let approval_state = Pubkey::new_unique();
        context.svm.set_account(
            approval_state,
            Account {
                lamports: 1_000_000,
                data: vec![0],
                owner: APPROVER,
                executable: false,
                rent_epoch: 0,
            },
        )?;
        let id = rand::random::<[u8; 32]>();
        let (config, bump) = Pubkey::find_program_address(&swig_account_seeds(&id), &program_id());
        let (wallet, wallet_bump) = Pubkey::find_program_address(
            &swig_wallet_address_seeds(config.as_ref()),
            &program_id(),
        );
        let (child, child_bump) = Pubkey::find_program_address(
            &sub_account_seeds(&id, &0u32.to_le_bytes()),
            &program_id(),
        );
        let authority = ProgramExecAuthority::create_authority_data(&APPROVER.to_bytes(), &PREFIX);
        let create = CreateInstruction::new(
            config,
            bump,
            context.default_payer.pubkey(),
            wallet,
            wallet_bump,
            AuthorityConfig {
                authority_type: AuthorityType::ProgramExec,
                authority: &authority,
            },
            vec![
                ClientAction::All(All {}),
                ClientAction::SubAccount(SubAccount::new_for_creation()),
            ],
            id,
        )?;
        let mut fixture = Self {
            context,
            config,
            wallet,
            child,
            approval_state,
        };
        fixture.submit(vec![create], None).unwrap();
        let create_child = CreateSubAccountInstruction::new_with_program_exec(
            config,
            fixture.context.default_payer.pubkey(),
            fixture.approval(fixture.context.default_payer.pubkey()),
            child,
            0,
            child_bump,
        )?;
        fixture.submit(create_child, None).unwrap();
        fixture
            .context
            .svm
            .airdrop(&child, 10_000_000)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(fixture)
    }

    fn approval(&self, second_account: Pubkey) -> Instruction {
        Instruction {
            program_id: APPROVER,
            accounts: vec![
                AccountMeta::new_readonly(self.config, false),
                AccountMeta::new_readonly(second_account, false),
                AccountMeta::new_readonly(self.approval_state, false),
                AccountMeta::new_readonly(program_id(), false),
            ],
            data: PREFIX.to_vec(),
        }
    }

    fn submit(
        &mut self,
        instructions: Vec<Instruction>,
        additional_signer: Option<&Keypair>,
    ) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        let message = v0::Message::try_compile(
            &self.context.default_payer.pubkey(),
            &instructions,
            &[],
            self.context.svm.latest_blockhash(),
        )
        .unwrap();
        let mut signers = vec![&self.context.default_payer];
        if let Some(signer) = additional_signer {
            signers.push(signer);
        }
        assert_eq!(
            usize::from(message.header.num_required_signatures),
            signers.len()
        );
        let transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &signers).unwrap();
        self.context.svm.send_transaction(transaction)
    }
}

#[test]
fn program_exec_child_sign_builders_execute_nonzero_transfers() -> anyhow::Result<()> {
    for explicit in [false, true] {
        let mut fixture = ProgramExecChild::new()?;
        let recipient = Pubkey::new_unique();
        fixture
            .context
            .svm
            .airdrop(&recipient, 1_000_000)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let inner =
            solana_system_interface::instruction::transfer(&fixture.child, &recipient, AMOUNT);
        let approval = fixture.approval(fixture.child);
        let mut instructions = if explicit {
            SubAccountSignInstruction::new_with_program_exec_ix_index(
                fixture.config,
                fixture.child,
                fixture.context.default_payer.pubkey(),
                approval,
                0,
                vec![inner],
                0,
            )?
        } else {
            SubAccountSignInstruction::new_with_program_exec(
                fixture.config,
                fixture.child,
                fixture.context.default_payer.pubkey(),
                approval,
                0,
                vec![inner],
            )?
        };
        if explicit {
            instructions.insert(
                1,
                solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(
                    200_000,
                ),
            );
        }
        let config_before = fixture.context.svm.get_account(&fixture.config).unwrap();
        let child_before = fixture.context.svm.get_account(&fixture.child).unwrap();
        let recipient_before = fixture.context.svm.get_account(&recipient).unwrap();
        let mut malformed = instructions.clone();
        malformed.last_mut().unwrap().accounts.insert(
            1,
            AccountMeta::new_readonly(fixture.context.default_payer.pubkey(), true),
        );
        let error = fixture.submit(malformed, None).unwrap_err();
        assert_eq!(
            error.err,
            TransactionError::InstructionError(
                if explicit { 2 } else { 1 },
                InstructionError::Custom(
                    swig_state::SwigAuthenticateError::PermissionDeniedProgramExecInvalidInstruction
                        as u32
                )
            )
        );
        assert_eq!(
            fixture.context.svm.get_account(&fixture.config).unwrap(),
            config_before
        );
        assert_eq!(
            fixture.context.svm.get_account(&fixture.child).unwrap(),
            child_before
        );
        assert_eq!(
            fixture.context.svm.get_account(&recipient).unwrap(),
            recipient_before
        );
        fixture.submit(instructions, None).unwrap();
        assert_eq!(
            fixture
                .context
                .svm
                .get_account(&fixture.child)
                .unwrap()
                .lamports,
            child_before.lamports - AMOUNT
        );
        assert_eq!(
            fixture
                .context
                .svm
                .get_account(&recipient)
                .unwrap()
                .lamports,
            recipient_before.lamports + AMOUNT
        );
        assert_eq!(
            fixture.context.svm.get_account(&fixture.config).unwrap(),
            config_before
        );
    }
    Ok(())
}

#[test]
fn program_exec_withdraw_builders_execute_sol_and_token_with_distinct_payer() -> anyhow::Result<()>
{
    for token in [false, true] {
        for explicit in [false, true] {
            let mut fixture = ProgramExecChild::new()?;
            let payer = Keypair::new();
            fixture
                .context
                .svm
                .airdrop(&payer.pubkey(), 1_000_000)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let mint = setup_mint(&mut fixture.context.svm, &fixture.context.default_payer)?;
            let source = setup_ata(
                &mut fixture.context.svm,
                &mint,
                &fixture.child,
                &fixture.context.default_payer,
            )?;
            let destination = setup_ata(
                &mut fixture.context.svm,
                &mint,
                &fixture.wallet,
                &fixture.context.default_payer,
            )?;
            mint_to(
                &mut fixture.context.svm,
                &mint,
                &fixture.context.default_payer,
                &source,
                10_000,
            )?;
            let approval = fixture.approval(payer.pubkey());
            let mut instructions = match (token, explicit) {
                (false, false) => WithdrawFromSubAccountInstruction::new_with_program_exec(
                    fixture.config,
                    payer.pubkey(),
                    approval,
                    fixture.child,
                    fixture.wallet,
                    0,
                    AMOUNT,
                )?,
                (false, true) => WithdrawFromSubAccountInstruction::new_with_program_exec_ix_index(
                    fixture.config,
                    payer.pubkey(),
                    approval,
                    fixture.child,
                    fixture.wallet,
                    0,
                    AMOUNT,
                    0,
                )?,
                (true, false) => WithdrawFromSubAccountInstruction::new_token_with_program_exec(
                    fixture.config,
                    payer.pubkey(),
                    approval,
                    fixture.child,
                    fixture.wallet,
                    source,
                    destination,
                    spl_token::ID,
                    0,
                    AMOUNT,
                )?,
                (true, true) => {
                    WithdrawFromSubAccountInstruction::new_token_with_program_exec_ix_index(
                        fixture.config,
                        payer.pubkey(),
                        approval,
                        fixture.child,
                        fixture.wallet,
                        source,
                        destination,
                        spl_token::ID,
                        0,
                        AMOUNT,
                        0,
                    )?
                },
            };
            if explicit {
                instructions.insert(1, solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(200_000));
            }
            let tracked = [
                fixture.config,
                fixture.child,
                fixture.wallet,
                source,
                destination,
            ];
            let before = tracked.map(|key| fixture.context.svm.get_account(&key).unwrap());
            let mut malformed = instructions.clone();
            let ix = malformed.last_mut().unwrap();
            ix.accounts.swap(3, 4);
            let error = fixture.submit(malformed, Some(&payer)).unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    if explicit { 2 } else { 1 },
                    InstructionError::Custom(
                        swig::error::SwigError::OwnerMismatchSwigAccount as u32
                    )
                )
            );
            assert_eq!(
                tracked.map(|key| fixture.context.svm.get_account(&key).unwrap()),
                before
            );
            fixture.submit(instructions, Some(&payer)).unwrap();
            if token {
                assert_eq!(
                    spl_token::state::Account::unpack(
                        &fixture.context.svm.get_account(&source).unwrap().data
                    )?
                    .amount,
                    9000
                );
                assert_eq!(
                    spl_token::state::Account::unpack(
                        &fixture.context.svm.get_account(&destination).unwrap().data
                    )?
                    .amount,
                    AMOUNT
                );
            } else {
                assert_eq!(
                    fixture
                        .context
                        .svm
                        .get_account(&fixture.child)
                        .unwrap()
                        .lamports,
                    before[1].lamports - AMOUNT
                );
                assert_eq!(
                    fixture
                        .context
                        .svm
                        .get_account(&fixture.wallet)
                        .unwrap()
                        .lamports,
                    before[2].lamports + AMOUNT
                );
            }
            assert_eq!(
                fixture.context.svm.get_account(&fixture.config).unwrap(),
                before[0]
            );
        }
    }
    Ok(())
}
