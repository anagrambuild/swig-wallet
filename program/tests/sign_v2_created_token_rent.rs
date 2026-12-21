#![cfg(not(feature = "program_scope_test"))]

mod common;

use common::*;
use litesvm_token::spl_token;
use solana_program::program_pack::Pack;
use solana_sdk::{
    instruction::{AccountMeta, Instruction, InstructionError},
    message::{v0, VersionedMessage},
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::{Transaction, TransactionError, VersionedTransaction},
};
use spl_token_2022_interface::{
    instruction::{self as token, AuthorityType},
    state::{Account as TokenAccount, Mint},
};
use swig::{actions::sign_v2::SignV2Args, error::SwigError};
use swig_interface::{compact_instructions, AuthorityConfig, ClientAction, SignV2Instruction};
use swig_state::{
    action::{all::All, all_but_manage_authority::AllButManageAuthority},
    authority::AuthorityType as SwigAuthorityType,
    swig::swig_wallet_address_seeds,
    IntoBytes,
};

struct Fixture {
    context: Context,
    authority: Keypair,
    attacker: Keypair,
    claimer: Pubkey,
    swig: Pubkey,
    wallet: Pubkey,
    mint: Pubkey,
    token_program: Pubkey,
}

#[derive(Clone, Copy)]
enum CreatedAccountFollowup {
    LeaveOpen,
    DelegateClose,
    DelegateCloseToConfig,
    ChangeOwner,
    CloseToAttacker,
    CloseToClaimer,
}

impl Fixture {
    fn new(token_program: Pubkey, all_but_manage: bool) -> Self {
        Self::with_claimer(token_program, all_but_manage, true)
    }

    fn with_claimer(token_program: Pubkey, all_but_manage: bool, with_claimer: bool) -> Self {
        let mut context = setup_test_context().unwrap();
        let root = Keypair::new();
        let authority = Keypair::new();
        let attacker = Keypair::new();
        let claimer = Pubkey::new_unique();
        let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
        let wallet =
            Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id())
                .0;
        context.svm.airdrop(&wallet, 10_000_000).unwrap();
        context.svm.airdrop(&attacker.pubkey(), 1_000_000).unwrap();
        context.svm.airdrop(&claimer, 1_000_000).unwrap();
        if with_claimer {
            set_rent_claimer_with_ed25519(&mut context, &swig, &root, 0, claimer).unwrap();
        }
        let action = if all_but_manage {
            ClientAction::AllButManageAuthority(AllButManageAuthority)
        } else {
            ClientAction::All(All)
        };
        add_authority_with_ed25519_root(
            &mut context,
            &swig,
            &root,
            AuthorityConfig {
                authority_type: SwigAuthorityType::Ed25519,
                authority: authority.pubkey().as_ref(),
            },
            vec![action],
        )
        .unwrap();

        let mint_keypair = Keypair::new();
        let mint = mint_keypair.pubkey();
        let create_mint = solana_system_interface::instruction::create_account(
            &context.default_payer.pubkey(),
            &mint,
            context.svm.minimum_balance_for_rent_exemption(Mint::LEN),
            Mint::LEN as u64,
            &token_program,
        );
        let initialize_mint = token::initialize_mint2(
            &token_program,
            &mint,
            &context.default_payer.pubkey(),
            None,
            0,
        )
        .unwrap();
        context
            .svm
            .send_transaction(Transaction::new_signed_with_payer(
                &[create_mint, initialize_mint],
                Some(&context.default_payer.pubkey()),
                &[&context.default_payer, &mint_keypair],
                context.svm.latest_blockhash(),
            ))
            .unwrap();

        Self {
            context,
            authority,
            attacker,
            claimer,
            swig,
            wallet,
            mint,
            token_program,
        }
    }

    fn create_token_account(
        &mut self,
        token_account: &Keypair,
        followup: CreatedAccountFollowup,
    ) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata>
    {
        let rent = self
            .context
            .svm
            .minimum_balance_for_rent_exemption(TokenAccount::LEN);
        let create = solana_system_interface::instruction::create_account(
            &self.wallet,
            &token_account.pubkey(),
            rent,
            TokenAccount::LEN as u64,
            &self.token_program,
        );
        let initialize = token::initialize_account3(
            &self.token_program,
            &token_account.pubkey(),
            &self.mint,
            &self.wallet,
        )
        .unwrap();
        let mut inner = vec![create.clone(), initialize];
        match followup {
            CreatedAccountFollowup::LeaveOpen => {},
            CreatedAccountFollowup::DelegateClose => {
                inner.push(
                    token::set_authority(
                        &self.token_program,
                        &token_account.pubkey(),
                        Some(&self.attacker.pubkey()),
                        AuthorityType::CloseAccount,
                        &self.wallet,
                        &[],
                    )
                    .unwrap(),
                );
            },
            CreatedAccountFollowup::DelegateCloseToConfig => {
                inner.push(
                    token::set_authority(
                        &self.token_program,
                        &token_account.pubkey(),
                        Some(&self.swig),
                        AuthorityType::CloseAccount,
                        &self.wallet,
                        &[],
                    )
                    .unwrap(),
                );
            },
            CreatedAccountFollowup::ChangeOwner => {
                inner.push(
                    token::set_authority(
                        &self.token_program,
                        &token_account.pubkey(),
                        Some(&self.attacker.pubkey()),
                        AuthorityType::AccountOwner,
                        &self.wallet,
                        &[],
                    )
                    .unwrap(),
                );
            },
            CreatedAccountFollowup::CloseToAttacker => {
                inner.push(
                    token::close_account(
                        &self.token_program,
                        &token_account.pubkey(),
                        &self.attacker.pubkey(),
                        &self.wallet,
                        &[],
                    )
                    .unwrap(),
                );
            },
            CreatedAccountFollowup::CloseToClaimer => {
                inner.push(
                    token::close_account(
                        &self.token_program,
                        &token_account.pubkey(),
                        &self.claimer,
                        &self.wallet,
                        &[],
                    )
                    .unwrap(),
                );
            },
        }

        self.send_inner(token_account, inner)
    }

    fn send_inner(
        &mut self,
        token_account: &Keypair,
        inner: Vec<Instruction>,
    ) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata>
    {
        // The public builder supplies the authenticated account scaffold; the
        // production compact encoder composes all CPIs into one SignV2.
        let base = SignV2Instruction::new_ed25519(
            self.swig,
            self.wallet,
            self.authority.pubkey(),
            inner[0].clone(),
            1,
        )
        .unwrap();
        let mut initial_accounts = base.accounts[..3].to_vec();
        initial_accounts.push(AccountMeta::new(self.claimer, false));
        let (accounts, compact) =
            compact_instructions(self.wallet, initial_accounts, inner).unwrap();
        let payload = compact.into_bytes().unwrap();
        let args = SignV2Args::new(1, u16::try_from(payload.len()).unwrap());
        let sign = Instruction {
            accounts,
            data: [args.into_bytes().unwrap(), &payload, &[2]].concat(),
            ..base
        };
        let message = v0::Message::try_compile(
            &self.context.default_payer.pubkey(),
            &[sign],
            &[],
            self.context.svm.latest_blockhash(),
        )
        .unwrap();
        let transaction = VersionedTransaction::try_new(
            VersionedMessage::V0(message),
            &[&self.context.default_payer, &self.authority, token_account],
        )
        .unwrap();
        self.context.svm.send_transaction(transaction)
    }
}

#[test]
fn closed_source_recreation_preserves_the_rent_claim() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for correct_destination in [false, true] {
            let mut fixture = Fixture::new(token_program, false);
            let token_account = Keypair::new();
            fixture
                .create_token_account(&token_account, CreatedAccountFollowup::LeaveOpen)
                .unwrap();
            let accounts = [
                fixture.wallet,
                fixture.claimer,
                fixture.attacker.pubkey(),
                token_account.pubkey(),
            ];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let rent = fixture
                .context
                .svm
                .minimum_balance_for_rent_exemption(TokenAccount::LEN);
            let destination = if correct_destination {
                fixture.claimer
            } else {
                fixture.attacker.pubkey()
            };
            let close = token::close_account(
                &token_program,
                &token_account.pubkey(),
                &destination,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            let create = solana_system_interface::instruction::create_account(
                &fixture.wallet,
                &token_account.pubkey(),
                rent,
                TokenAccount::LEN as u64,
                &token_program,
            );
            let initialize = token::initialize_account3(
                &token_program,
                &token_account.pubkey(),
                &fixture.mint,
                &fixture.wallet,
            )
            .unwrap();
            let result = fixture.send_inner(&token_account, vec![close, create, initialize]);
            if correct_destination {
                result.unwrap();
                assert_eq!(
                    fixture
                        .context
                        .svm
                        .get_account(&fixture.claimer)
                        .unwrap()
                        .lamports,
                    before[1].as_ref().unwrap().lamports + rent
                );
                assert_eq!(
                    fixture
                        .context
                        .svm
                        .get_account(&token_account.pubkey())
                        .unwrap()
                        .owner,
                    token_program
                );
            } else {
                assert_eq!(
                    result.unwrap_err().err,
                    TransactionError::InstructionError(
                        0,
                        InstructionError::Custom(SwigError::InvalidRentClaimerDestination as u32),
                    )
                );
                assert_eq!(
                    accounts.map(|key| fixture.context.svm.get_account(&key)),
                    before
                );
            }
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_cannot_change_owner_away_from_wallet() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let accounts = [fixture.swig, fixture.wallet, token_account.pubkey()];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let error = fixture
                .create_token_account(&token_account, CreatedAccountFollowup::ChangeOwner)
                .unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32),
                ),
                "{:?}",
                error.meta.logs
            );
            assert_eq!(
                accounts.map(|key| fixture.context.svm.get_account(&key)),
                before
            );
        }
    }
}

#[test]
fn newly_created_accounts_can_set_external_close_authority_without_a_claimer() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::with_claimer(token_program, all_but_manage, false);
            let token_account = Keypair::new();
            fixture
                .create_token_account(&token_account, CreatedAccountFollowup::DelegateClose)
                .unwrap();
            let account = fixture
                .context
                .svm
                .get_account(&token_account.pubkey())
                .unwrap();
            assert_eq!(&account.data[133..165], fixture.attacker.pubkey().as_ref());
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_cannot_delegate_rent_to_an_attacker() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let accounts = [
                fixture.swig,
                fixture.wallet,
                token_account.pubkey(),
                fixture.claimer,
                fixture.attacker.pubkey(),
            ];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let result =
                fixture.create_token_account(&token_account, CreatedAccountFollowup::DelegateClose);
            if result.is_ok() {
                let close = token::close_account(
                    &token_program,
                    &token_account.pubkey(),
                    &fixture.attacker.pubkey(),
                    &fixture.attacker.pubkey(),
                    &[],
                )
                .unwrap();
                fixture
                    .context
                    .svm
                    .send_transaction(Transaction::new_signed_with_payer(
                        &[close],
                        Some(&fixture.context.default_payer.pubkey()),
                        &[&fixture.context.default_payer, &fixture.attacker],
                        fixture.context.svm.latest_blockhash(),
                    ))
                    .unwrap();
                assert_eq!(
                    fixture.context.svm.get_account(&fixture.claimer),
                    before[3],
                    "the configured claimer received no sponsored rent"
                );
                panic!("SignV2 allowed a newly created wallet token account to divert rent");
            }
            let error = result.unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32),
                ),
                "{:?}",
                error.meta.logs
            );
            assert_eq!(
                accounts.map(|key| fixture.context.svm.get_account(&key)),
                before
            );
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_cannot_set_close_authority_to_config() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let accounts = [fixture.swig, fixture.wallet, token_account.pubkey()];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let error = fixture
                .create_token_account(
                    &token_account,
                    CreatedAccountFollowup::DelegateCloseToConfig,
                )
                .unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32),
                ),
                "{:?}",
                error.meta.logs
            );
            assert_eq!(
                accounts.map(|key| fixture.context.svm.get_account(&key)),
                before
            );
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_with_default_close_authority_succeed() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let wallet_before = fixture.context.svm.get_account(&fixture.wallet).unwrap();
            let claimer_before = fixture.context.svm.get_account(&fixture.claimer).unwrap();
            let rent = fixture
                .context
                .svm
                .minimum_balance_for_rent_exemption(TokenAccount::LEN);
            let result =
                fixture.create_token_account(&token_account, CreatedAccountFollowup::LeaveOpen);
            assert!(result.is_ok(), "{result:?}");
            let account = fixture
                .context
                .svm
                .get_account(&token_account.pubkey())
                .unwrap();
            assert_eq!(account.owner, token_program);
            assert_eq!(account.lamports, rent);
            assert_eq!(&account.data[32..64], fixture.wallet.as_ref());
            assert_eq!(&account.data[129..133], &[0; 4]);
            assert_eq!(
                fixture
                    .context
                    .svm
                    .get_account(&fixture.wallet)
                    .unwrap()
                    .lamports,
                wallet_before.lamports - rent
            );
            assert_eq!(
                fixture.context.svm.get_account(&fixture.claimer).unwrap(),
                claimer_before
            );
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_cannot_close_to_attacker_in_same_sign_v2() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let accounts = [
                fixture.swig,
                fixture.wallet,
                token_account.pubkey(),
                fixture.claimer,
                fixture.attacker.pubkey(),
            ];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let result = fixture
                .create_token_account(&token_account, CreatedAccountFollowup::CloseToAttacker);
            assert_eq!(
                result.unwrap_err().err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::InvalidRentClaimerDestination as u32),
                )
            );
            assert_eq!(
                accounts.map(|key| fixture.context.svm.get_account(&key)),
                before
            );
        }
    }
}

#[test]
fn newly_created_wallet_token_accounts_can_close_to_claimer_in_same_sign_v2() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let token_account = Keypair::new();
            let wallet_before = fixture.context.svm.get_account(&fixture.wallet).unwrap();
            let claimer_before = fixture.context.svm.get_account(&fixture.claimer).unwrap();
            let attacker_before = fixture
                .context
                .svm
                .get_account(&fixture.attacker.pubkey())
                .unwrap();
            let rent = fixture
                .context
                .svm
                .minimum_balance_for_rent_exemption(TokenAccount::LEN);
            let result = fixture
                .create_token_account(&token_account, CreatedAccountFollowup::CloseToClaimer);
            assert!(result.is_ok(), "{result:?}");
            assert!(fixture
                .context
                .svm
                .get_account(&token_account.pubkey())
                .is_none());
            assert_eq!(
                fixture
                    .context
                    .svm
                    .get_account(&fixture.wallet)
                    .unwrap()
                    .lamports,
                wallet_before.lamports - rent
            );
            assert_eq!(
                fixture
                    .context
                    .svm
                    .get_account(&fixture.claimer)
                    .unwrap()
                    .lamports,
                claimer_before.lamports + rent
            );
            assert_eq!(
                fixture
                    .context
                    .svm
                    .get_account(&fixture.attacker.pubkey())
                    .unwrap(),
                attacker_before
            );
        }
    }
}
