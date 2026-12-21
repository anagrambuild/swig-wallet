#![cfg(not(feature = "program_scope_test"))]

mod common;

use common::*;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm_token::{spl_token, CreateAssociatedTokenAccount};
use solana_program::program_pack::Pack;
use solana_sdk::{
    instruction::{Instruction, InstructionError},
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
use swig::error::SwigError;
use swig_interface::{AuthorityConfig, ClientAction, SignV2Instruction};
use swig_state::{
    action::{all::All, all_but_manage_authority::AllButManageAuthority},
    authority::AuthorityType as SwigAuthorityType,
    swig::swig_wallet_address_seeds,
};

struct Fixture {
    context: Context,
    authority: Keypair,
    recipient: Keypair,
    claimer: Pubkey,
    swig: Pubkey,
    wallet: Pubkey,
    mint: Pubkey,
    source: Pubkey,
}

impl Fixture {
    fn new(token_program: Pubkey, all_but_manage: bool) -> Self {
        Self::new_with_rent_claimer(token_program, all_but_manage, true)
    }

    fn new_with_rent_claimer(
        token_program: Pubkey,
        all_but_manage: bool,
        with_rent_claimer: bool,
    ) -> Self {
        let mut context = setup_test_context().unwrap();
        let root = Keypair::new();
        let authority = Keypair::new();
        let recipient = Keypair::new();
        let claimer = Pubkey::new_unique();
        let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
        let wallet =
            Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id())
                .0;
        context.svm.airdrop(&recipient.pubkey(), 1_000_000).unwrap();
        context.svm.airdrop(&claimer, 1_000_000).unwrap();
        if with_rent_claimer {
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
        let source_keypair = Keypair::new();
        let mint = mint_keypair.pubkey();
        let source = source_keypair.pubkey();
        let mut instructions = Vec::new();
        for (key, size) in [(mint, Mint::LEN), (source, TokenAccount::LEN)] {
            instructions.push(solana_system_interface::instruction::create_account(
                &context.default_payer.pubkey(),
                &key,
                context.svm.minimum_balance_for_rent_exemption(size),
                size as u64,
                &token_program,
            ));
        }
        instructions.push(
            token::initialize_mint2(
                &token_program,
                &mint,
                &context.default_payer.pubkey(),
                None,
                0,
            )
            .unwrap(),
        );
        instructions
            .push(token::initialize_account3(&token_program, &source, &mint, &wallet).unwrap());
        context
            .svm
            .send_transaction(Transaction::new_signed_with_payer(
                &instructions,
                Some(&context.default_payer.pubkey()),
                &[&context.default_payer, &mint_keypair, &source_keypair],
                context.svm.latest_blockhash(),
            ))
            .unwrap();
        Self {
            context,
            authority,
            recipient,
            claimer,
            swig,
            wallet,
            mint,
            source,
        }
    }

    fn send(
        &mut self,
        inner: Instruction,
        following: Vec<Instruction>,
    ) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        let sign = SignV2Instruction::new_ed25519(
            self.swig,
            self.wallet,
            self.authority.pubkey(),
            inner,
            1,
        )
        .unwrap();
        let instructions = [vec![sign], following].concat();
        let message = v0::Message::try_compile(
            &self.context.default_payer.pubkey(),
            &instructions,
            &[],
            self.context.svm.latest_blockhash(),
        )
        .unwrap();
        let mut signers = vec![&self.context.default_payer, &self.authority];
        if message.account_keys[..usize::from(message.header.num_required_signatures)]
            .contains(&self.recipient.pubkey())
        {
            signers.push(&self.recipient);
        }
        let transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &signers).unwrap();
        self.context.svm.send_transaction(transaction)
    }
}

#[test]
fn unrestricted_roles_cannot_delegate_close_authority_then_reclaim_rent() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let accounts = [
                fixture.swig,
                fixture.wallet,
                fixture.source,
                fixture.claimer,
                fixture.recipient.pubkey(),
            ];
            let before = accounts.map(|key| fixture.context.svm.get_account(&key));
            let set_authority = token::set_authority(
                &token_program,
                &fixture.source,
                Some(&fixture.recipient.pubkey()),
                AuthorityType::CloseAccount,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            let close = token::close_account(
                &token_program,
                &fixture.source,
                &fixture.recipient.pubkey(),
                &fixture.recipient.pubkey(),
                &[],
            )
            .unwrap();
            let error = fixture.send(set_authority, vec![close]).unwrap_err();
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
fn unrestricted_roles_cannot_set_close_authority_to_the_other_swig_pda() {
    for token_program in [spl_token_2022_interface::ID, spl_token::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            if token_program == spl_token_2022_interface::ID {
                // Token-2022 ATAs have ImmutableOwner, so changing the owner
                // to the config PDA cannot repair a mismatched close authority.
                fixture.source = CreateAssociatedTokenAccount::new(
                    &mut fixture.context.svm,
                    &fixture.context.default_payer,
                    &fixture.mint,
                )
                .owner(&fixture.wallet)
                .token_program_id(&token_program)
                .send()
                .unwrap();
                assert!(
                    fixture
                        .context
                        .svm
                        .get_account(&fixture.source)
                        .unwrap()
                        .data
                        .len()
                        > 165
                );
            }

            let before = fixture.context.svm.get_account(&fixture.source);
            let set_close = token::set_authority(
                &token_program,
                &fixture.source,
                Some(&fixture.swig),
                AuthorityType::CloseAccount,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            let error = fixture.send(set_close, vec![]).unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32),
                ),
                "{:?}",
                error.meta.logs
            );
            assert_eq!(fixture.context.svm.get_account(&fixture.source), before);
        }
    }
}

#[test]
fn unrestricted_roles_cannot_change_token_owner_when_rent_claimer_is_set() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let set_owner = token::set_authority(
                &token_program,
                &fixture.source,
                Some(&fixture.recipient.pubkey()),
                AuthorityType::AccountOwner,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            let before = fixture.context.svm.get_account(&fixture.source);
            let error = fixture.send(set_owner, vec![]).unwrap_err();
            assert_eq!(
                error.err,
                TransactionError::InstructionError(
                    0,
                    InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32),
                ),
                "{:?}",
                error.meta.logs
            );
            assert_eq!(fixture.context.svm.get_account(&fixture.source), before);

            // Setting a delegate does not grant close authority and remains allowed.
            let approve = token::approve(
                &token_program,
                &fixture.source,
                &fixture.recipient.pubkey(),
                &fixture.wallet,
                &[],
                1,
            )
            .unwrap();
            fixture.send(approve, vec![]).unwrap();
        }
    }
}

#[test]
fn unrestricted_roles_can_change_close_authority_and_owner_without_rent_claimer() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new_with_rent_claimer(token_program, all_but_manage, false);
            let set_close = token::set_authority(
                &token_program,
                &fixture.source,
                Some(&fixture.recipient.pubkey()),
                AuthorityType::CloseAccount,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            let close = token::close_account(
                &token_program,
                &fixture.source,
                &fixture.recipient.pubkey(),
                &fixture.recipient.pubkey(),
                &[],
            )
            .unwrap();
            fixture.send(set_close, vec![close]).unwrap();
            assert!(fixture.context.svm.get_account(&fixture.source).is_none());

            let mut fixture = Fixture::new_with_rent_claimer(token_program, all_but_manage, false);
            let set_owner = token::set_authority(
                &token_program,
                &fixture.source,
                Some(&fixture.recipient.pubkey()),
                AuthorityType::AccountOwner,
                &fixture.wallet,
                &[],
            )
            .unwrap();
            fixture.send(set_owner, vec![]).unwrap();
            let account = fixture.context.svm.get_account(&fixture.source).unwrap();
            assert_eq!(&account.data[32..64], fixture.recipient.pubkey().as_ref());
        }
    }
}

#[test]
fn unrestricted_roles_can_close_only_to_the_rent_claimer() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            for correct_destination in [false, true] {
                let mut fixture = Fixture::new(token_program, all_but_manage);
                let destination = if correct_destination {
                    fixture.claimer
                } else {
                    fixture.recipient.pubkey()
                };
                let source_before = fixture.context.svm.get_account(&fixture.source).unwrap();
                let recipient_before = fixture.context.svm.get_account(&destination).unwrap();
                let close = token::close_account(
                    &token_program,
                    &fixture.source,
                    &destination,
                    &fixture.wallet,
                    &[],
                )
                .unwrap();
                let result = fixture.send(close, vec![]);
                if correct_destination {
                    let metadata = result.unwrap();
                    println!(
                        "SHARED_GUARDS_CLOSE_CU {token_program} {all_but_manage} {}",
                        metadata.compute_units_consumed
                    );
                    assert!(fixture.context.svm.get_account(&fixture.source).is_none());
                    assert_eq!(
                        fixture
                            .context
                            .svm
                            .get_account(&destination)
                            .unwrap()
                            .lamports,
                        recipient_before.lamports + source_before.lamports
                    );
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(
                        error.err,
                        TransactionError::InstructionError(
                            0,
                            InstructionError::Custom(
                                SwigError::InvalidRentClaimerDestination as u32
                            ),
                        ),
                        "{:?}",
                        error.meta.logs
                    );
                    assert_eq!(
                        fixture.context.svm.get_account(&fixture.source).unwrap(),
                        source_before
                    );
                    assert_eq!(
                        fixture.context.svm.get_account(&destination).unwrap(),
                        recipient_before
                    );
                }
            }
        }
    }
}

#[test]
fn unrestricted_roles_can_transfer_without_spending_limits() {
    for token_program in [spl_token::ID, spl_token_2022_interface::ID] {
        for all_but_manage in [false, true] {
            let mut fixture = Fixture::new(token_program, all_but_manage);
            let mint_to = token::mint_to(
                &token_program,
                &fixture.mint,
                &fixture.source,
                &fixture.context.default_payer.pubkey(),
                &[],
                100,
            )
            .unwrap();
            fixture
                .context
                .svm
                .send_transaction(Transaction::new_signed_with_payer(
                    &[mint_to],
                    Some(&fixture.context.default_payer.pubkey()),
                    &[&fixture.context.default_payer],
                    fixture.context.svm.latest_blockhash(),
                ))
                .unwrap();
            let destination = CreateAssociatedTokenAccount::new(
                &mut fixture.context.svm,
                &fixture.context.default_payer,
                &fixture.mint,
            )
            .owner(&fixture.recipient.pubkey())
            .token_program_id(&token_program)
            .send()
            .unwrap();
            let transfer = token::transfer_checked(
                &token_program,
                &fixture.source,
                &fixture.mint,
                &destination,
                &fixture.wallet,
                &[],
                100,
                0,
            )
            .unwrap();
            let metadata = fixture.send(transfer, vec![]).unwrap();
            println!(
                "SHARED_GUARDS_TRANSFER_CU {token_program} {all_but_manage} {}",
                metadata.compute_units_consumed
            );
            let source = fixture.context.svm.get_account(&fixture.source).unwrap();
            let received = fixture.context.svm.get_account(&destination).unwrap();
            assert_eq!(
                u64::from_le_bytes(source.data[64..72].try_into().unwrap()),
                0
            );
            assert_eq!(
                u64::from_le_bytes(received.data[64..72].try_into().unwrap()),
                100
            );
        }
    }
}
