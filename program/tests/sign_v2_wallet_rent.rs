#![cfg(not(feature = "program_scope_test"))]

mod common;

use common::*;
use solana_sdk::{
    instruction::InstructionError,
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::{Transaction, TransactionError},
};
use swig_interface::{AuthorityConfig, ClientAction, SignV2Instruction};
use swig_state::{
    action::{
        all_but_manage_authority::AllButManageAuthority, program_all::ProgramAll,
        sol_limit::SolLimit, Permission,
    },
    authority::AuthorityType,
    swig::swig_wallet_address_seeds,
    SwigAuthenticateError,
};

#[test]
fn every_signing_role_preserves_the_wallet_rent_floor() {
    for permission in [
        Permission::All,
        Permission::AllButManageAuthority,
        Permission::SolLimit,
    ] {
        for with_rent_claimer in [false, true] {
            for remaining_offset in [None, Some(-1), Some(0), Some(1)] {
                let mut context = setup_test_context().unwrap();
                let root = Keypair::new();
                let delegate = Keypair::new();
                let recipient = Pubkey::new_unique();
                let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
                let wallet = Pubkey::find_program_address(
                    &swig_wallet_address_seeds(swig.as_ref()),
                    &program_id(),
                )
                .0;
                if with_rent_claimer {
                    set_rent_claimer_with_ed25519(
                        &mut context,
                        &swig,
                        &root,
                        0,
                        Pubkey::new_unique(),
                    )
                    .unwrap();
                }
                let (authority, role_id) = match permission {
                    Permission::All => (&root, 0),
                    Permission::AllButManageAuthority | Permission::SolLimit => {
                        let actions = if permission == Permission::AllButManageAuthority {
                            vec![ClientAction::AllButManageAuthority(AllButManageAuthority)]
                        } else {
                            vec![
                                ClientAction::ProgramAll(ProgramAll),
                                ClientAction::SolLimit(SolLimit { amount: 10_000_000 }),
                            ]
                        };
                        add_authority_with_ed25519_root(
                            &mut context,
                            &swig,
                            &root,
                            AuthorityConfig {
                                authority_type: AuthorityType::Ed25519,
                                authority: delegate.pubkey().as_ref(),
                            },
                            actions,
                        )
                        .unwrap();
                        (&delegate, 1)
                    },
                    _ => unreachable!(),
                };
                context.svm.airdrop(&wallet, 1_000_000).unwrap();
                context.svm.airdrop(&recipient, 1_000_000).unwrap();
                let rent_minimum = context.svm.minimum_balance_for_rent_exemption(0);
                let remaining = remaining_offset
                    .map(|offset| (rent_minimum as i64 + offset) as u64)
                    .unwrap_or(0);
                let accounts = [swig, wallet, recipient];
                let before = accounts.map(|key| context.svm.get_account(&key).unwrap());
                let amount = before[1].lamports - remaining;
                let sign = SignV2Instruction::new_ed25519(
                    swig,
                    wallet,
                    authority.pubkey(),
                    solana_system_interface::instruction::transfer(&wallet, &recipient, amount),
                    role_id,
                )
                .unwrap();
                let result = context
                    .svm
                    .send_transaction(Transaction::new_signed_with_payer(
                        &[sign],
                        Some(&context.default_payer.pubkey()),
                        &[&context.default_payer, authority],
                        context.svm.latest_blockhash(),
                    ));

                if remaining < rent_minimum {
                    let error = result.unwrap_err();
                    assert_eq!(
                        error.err,
                        TransactionError::InstructionError(
                            0,
                            InstructionError::Custom(
                                SwigAuthenticateError::PermissionDeniedInsufficientBalance as u32,
                            ),
                        ),
                        "permission={permission:?}, claimer={with_rent_claimer}, remaining={remaining}: {:?}",
                        error.meta.logs,
                    );
                    assert_eq!(
                        accounts.map(|key| context.svm.get_account(&key).unwrap()),
                        before,
                    );
                } else {
                    result.unwrap();
                    assert_eq!(context.svm.get_balance(&wallet), Some(remaining));
                    assert_eq!(
                        context.svm.get_balance(&recipient),
                        Some(before[2].lamports + amount),
                    );
                }
            }
        }
    }
}

#[test]
fn rejecting_a_rent_withdrawal_rolls_back_earlier_transfers() {
    let mut context = setup_test_context().unwrap();
    let root = Keypair::new();
    let recipients = [Pubkey::new_unique(), Pubkey::new_unique()];
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;
    context.svm.airdrop(&wallet, 1_000_000).unwrap();
    for recipient in recipients {
        context.svm.airdrop(&recipient, 1_000_000).unwrap();
    }
    let accounts = [swig, wallet, recipients[0], recipients[1]];
    let before = accounts.map(|key| context.svm.get_account(&key).unwrap());
    let first_amount = 100_000;
    let instructions = [first_amount, before[1].lamports - first_amount]
        .into_iter()
        .zip(recipients)
        .map(|(amount, recipient)| {
            SignV2Instruction::new_ed25519(
                swig,
                wallet,
                root.pubkey(),
                solana_system_interface::instruction::transfer(&wallet, &recipient, amount),
                0,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let error = context
        .svm
        .send_transaction(Transaction::new_signed_with_payer(
            &instructions,
            Some(&context.default_payer.pubkey()),
            &[&context.default_payer, &root],
            context.svm.latest_blockhash(),
        ))
        .unwrap_err();
    assert_eq!(
        error.err,
        TransactionError::InstructionError(
            1,
            InstructionError::Custom(
                SwigAuthenticateError::PermissionDeniedInsufficientBalance as u32,
            ),
        ),
        "{:?}",
        error.meta.logs,
    );
    assert_eq!(
        accounts.map(|key| context.svm.get_account(&key).unwrap()),
        before,
    );
}
