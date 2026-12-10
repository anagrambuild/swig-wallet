#![cfg(not(feature = "program_scope_test"))]
// This feature flag ensures these tests are only run when the
// "program_scope_test" feature is not enabled. This allows us to isolate
// and run only program_scope tests or only the regular tests.
mod common;

use common::*;
use litesvm_token::spl_token;
use solana_sdk::{
    instruction::{AccountMeta, Instruction, InstructionError},
    message::{v0, VersionedMessage},
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signature},
    signer::Signer,
    sysvar::rent::Rent,
    transaction::{TransactionError, VersionedTransaction},
};
use swig::actions::toggle_sub_account_v1::ToggleSubAccountV1Args;
use swig_interface::{
    AuthorityConfig, ClientAction, CloseSubAccountV1Instruction, CloseSwigV1Instruction,
    CreateSubAccountInstruction, SignV2Instruction, ToggleSubAccountInstruction,
    WithdrawFromSubAccountInstruction,
};
use swig_state::{
    action::{
        all::All,
        manage_authority::ManageAuthority,
        sol_limit::SolLimit,
        sub_account::{self, SubAccount, CLOSED_SUB_ACCOUNT},
        Action, Permission,
    },
    authority::AuthorityType,
    swig::{sub_account_seeds, swig_account_seeds, swig_wallet_address_seeds, Swig, SwigWithRoles},
    tail::active_sub_account_count,
    IntoBytes, Transmutable, TransmutableMut,
};

fn send_single(
    context: &mut SwigTestContext,
    payer: &Keypair,
    ix: Instruction,
) -> anyhow::Result<()> {
    let message =
        v0::Message::try_compile(&payer.pubkey(), &[ix], &[], context.svm.latest_blockhash())?;
    let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer])?;
    context
        .svm
        .send_transaction(tx)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("transaction failed: {e:?}"))
}

fn active_sub_account_count(context: &SwigTestContext, swig: &Pubkey) -> u32 {
    let data = context.svm.get_account(swig).unwrap().data;
    let parts = swig_state::swig::Swig::split_parts(&data).unwrap();
    active_sub_account_count::read(parts.tail).unwrap().unwrap()
}

fn strip_active_count_tail(context: &mut SwigTestContext, swig: &Pubkey) {
    let count = active_sub_account_count(context, swig);
    let mut account = context.svm.get_account(swig).unwrap();
    let parts = swig_state::swig::Swig::split_parts(&account.data).unwrap();
    assert!(parts
        .tail
        .ends_with(&active_sub_account_count::entry(count)));
    account
        .data
        .truncate(account.data.len() - active_sub_account_count::ENTRY_LEN);
    // A real legacy V1 account holds exactly the rent for its data length.
    // Keep the harness faithful: drop the lamports that backed the removed
    // tail entry so no configuration SOL remains.
    let rent = context.svm.get_sysvar::<solana_sdk::sysvar::rent::Rent>();
    account.lamports = rent.minimum_balance(account.data.len());
    context.svm.set_account(*swig, account).unwrap();
}

// Helper function to set up a test with a root authority and a sub-account
// authority
fn setup_test_with_sub_account_authority(
    context: &mut SwigTestContext,
) -> anyhow::Result<(Pubkey, Keypair, Keypair, [u8; 32])> {
    let root_authority = Keypair::new();
    let sub_account_authority = Keypair::new();

    // Airdrop to both authorities
    context
        .svm
        .airdrop(&root_authority.pubkey(), 10_000_000_000)
        .unwrap();
    context
        .svm
        .airdrop(&sub_account_authority.pubkey(), 10_000_000_000)
        .unwrap();

    let id = rand::random::<[u8; 32]>();

    // Create a swig account with the root authority
    let (swig_key, _) = create_swig_ed25519(context, &root_authority, id)?;

    // Add the sub-account authority with SubAccount permission
    add_authority_with_ed25519_root(
        context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: sub_account_authority.pubkey().as_ref(),
        },
        vec![ClientAction::SubAccount(SubAccount::new_for_creation())],
    )?;

    Ok((swig_key, root_authority, sub_account_authority, id))
}

fn setup_test_with_sub_account_authority_fail_with_invalid_layout(
    context: &mut SwigTestContext,
) -> anyhow::Result<()> {
    let root_authority = Keypair::new();
    let sub_account_authority = Keypair::new();

    // Airdrop to both authorities
    context
        .svm
        .airdrop(&root_authority.pubkey(), 10_000_000_000)
        .unwrap();
    context
        .svm
        .airdrop(&sub_account_authority.pubkey(), 10_000_000_000)
        .unwrap();

    let id = rand::random::<[u8; 32]>();

    // Create a swig account with the root authority
    let (swig_key, _) = create_swig_ed25519(context, &root_authority, id)?;

    // Add the sub-account authority with SubAccount permission
    let res = add_authority_with_ed25519_root(
        context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: sub_account_authority.pubkey().as_ref(),
        },
        vec![ClientAction::SubAccount(SubAccount::new([1; 32]))],
    );

    assert!(res.is_err());
    println!("res: {:?}", res);
    Ok(())
}

// Test creating a sub-account with the proper permissions
#[test_log::test]
fn test_create_sub_account() {
    let mut context = setup_test_context().unwrap();

    // Set up the test environment
    let (swig_key, _, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1; // The sub-account authority has role_id 1
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Verify the sub-account was created as a system program owned account (not
    // program owned)
    let sub_account_data = context.svm.get_account(&sub_account).unwrap();
    assert_eq!(
        sub_account_data.owner,
        solana_system_interface::program::id()
    );

    // Verify the sub-account data is now stored in the SubAccount action instead of
    // the account
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify its data
    let mut cursor = 0;
    let mut found_sub_account_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            // Verify the sub-account action contains the sub-account pubkey
            assert_eq!(sub_account_action.sub_account, sub_account.to_bytes());
            found_sub_account_action = true;
            break;
        }

        cursor += action_header.length() as usize;
    }

    assert!(found_sub_account_action, "SubAccount action not found");

    // Additional assertions to verify key requirements

    // 1. Verify sub-account is system program owned
    assert_eq!(
        sub_account_data.owner,
        solana_system_interface::program::id(),
        "Sub-account should be owned by system program"
    );

    // 2. Verify sub-account address is derived correctly from seeds
    let role_id_bytes = role_id.to_le_bytes();
    let (expected_sub_account, expected_bump) = solana_sdk::pubkey::Pubkey::find_program_address(
        &[b"sub-account", &id, &role_id_bytes],
        &program_id(),
    );
    assert_eq!(
        sub_account, expected_sub_account,
        "Sub-account address should match derived PDA"
    );

    // 3. Verify sub-account is funded with rent-exempt minimum balance
    let rent = context.svm.get_sysvar::<solana_sdk::sysvar::rent::Rent>();
    let minimum_balance = rent.minimum_balance(0); // 0 space for system account
    assert!(
        sub_account_data.lamports >= minimum_balance,
        "Sub-account should have at least rent-exempt minimum balance. Has: {}, Required: {}",
        sub_account_data.lamports,
        minimum_balance
    );
}

#[test_log::test]
fn test_close_v2_swig_rejects_existing_sub_account_v1() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    create_sub_account(&mut context, &swig_key, &child_authority, 1, id).unwrap();

    let account = context.svm.get_account(&swig_key).unwrap();
    let parts = swig_state::swig::Swig::split_parts(&account.data).unwrap();
    assert_eq!(active_sub_account_count::read(parts.tail).unwrap(), Some(1));

    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let destination = Keypair::new();
    context.svm.airdrop(&destination.pubkey(), 0).unwrap();
    let close = CloseSwigV1Instruction::new_with_ed25519_authority(
        swig_key,
        wallet,
        root.pubkey(),
        destination.pubkey(),
        0,
    )
    .unwrap();
    let message = v0::Message::try_compile(
        &root.pubkey(),
        &[close],
        &[],
        context.svm.latest_blockhash(),
    )
    .unwrap();
    let transaction =
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&root]).unwrap();
    assert!(context.svm.send_transaction(transaction).is_err());
    assert_eq!(
        context.svm.get_account(&swig_key).unwrap().data[0],
        swig_state::Discriminator::SwigConfigAccount as u8
    );
}

#[test_log::test]
fn test_close_v1_swig_checks_live_children_with_stored_and_legacy_counts() {
    for strip_count in [false, true] {
        let mut context = setup_test_context().unwrap();
        let (swig_key, root, child_authority, id) =
            setup_test_with_sub_account_authority(&mut context).unwrap();
        let (wallet, wallet_bump) = Pubkey::find_program_address(
            &swig_wallet_address_seeds(swig_key.as_ref()),
            &program_id(),
        );
        // Model a V1 reserved-lamports overlay with a nonzero upper word.
        let reserved_lamports = (1u64 << 32) | (1u64 << 8) | u64::from(wallet_bump);
        let mut account = context.svm.get_account(&swig_key).unwrap();
        account.data[Swig::LEN - 8..Swig::LEN].copy_from_slice(&reserved_lamports.to_le_bytes());
        context.svm.set_account(swig_key, account).unwrap();
        let child = create_sub_account(&mut context, &swig_key, &child_authority, 1, id).unwrap();
        if strip_count {
            strip_active_count_tail(&mut context, &swig_key);
        }
        let destination = Keypair::new();
        let config_before = context.svm.get_account(&swig_key).unwrap();
        let child_before = context.svm.get_account(&child).unwrap();
        let wallet_before = context.svm.get_account(&wallet);
        let destination_before = context.svm.get_account(&destination.pubkey());
        let close = CloseSwigV1Instruction::new_with_ed25519_authority(
            swig_key,
            wallet,
            root.pubkey(),
            destination.pubkey(),
            0,
        )
        .unwrap();
        let message = v0::Message::try_compile(
            &root.pubkey(),
            &[close.clone()],
            &[],
            context.svm.latest_blockhash(),
        )
        .unwrap();
        let transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&root]).unwrap();
        let error = context.svm.send_transaction(transaction).unwrap_err();
        assert_eq!(
            error.err,
            TransactionError::InstructionError(
                0,
                InstructionError::Custom(swig::error::SwigError::ActiveSubAccountsRemain as u32)
            )
        );
        assert_eq!(context.svm.get_account(&swig_key).unwrap(), config_before);
        assert_eq!(context.svm.get_account(&child).unwrap(), child_before);
        assert_eq!(context.svm.get_account(&wallet), wallet_before);
        assert_eq!(
            context.svm.get_account(&destination.pubkey()),
            destination_before
        );

        // Follow the supported cleanup path: migrate, disable and close the
        // child, then close its now-independent parent.
        context.svm.expire_blockhash();
        let mut migrate_data =
            swig::actions::migrate_to_wallet_address_v1::MigrateToWalletAddressV1Args::new(
                wallet_bump,
                0,
            )
            .into_bytes()
            .unwrap()
            .to_vec();
        migrate_data.push(1);
        let migrate = Instruction {
            program_id: program_id(),
            accounts: vec![
                AccountMeta::new(swig_key, false),
                AccountMeta::new_readonly(root.pubkey(), true),
                AccountMeta::new(root.pubkey(), true),
                AccountMeta::new(wallet, false),
                AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            ],
            data: migrate_data,
        };
        send_single(&mut context, &root, migrate).unwrap();
        toggle_sub_account(&mut context, &swig_key, &child, &root, 1, 0, false).unwrap();
        let close_child = CloseSubAccountV1Instruction::new_with_ed25519_authority(
            swig_key,
            root.pubkey(),
            child,
            wallet,
            None,
            root.pubkey(),
            0,
            1,
        )
        .unwrap();
        send_single(&mut context, &root, close_child).unwrap();
        assert_eq!(active_sub_account_count(&context, &swig_key), 0);
        let wallet_rent = context.svm.minimum_balance_for_rent_exemption(0);
        let return_funds = solana_system_interface::instruction::transfer(
            &wallet,
            &root.pubkey(),
            context.svm.get_account(&wallet).unwrap().lamports - wallet_rent,
        );
        let signed_return =
            SignV2Instruction::new_ed25519(swig_key, wallet, root.pubkey(), return_funds, 0)
                .unwrap();
        send_single(&mut context, &root, signed_return).unwrap();
        assert_eq!(context.svm.get_balance(&wallet), Some(wallet_rent));
        send_single(&mut context, &root, close).unwrap();
        assert_eq!(
            context.svm.get_account(&swig_key).unwrap().data,
            vec![swig_state::Discriminator::ClosedSwigAccount as u8]
        );
    }
}

#[test_log::test]
fn test_close_v1_swig_without_children_ignores_reserved_lamports_upper_word() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, _, _) = setup_test_with_sub_account_authority(&mut context).unwrap();
    let (wallet, wallet_bump) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let reserved_lamports = (1u64 << 32) | (1u64 << 8) | u64::from(wallet_bump);
    let mut account = context.svm.get_account(&swig_key).unwrap();
    account.data[Swig::LEN - 8..Swig::LEN].copy_from_slice(&reserved_lamports.to_le_bytes());
    context.svm.set_account(swig_key, account).unwrap();
    let close = CloseSwigV1Instruction::new_with_ed25519_authority(
        swig_key,
        wallet,
        root.pubkey(),
        Keypair::new().pubkey(),
        0,
    )
    .unwrap();
    send_single(&mut context, &root, close).unwrap();
    assert_eq!(
        context.svm.get_account(&swig_key).unwrap().data,
        vec![swig_state::Discriminator::ClosedSwigAccount as u8]
    );
}

// Test the withdrawal from a sub-account back to the main swig account
#[test_log::test]
fn test_withdraw_sol_from_sub_account() {
    let mut context = setup_test_context().unwrap();

    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let swig_wallet_address_seeds = swig_wallet_address_seeds(swig_key.as_ref());
    let (swig_wallet_address, _) =
        solana_sdk::pubkey::Pubkey::find_program_address(&swig_wallet_address_seeds, &program_id());

    // Create the sub-account with the sub-account authority
    let role_id = 1; // The sub-account authority has role_id 1
    let root_role_id = 0;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Get the initial balances
    let swig_initial_balance = context
        .svm
        .get_account(&swig_wallet_address)
        .unwrap()
        .lamports;
    let sub_account_initial_balance = context.svm.get_account(&sub_account).unwrap().lamports;
    println!(
        "context.svm.get_account(&swig_wallet_address): {:?}",
        context.svm.get_account(&swig_wallet_address).unwrap()
    );
    println!(
        "context.svm.get_account(&sub_account): {:?}",
        context.svm.get_account(&sub_account).unwrap()
    );

    // Withdraw some SOL from the sub-account using the sub-account authority
    let withdraw_amount = 1_000_000_000;
    let withdraw_result = withdraw_from_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root_authority,
        root_role_id,
        withdraw_amount,
    )
    .unwrap();
    println!("withdraw_result: {}", withdraw_result.pretty_logs());
    // Verify the balances were updated correctly
    let swig_after_balance = context
        .svm
        .get_account(&swig_wallet_address)
        .unwrap()
        .lamports;
    let sub_account_after_balance = context.svm.get_account(&sub_account).unwrap().lamports;
    println!("{:?}", swig_wallet_address.to_bytes());
    println!("{:?}", sub_account.to_bytes());

    assert_eq!(
        swig_after_balance,
        swig_initial_balance + withdraw_amount,
        "Swig account balance didn't increase by the correct amount"
    );
    assert_eq!(
        sub_account_after_balance,
        sub_account_initial_balance - withdraw_amount,
        "Sub-account balance didn't decrease by the correct amount"
    );
}

#[test_log::test]
fn test_close_sub_account_v1_sweeps_lamports_and_unblocks_parent_close() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let child_role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &child_authority, child_role_id, id).unwrap();
    context.svm.airdrop(&sub_account, 1_000_000_000).unwrap();
    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let destination = Keypair::new();
    context.svm.airdrop(&destination.pubkey(), 0).unwrap();

    let close_parent = CloseSwigV1Instruction::new_with_ed25519_authority(
        swig_key,
        wallet,
        root.pubkey(),
        destination.pubkey(),
        0,
    )
    .unwrap();
    assert!(send_single(&mut context, &root, close_parent.clone()).is_err());
    assert_eq!(active_sub_account_count(&context, &swig_key), 1);

    let close_enabled = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        None,
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    assert!(send_single(&mut context, &root, close_enabled).is_err());
    context.svm.expire_blockhash();

    toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root,
        child_role_id,
        0,
        false,
    )
    .unwrap();
    let arbitrary_destination = Keypair::new();
    context
        .svm
        .airdrop(
            &arbitrary_destination.pubkey(),
            context.svm.minimum_balance_for_rent_exemption(0),
        )
        .unwrap();
    let redirect_without_claimer = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        Some(arbitrary_destination.pubkey()),
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    assert!(send_single(&mut context, &root, redirect_without_claimer).is_err());
    context.svm.expire_blockhash();

    let wallet_before = context.svm.get_account(&wallet).unwrap().lamports;
    let child_lamports = context.svm.get_account(&sub_account).unwrap().lamports;
    let close_child = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        None,
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    assert_eq!(close_child.accounts[4].pubkey, program_id());
    assert!(!close_child.accounts[4].is_writable);
    send_single(&mut context, &root, close_child).unwrap();
    assert!(context.svm.get_account(&sub_account).is_none());
    assert_eq!(active_sub_account_count(&context, &swig_key), 0);
    assert_eq!(
        context.svm.get_account(&wallet).unwrap().lamports,
        wallet_before + child_lamports
    );

    let swig_account = context.svm.get_account(&swig_key).unwrap();
    let roles = SwigWithRoles::from_bytes(&swig_account.data).unwrap();
    let child_role = roles.get_role(child_role_id).unwrap().unwrap();
    let child_action = child_role
        .get_action::<SubAccount>(&CLOSED_SUB_ACCOUNT)
        .unwrap();
    assert!(child_action.is_some(), "V1 action must retain a tombstone");

    let wallet_lamports = context.svm.get_account(&wallet).unwrap().lamports;
    let wallet_rent = context.svm.minimum_balance_for_rent_exemption(0);
    let withdraw = solana_system_interface::instruction::transfer(
        &wallet,
        &destination.pubkey(),
        wallet_lamports - wallet_rent,
    );
    let sign =
        SignV2Instruction::new_ed25519(swig_key, wallet, root.pubkey(), withdraw, 0).unwrap();
    send_single(&mut context, &root, sign).unwrap();
    assert_eq!(context.svm.get_balance(&wallet), Some(wallet_rent));
    context.svm.expire_blockhash();
    send_single(&mut context, &root, close_parent).unwrap();
    assert_eq!(
        context.svm.get_account(&swig_key).unwrap().data[0],
        swig_state::Discriminator::ClosedSwigAccount as u8
    );
}

#[test_log::test]
fn test_close_sub_account_v1_refunds_only_rent_to_configured_claimer() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let child_role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &child_authority, child_role_id, id).unwrap();
    let operational_lamports = 1_000_000_000;
    context
        .svm
        .airdrop(&sub_account, operational_lamports)
        .unwrap();

    let claimer = Keypair::new();
    context
        .svm
        .airdrop(
            &claimer.pubkey(),
            context.svm.minimum_balance_for_rent_exemption(0),
        )
        .unwrap();
    set_rent_claimer_with_ed25519(&mut context, &swig_key, &root, 0, claimer.pubkey()).unwrap();
    toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root,
        child_role_id,
        0,
        false,
    )
    .unwrap();

    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let wallet_before = context.svm.get_account(&wallet).unwrap().lamports;
    let claimer_before = context.svm.get_account(&claimer.pubkey()).unwrap().lamports;
    let child_lamports = context.svm.get_account(&sub_account).unwrap().lamports;
    let rent_lamports = Rent::default().minimum_balance(0).min(child_lamports);
    let close_child = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        Some(claimer.pubkey()),
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    send_single(&mut context, &root, close_child).unwrap();

    assert!(context.svm.get_account(&sub_account).is_none());
    assert_eq!(
        context.svm.get_account(&wallet).unwrap().lamports,
        wallet_before + child_lamports - rent_lamports
    );
    assert_eq!(
        context.svm.get_account(&claimer.pubkey()).unwrap().lamports,
        claimer_before + rent_lamports
    );
}

#[test_log::test]
fn test_close_sub_account_v1_rejects_omitted_or_wrong_rent_claimer() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let child_role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &child_authority, child_role_id, id).unwrap();
    let claimer = Keypair::new();
    let wrong_claimer = Keypair::new();
    context
        .svm
        .airdrop(
            &claimer.pubkey(),
            context.svm.minimum_balance_for_rent_exemption(0),
        )
        .unwrap();
    context
        .svm
        .airdrop(
            &wrong_claimer.pubkey(),
            context.svm.minimum_balance_for_rent_exemption(0),
        )
        .unwrap();
    set_rent_claimer_with_ed25519(&mut context, &swig_key, &root, 0, claimer.pubkey()).unwrap();
    toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root,
        child_role_id,
        0,
        false,
    )
    .unwrap();
    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());

    let wrong_destination = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        Some(wrong_claimer.pubkey()),
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    assert!(send_single(&mut context, &root, wrong_destination).is_err());
    assert!(context.svm.get_account(&sub_account).is_some());
    assert_eq!(active_sub_account_count(&context, &swig_key), 1);

    context.svm.expire_blockhash();
    let omitted_destination = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        None,
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    assert_eq!(omitted_destination.accounts[4].pubkey, program_id());
    assert!(send_single(&mut context, &root, omitted_destination).is_err());
    assert!(context.svm.get_account(&sub_account).is_some());
    assert_eq!(active_sub_account_count(&context, &swig_key), 1);
}

#[test_log::test]
fn test_close_sub_account_v1_requires_migrated_parent() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let child_role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &child_authority, child_role_id, id).unwrap();
    toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root,
        child_role_id,
        0,
        false,
    )
    .unwrap();

    let mut swig_account = context.svm.get_account(&swig_key).unwrap();
    swig_account.data[Swig::LEN - 8..Swig::LEN].copy_from_slice(&1_614_720u64.to_le_bytes());
    context.svm.set_account(swig_key, swig_account).unwrap();
    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let close_child = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        sub_account,
        wallet,
        None,
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();

    assert!(send_single(&mut context, &root, close_child).is_err());
    assert!(context.svm.get_account(&sub_account).is_some());
}

#[test_log::test]
fn test_close_legacy_v1_sub_account_materializes_active_count() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root, child_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let child_role_id = 1;
    let child =
        create_sub_account(&mut context, &swig_key, &child_authority, child_role_id, id).unwrap();
    strip_active_count_tail(&mut context, &swig_key);

    let legacy_account = context.svm.get_account(&swig_key).unwrap();
    let legacy_parts = swig_state::swig::Swig::split_parts(&legacy_account.data).unwrap();
    assert_eq!(
        active_sub_account_count::read(legacy_parts.tail).unwrap(),
        None
    );

    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let destination = Keypair::new();
    context.svm.airdrop(&destination.pubkey(), 0).unwrap();
    let close_parent = CloseSwigV1Instruction::new_with_ed25519_authority(
        swig_key,
        wallet,
        root.pubkey(),
        destination.pubkey(),
        0,
    )
    .unwrap();
    assert!(send_single(&mut context, &root, close_parent).is_err());
    context.svm.expire_blockhash();

    toggle_sub_account(
        &mut context,
        &swig_key,
        &child,
        &root,
        child_role_id,
        0,
        false,
    )
    .unwrap();
    let close_child = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig_key,
        root.pubkey(),
        child,
        wallet,
        Some(wallet),
        root.pubkey(),
        0,
        child_role_id,
    )
    .unwrap();
    send_single(&mut context, &root, close_child).unwrap();

    assert_eq!(active_sub_account_count(&context, &swig_key), 0);
}

#[test_log::test]
fn test_root_withdraw_scans_all_allocated_role_ids() {
    let mut context = setup_test_context().unwrap();
    let root_authority = Keypair::new();
    context
        .svm
        .airdrop(&root_authority.pubkey(), 10_000_000_000)
        .unwrap();

    let id = rand::random::<[u8; 32]>();
    let (swig_key, _) = create_swig_ed25519(&mut context, &root_authority, id).unwrap();

    // Advance the monotonic role counter past the legacy 0..=10 fallback while
    // keeping only the root role live.
    for role_id in 1..=10 {
        let placeholder_authority = Keypair::new();
        add_authority_with_ed25519_root(
            &mut context,
            &swig_key,
            &root_authority,
            AuthorityConfig {
                authority_type: AuthorityType::Ed25519,
                authority: placeholder_authority.pubkey().as_ref(),
            },
            vec![ClientAction::ManageAuthority(ManageAuthority {})],
        )
        .unwrap();
        remove_authority_with_ed25519_root(&mut context, &swig_key, &root_authority, role_id)
            .unwrap();
    }

    let sub_account_authority = Keypair::new();
    context
        .svm
        .airdrop(&sub_account_authority.pubkey(), 10_000_000_000)
        .unwrap();
    add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: sub_account_authority.pubkey().as_ref(),
        },
        vec![ClientAction::SubAccount(SubAccount::new_for_creation())],
    )
    .unwrap();

    let creator_role_id = 11;
    let sub_account = create_sub_account(
        &mut context,
        &swig_key,
        &sub_account_authority,
        creator_role_id,
        id,
    )
    .unwrap();
    context.svm.airdrop(&sub_account, 5_000_000_000).unwrap();
    assert!(
        remove_authority_with_ed25519_root(
            &mut context,
            &swig_key,
            &root_authority,
            creator_role_id,
        )
        .is_err(),
        "a role holding live V1 child metadata must be closed before removal"
    );

    let swig_account = context.svm.get_account(&swig_key).unwrap();
    let swig = SwigWithRoles::from_bytes(&swig_account.data).unwrap();
    assert_eq!(swig.state.roles, 2);
    assert_eq!(swig.state.role_counter, 12);
    assert!(swig.get_role(creator_role_id).unwrap().is_some());

    // The next unallocated role ID must remain outside the scan and fail closed.
    let unallocated_role_id = swig.state.role_counter;
    let unallocated_role_id_bytes = unallocated_role_id.to_le_bytes();
    let (unallocated_sub_account, _) = Pubkey::find_program_address(
        &sub_account_seeds(&id, &unallocated_role_id_bytes),
        &program_id(),
    );
    context
        .svm
        .airdrop(&unallocated_sub_account, 1_000_000)
        .unwrap();
    let error = withdraw_from_sub_account(
        &mut context,
        &swig_key,
        &unallocated_sub_account,
        &root_authority,
        0,
        1,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Could not find the role_id that created this sub-account"),
        "unexpected error: {error:?}"
    );

    let (swig_wallet_address, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let swig_balance_before = context
        .svm
        .get_account(&swig_wallet_address)
        .unwrap()
        .lamports;
    let sub_account_balance_before = context.svm.get_account(&sub_account).unwrap().lamports;
    let withdraw_amount = 1_000_000_000;

    let result = withdraw_from_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root_authority,
        0,
        withdraw_amount,
    )
    .unwrap();

    assert_eq!(
        context
            .svm
            .get_account(&swig_wallet_address)
            .unwrap()
            .lamports,
        swig_balance_before + withdraw_amount
    );
    assert_eq!(
        context.svm.get_account(&sub_account).unwrap().lamports,
        sub_account_balance_before - withdraw_amount
    );
    println!(
        "role 11 root withdrawal CU: {}",
        result.compute_units_consumed
    );
}

// Test signing transactions with a sub-account
#[test_log::test]
fn test_sub_account_sign() {
    let mut context = setup_test_context().unwrap();
    let recipient = Keypair::new();

    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    context.svm.airdrop(&recipient.pubkey(), 1_000_000).unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1; // The sub-account authority has role_id 1
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Create a transfer instruction that will be executed by the sub-account
    let transfer_amount = 1_000_000;
    let transfer_ix = solana_system_interface::instruction::transfer(
        &sub_account,
        &recipient.pubkey(),
        transfer_amount,
    );

    // Sign and execute with the sub-account using the sub-account authority
    let sign_result = sub_account_sign(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        vec![transfer_ix],
    )
    .unwrap();

    // Verify the funds were transferred
    let recipient_balance = context
        .svm
        .get_account(&recipient.pubkey())
        .unwrap()
        .lamports;
    assert_eq!(
        recipient_balance,
        1_000_000 + transfer_amount,
        "Recipient's balance didn't increase by the correct amount"
    );
}

#[test_log::test]
fn test_toggle_sub_account_rejects_noncanonical_enabled_without_mutation() {
    let mut context = setup_test_context().unwrap();
    context.svm.warp_to_slot(1);
    let (swig_key, _root_authority, authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let role_id = 1;
    let sub_account = create_sub_account(&mut context, &swig_key, &authority, role_id, id).unwrap();
    let mut instruction = ToggleSubAccountInstruction::new_with_ed25519_authority(
        swig_key,
        authority.pubkey(),
        authority.pubkey(),
        sub_account,
        role_id,
        role_id,
        false,
    )
    .unwrap();
    instruction.data[core::mem::offset_of!(ToggleSubAccountV1Args, enabled)] = u8::MAX;

    let swig_before = context.svm.get_account(&swig_key).unwrap();
    let sub_account_before = context.svm.get_account(&sub_account).unwrap();
    let message = v0::Message::try_compile(
        &authority.pubkey(),
        &[instruction],
        &[],
        context.svm.latest_blockhash(),
    )
    .unwrap();
    let transaction =
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&authority]).unwrap();
    let failure = context.svm.send_transaction(transaction).unwrap_err();

    assert_eq!(
        failure.err,
        TransactionError::InstructionError(0, InstructionError::InvalidInstructionData)
    );
    assert_eq!(context.svm.get_account(&swig_key).unwrap(), swig_before);
    assert_eq!(
        context.svm.get_account(&sub_account).unwrap(),
        sub_account_before
    );
}

// Test toggling a sub-account on and off
#[test_log::test]
fn test_toggle_sub_account() {
    let mut context = setup_test_context().unwrap();
    let recipient = Keypair::new();
    context.svm.warp_to_slot(1);
    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    context.svm.airdrop(&recipient.pubkey(), 1_000_000).unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1; // The sub-account authority has role_id 1
    let root_role_id = 0;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Disable the sub-account using the sub-account authority (which owns the
    // SubAccount action)
    let disable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        1,
        false, // disabled
    )
    .unwrap();

    // Verify the sub-account is disabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's disabled
    let mut cursor = 0;
    let mut found_disabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(
                    !sub_account_action.enabled,
                    "Sub-account should be disabled"
                );
                found_disabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    assert!(
        found_disabled_action,
        "SubAccount action not found or not disabled"
    );

    // Try to use the disabled sub-account - this should fail
    let transfer_amount = 1_000_000;
    let transfer_ix = solana_system_interface::instruction::transfer(
        &sub_account,
        &recipient.pubkey(),
        transfer_amount,
    );

    let sign_result = sub_account_sign(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        vec![transfer_ix],
    );

    assert!(
        sign_result.is_err(),
        "Transaction should fail with disabled sub-account"
    );
    // warp ahead 10 slots
    context.svm.warp_to_slot(10);
    // Re-enable the sub-account using the sub-account authority
    let enable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        1,
        true, // enabled
    )
    .unwrap();

    // Verify the sub-account is enabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's enabled
    let mut cursor = 0;
    let mut found_enabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(sub_account_action.enabled, "Sub-account should be enabled");
                found_enabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    context.svm.warp_to_slot(1000);
    context.svm.expire_blockhash();
    // Now the transaction should succeed with the enabled sub-account
    let transfer_amount = 1_000_000;
    let transfer_ix = solana_system_interface::instruction::transfer(
        &sub_account,
        &recipient.pubkey(),
        transfer_amount,
    );

    let sign_result = sub_account_sign(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        vec![transfer_ix],
    )
    .unwrap();

    // Verify the funds were transferred
    let recipient_balance = context
        .svm
        .get_account(&recipient.pubkey())
        .unwrap()
        .lamports;
    assert_eq!(
        recipient_balance,
        1_000_000 + transfer_amount,
        "Recipient's balance didn't increase by the correct amount"
    );
}

// Test toggling a sub-account on and off
#[test_log::test]
fn test_toggle_sub_account_with_auth_role_id() {
    let mut context = setup_test_context().unwrap();
    let recipient = Keypair::new();
    context.svm.warp_to_slot(1);
    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    context.svm.airdrop(&recipient.pubkey(), 1_000_000).unwrap();

    // add a new role to the swig account
    let manage_authority = Keypair::new();
    context
        .svm
        .airdrop(&manage_authority.pubkey(), 1_000_000)
        .unwrap();
    let manage_authority_role_id = 2;
    let new_role = add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: manage_authority.pubkey().as_ref(),
        },
        vec![ClientAction::ManageAuthority(ManageAuthority {})],
    )
    .unwrap();

    // let add a new role with sol permission
    let sol_authority = Keypair::new();
    context
        .svm
        .airdrop(&sol_authority.pubkey(), 1_000_000)
        .unwrap();
    let sol_authority_role_id = 3;
    let sol_authority_role = add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: sol_authority.pubkey().as_ref(),
        },
        vec![ClientAction::SolLimit(SolLimit { amount: 1000 })],
    )
    .unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1; // The sub-account authority has role_id 1
    let root_role_id = 0;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Disable the sub-account using the sub-account authority (which owns the
    // SubAccount action)
    let disable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &manage_authority,
        role_id,
        manage_authority_role_id,
        false, // disabled
    )
    .unwrap();

    // Verify the sub-account is disabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's disabled
    let mut cursor = 0;
    let mut found_disabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(
                    !sub_account_action.enabled,
                    "Sub-account should be disabled"
                );
                found_disabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    assert!(
        found_disabled_action,
        "SubAccount action not found or not disabled"
    );

    // Try to use the disabled sub-account - this should fail
    let transfer_amount = 1_000_000;
    let transfer_ix = solana_system_interface::instruction::transfer(
        &sub_account,
        &recipient.pubkey(),
        transfer_amount,
    );

    let sign_result = sub_account_sign(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        vec![transfer_ix],
    );

    assert!(
        sign_result.is_err(),
        "Transaction should fail with disabled sub-account"
    );
    // warp ahead 10 slots
    context.svm.warp_to_slot(10);
    // Re-enable the sub-account using the sub-account authority
    let enable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &sol_authority,
        role_id,
        sol_authority_role_id,
        true, // enabled
    );

    assert!(
        enable_result.is_err(),
        "Transaction should fail with toggling with non All authority"
    );

    // Re-enable the sub-account using the sub-account authority
    let enable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &manage_authority,
        role_id,
        manage_authority_role_id,
        true, // enabled
    )
    .unwrap();

    // Verify the sub-account is enabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's enabled
    let mut cursor = 0;
    let mut found_enabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(sub_account_action.enabled, "Sub-account should be enabled");
                found_enabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    context.svm.warp_to_slot(1000);
    context.svm.expire_blockhash();
    // Now the transaction should succeed with the enabled sub-account
    let transfer_amount = 1_000_000;
    let transfer_ix = solana_system_interface::instruction::transfer(
        &sub_account,
        &recipient.pubkey(),
        transfer_amount,
    );

    let sign_result = sub_account_sign(
        &mut context,
        &swig_key,
        &sub_account,
        &sub_account_authority,
        role_id,
        vec![transfer_ix],
    )
    .unwrap();

    // Verify the funds were transferred
    let recipient_balance = context
        .svm
        .get_account(&recipient.pubkey())
        .unwrap()
        .lamports;
    assert_eq!(
        recipient_balance,
        1_000_000 + transfer_amount,
        "Recipient's balance didn't increase by the correct amount"
    );
}

// Test that a non-root authority without proper permissions cannot disable a
// sub-account
#[test_log::test]
fn test_non_root_authority_cannot_disable_sub_account() {
    let mut context = setup_test_context().unwrap();

    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    // Create a new authority with some permissions but NOT the ManageAuthority
    // permission
    let unauthorized_authority = Keypair::new();
    context
        .svm
        .airdrop(&unauthorized_authority.pubkey(), 10_000_000_000)
        .unwrap();

    // Add the unauthorized authority with insufficient permissions (not including
    // ManageAuthority or All)
    add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: unauthorized_authority.pubkey().as_ref(),
        },
        // Give it some permission but not SubAccount or ManageAuthority
        vec![ClientAction::SolLimit(SolLimit { amount: 1000 })],
    )
    .unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Attempt to disable the sub-account using the unauthorized authority - this
    // should fail
    let disable_result = toggle_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &unauthorized_authority,
        2, // The authority exists but lacks permissions
        1,
        false, // disabled
    );

    assert!(
        disable_result.is_err(),
        "Authority without proper permissions should not be able to disable the sub-account"
    );

    // Verify the sub-account is still enabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's still enabled
    let mut cursor = 0;
    let mut found_enabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(
                    sub_account_action.enabled,
                    "Sub-account should still be enabled"
                );
                found_enabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    assert!(found_enabled_action, "SubAccount action not found");
}

// Test that a non-root authority without proper permissions cannot withdraw
// from a sub-account
#[test_log::test]
fn test_non_root_authority_cannot_withdraw_from_sub_account() {
    let mut context = setup_test_context().unwrap();

    // Set up the test environment
    let (swig_key, root_authority, sub_account_authority, id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();

    // Create a new authority with some permissions but NOT the withdrawal
    // permission
    let unauthorized_authority = Keypair::new();
    context
        .svm
        .airdrop(&unauthorized_authority.pubkey(), 10_000_000_000)
        .unwrap();

    // Add the unauthorized authority with insufficient permissions
    add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: unauthorized_authority.pubkey().as_ref(),
        },
        // Give it some permission but not SubAccount or All
        vec![ClientAction::SolLimit(SolLimit { amount: 1000 })],
    )
    .unwrap();

    // Create the sub-account with the sub-account authority
    let role_id = 1;
    let sub_account =
        create_sub_account(&mut context, &swig_key, &sub_account_authority, role_id, id).unwrap();

    // Fund the sub-account with some SOL
    let initial_balance = 5_000_000_000;
    context.svm.airdrop(&sub_account, initial_balance).unwrap();

    // Attempt to withdraw from the sub-account using the unauthorized authority -
    // this should fail
    let withdraw_amount = 1_000_000_000;
    let withdraw_result = withdraw_from_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &unauthorized_authority,
        2, // The authority exists but lacks permissions
        withdraw_amount,
    );

    assert!(
        withdraw_result.is_err(),
        "Authority without proper permissions should not be able to withdraw from the sub-account"
    );

    // Verify the sub-account is still enabled by checking the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles.get_role(role_id).unwrap().unwrap();

    // Find the SubAccount action and verify it's still enabled
    let mut cursor = 0;
    let mut found_enabled_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            if sub_account_action.sub_account == sub_account.to_bytes() {
                assert!(
                    sub_account_action.enabled,
                    "Sub-account should still be enabled"
                );
                found_enabled_action = true;
                break;
            }
        }

        cursor += action_header.length() as usize;
    }

    assert!(found_enabled_action, "SubAccount action not found");

    // Verify the balances were not changed
    let sub_account_data = context.svm.get_account(&sub_account).unwrap();
    // Calculate the rent-exempt minimum for the sub-account
    let rent = context.svm.get_sysvar::<Rent>();
    let rent_exempt_minimum = rent.minimum_balance(sub_account_data.data.len());
    let sub_account_balance = sub_account_data.lamports - rent_exempt_minimum;
    assert_eq!(
        sub_account_balance, initial_balance,
        "Sub-account balance should not have changed"
    );
}

#[test_log::test]
fn test_withdraw_token_from_sub_account() {
    let mut context = setup_test_context().unwrap();
    let (swig_key, root_authority, sub_account_authority, authority_id) =
        setup_test_with_sub_account_authority(&mut context).unwrap();
    let (swig_wallet_address, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig_key.as_ref()), &program_id());
    let role_id = 1;
    let sub_account = create_sub_account(
        &mut context,
        &swig_key,
        &sub_account_authority,
        role_id,
        authority_id,
    )
    .unwrap();
    let mint_pubkey = setup_mint(&mut context.svm, &context.default_payer).unwrap();
    let swig_ata = setup_ata(
        &mut context.svm,
        &mint_pubkey,
        &swig_wallet_address,
        &context.default_payer,
    )
    .unwrap();

    let sub_account_ata = setup_ata(
        &mut context.svm,
        &mint_pubkey,
        &sub_account,
        &context.default_payer,
    )
    .unwrap();
    let initial_token_amount = 1000;
    mint_to(
        &mut context.svm,
        &mint_pubkey,
        &context.default_payer,
        &sub_account_ata,
        initial_token_amount,
    )
    .unwrap();
    let before =
        [swig_key, sub_account, sub_account_ata, swig_ata].map(|key| context.svm.get_account(&key));
    for count in [7, 8] {
        let mut ix = WithdrawFromSubAccountInstruction::new_token_with_ed25519_authority(
            swig_key,
            root_authority.pubkey(),
            context.default_payer.pubkey(),
            sub_account,
            swig_wallet_address,
            sub_account_ata,
            swig_ata,
            spl_token::id(),
            0,
            initial_token_amount,
        )
        .unwrap();
        ix.accounts.truncate(count);
        let message = v0::Message::try_compile(
            &context.default_payer.pubkey(),
            &[ix],
            &[],
            context.svm.latest_blockhash(),
        )
        .unwrap();
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V0(message),
            &[&context.default_payer, &root_authority],
        )
        .unwrap();
        assert_eq!(
            context.svm.send_transaction(tx).unwrap_err().err,
            TransactionError::InstructionError(
                0,
                InstructionError::Custom(swig::error::SwigError::InvalidAccountsLength as u32)
            )
        );
        assert_eq!(
            [swig_key, sub_account, sub_account_ata, swig_ata]
                .map(|key| context.svm.get_account(&key)),
            before
        );
    }
    let withdraw_result = withdraw_token_from_sub_account(
        &mut context,
        &swig_key,
        &sub_account,
        &root_authority,
        &sub_account_ata,
        &swig_ata,
        &spl_token::id(),
        0,
        initial_token_amount,
    )
    .unwrap();

    let sub_account_ata_after_balance = context.svm.get_account(&sub_account_ata).unwrap();
    let swig_ata_after_balance = context.svm.get_account(&swig_ata).unwrap();
    let sub_account_token_account =
        spl_token::state::Account::unpack(&sub_account_ata_after_balance.data).unwrap();
    let swig_token_account =
        spl_token::state::Account::unpack(&swig_ata_after_balance.data).unwrap();
    assert_eq!(sub_account_token_account.amount, 0);
    assert_eq!(swig_token_account.amount, initial_token_amount);
}

#[test_log::test]
fn test_all_permission_cannot_create_sub_account() {
    let mut context = setup_test_context().unwrap();

    let root_authority = Keypair::new();
    let all_permission_authority = Keypair::new();

    // Airdrop to both authorities
    context
        .svm
        .airdrop(&root_authority.pubkey(), 10_000_000_000)
        .unwrap();
    context
        .svm
        .airdrop(&all_permission_authority.pubkey(), 10_000_000_000)
        .unwrap();

    let id = rand::random::<[u8; 32]>();

    // Create a swig account with the root authority
    let (swig_key, _) = create_swig_ed25519(&mut context, &root_authority, id).unwrap();

    // Add an authority with ONLY All permission (not SubAccount permission)
    add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: all_permission_authority.pubkey().as_ref(),
        },
        vec![ClientAction::All(All {})],
    )
    .unwrap();

    // Get the all permission authority's role ID
    let swig_account = context.svm.get_account(&swig_key).unwrap();
    let swig_state = SwigWithRoles::from_bytes(&swig_account.data).unwrap();
    let all_permission_role_id = swig_state
        .lookup_role_id(all_permission_authority.pubkey().as_ref())
        .unwrap()
        .expect("All permission authority should exist");

    // Derive the sub-account address that would be created
    let role_id_bytes = all_permission_role_id.to_le_bytes();
    let (sub_account, sub_account_bump) =
        Pubkey::find_program_address(&sub_account_seeds(&id, &role_id_bytes), &program_id());

    // Now attempt to create a sub-account using the all permission authority
    // This should FAIL because All permission alone should not allow sub-account
    // creation (requires explicit SubAccount permission)
    let create_sub_account_ix = CreateSubAccountInstruction::new_with_ed25519_authority(
        swig_key,
        all_permission_authority.pubkey(),
        all_permission_authority.pubkey(),
        sub_account,
        all_permission_role_id,
        sub_account_bump,
    )
    .unwrap();

    let message = v0::Message::try_compile(
        &all_permission_authority.pubkey(),
        &[create_sub_account_ix],
        &[],
        context.svm.latest_blockhash(),
    )
    .unwrap();

    let tx =
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&all_permission_authority])
            .unwrap();

    let create_sub_account_result = context.svm.send_transaction(tx);

    // The operation should fail - All permission should not allow sub-account
    // creation without explicit SubAccount permission
    assert!(
        create_sub_account_result.is_err(),
        "All permission should NOT be able to create sub-accounts without explicit SubAccount \
         permission"
    );

    // Verify it's the AuthorityCannotCreateSubAccount error (error code 36 = 0x24)
    let error_msg = format!("{:?}", create_sub_account_result.unwrap_err());
    assert!(
        error_msg.contains("Custom(36)"),
        "Expected AuthorityCannotCreateSubAccount error (code 36), got: {}",
        error_msg
    );

    // Verify no sub-account was created
    let sub_account_result = context.svm.get_account(&sub_account);
    assert!(
        sub_account_result.is_none(),
        "Sub-account should not have been created"
    );
}

// Test that a role with both `All` and `SubAccount` permissions can create a
// sub-account
#[test_log::test]
fn test_all_and_sub_account_permission_can_create_sub_account() {
    let mut context = setup_test_context().unwrap();

    let root_authority = Keypair::new();
    let all_and_sub_account_authority = Keypair::new();

    // Airdrop to both authorities
    context
        .svm
        .airdrop(&root_authority.pubkey(), 10_000_000_000)
        .unwrap();
    context
        .svm
        .airdrop(&all_and_sub_account_authority.pubkey(), 10_000_000_000)
        .unwrap();

    let id = rand::random::<[u8; 32]>();

    // Create a swig account with the root authority
    let (swig_key, _) = create_swig_ed25519(&mut context, &root_authority, id).unwrap();

    // Add an authority with BOTH All and SubAccount permissions
    add_authority_with_ed25519_root(
        &mut context,
        &swig_key,
        &root_authority,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: all_and_sub_account_authority.pubkey().as_ref(),
        },
        vec![
            ClientAction::All(All {}),
            ClientAction::SubAccount(SubAccount::new_for_creation()),
        ],
    )
    .unwrap();

    // Get the all and sub-account authority's role ID
    let swig_account = context.svm.get_account(&swig_key).unwrap();
    let swig_state = SwigWithRoles::from_bytes(&swig_account.data).unwrap();
    let all_and_sub_account_role_id = swig_state
        .lookup_role_id(all_and_sub_account_authority.pubkey().as_ref())
        .unwrap()
        .expect("All and SubAccount permission authority should exist");

    // Create the sub-account with the authority that has both All and SubAccount
    // permissions
    let sub_account = create_sub_account(
        &mut context,
        &swig_key,
        &all_and_sub_account_authority,
        all_and_sub_account_role_id,
        id,
    )
    .unwrap();

    // Verify the sub-account was created as a system program owned account (not
    // program owned)
    let sub_account_data = context.svm.get_account(&sub_account).unwrap();
    assert_eq!(
        sub_account_data.owner,
        solana_system_interface::program::id()
    );

    // Verify the sub-account data is now stored in the SubAccount action
    let swig_account_data = context.svm.get_account(&swig_key).unwrap();
    let swig_with_roles = SwigWithRoles::from_bytes(&swig_account_data.data).unwrap();
    let role = swig_with_roles
        .get_role(all_and_sub_account_role_id)
        .unwrap()
        .unwrap();

    // Find the SubAccount action and verify its data
    let mut cursor = 0;
    let mut found_sub_account_action = false;

    for _i in 0..role.position.num_actions() {
        let action_header =
            unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN]) }.unwrap();
        cursor += Action::LEN;

        if action_header.permission().unwrap() == Permission::SubAccount {
            let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
            let sub_account_action = unsafe { SubAccount::load_unchecked(action_data) }.unwrap();

            // Verify the sub-account action contains the sub-account pubkey
            assert_eq!(sub_account_action.sub_account, sub_account.to_bytes());
            found_sub_account_action = true;
            break;
        }

        cursor += action_header.length() as usize;
    }

    assert!(found_sub_account_action, "SubAccount action not found");

    // Additional assertions to verify key requirements

    // 1. Verify sub-account is system program owned
    assert_eq!(
        sub_account_data.owner,
        solana_system_interface::program::id(),
        "Sub-account should be owned by system program"
    );

    // 2. Verify sub-account address is derived correctly from seeds
    let role_id_bytes = all_and_sub_account_role_id.to_le_bytes();
    let (expected_sub_account, _expected_bump) = solana_sdk::pubkey::Pubkey::find_program_address(
        &[b"sub-account", &id, &role_id_bytes],
        &program_id(),
    );
    assert_eq!(
        sub_account, expected_sub_account,
        "Sub-account address should match derived PDA"
    );

    // 3. Verify sub-account is funded with rent-exempt minimum balance
    let rent = context.svm.get_sysvar::<solana_sdk::sysvar::rent::Rent>();
    let minimum_balance = rent.minimum_balance(0); // 0 space for system account
    assert!(
        sub_account_data.lamports >= minimum_balance,
        "Sub-account should have at least rent-exempt minimum balance. Has: {}, Required: {}",
        sub_account_data.lamports,
        minimum_balance
    );
}

#[test]
fn disabled_child_cannot_be_created_again_into_an_unused_slot() {
    let mut context = setup_test_context().unwrap();
    let root = Keypair::new();
    let delegate = Keypair::new();
    let id = rand::random();
    let (swig, _) = create_swig_ed25519(&mut context, &root, id).unwrap();
    context.svm.airdrop(&root.pubkey(), 1_000_000_000).unwrap();
    context
        .svm
        .airdrop(&delegate.pubkey(), 1_000_000_000)
        .unwrap();
    add_authority_with_ed25519_root(
        &mut context,
        &swig,
        &root,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: delegate.pubkey().as_ref(),
        },
        vec![
            ClientAction::SubAccount(SubAccount::new_for_creation()),
            ClientAction::SubAccount(SubAccount::new_for_creation()),
        ],
    )
    .unwrap();
    let child = create_sub_account(&mut context, &swig, &delegate, 1, id).unwrap();

    toggle_sub_account(&mut context, &swig, &child, &root, 1, 0, false).unwrap();
    let before = context.svm.get_account(&swig).unwrap();
    let balance = context.svm.get_account(&child).unwrap();
    let (_, bump) =
        Pubkey::find_program_address(&sub_account_seeds(&id, &1u32.to_le_bytes()), &program_id());
    let ix = CreateSubAccountInstruction::new_with_ed25519_authority(
        swig,
        delegate.pubkey(),
        delegate.pubkey(),
        child,
        1,
        bump,
    )
    .unwrap();
    context.svm.expire_blockhash();
    let error = send_single(&mut context, &delegate, ix).unwrap_err();
    assert!(
        format!("{error:?}").contains(&format!(
            "Custom({})",
            swig::error::SwigError::SubAccountAlreadyExists as u32
        )),
        "{error:?}"
    );
    assert_eq!(context.svm.get_account(&swig).unwrap(), before);
    assert_eq!(context.svm.get_account(&child).unwrap(), balance);
    assert_eq!(active_sub_account_count(&context, &swig), 1);
}

#[test]
fn configured_v1_child_rent_survives_maximum_withdrawal() {
    for configured in [false, true] {
        let mut context = setup_test_context().unwrap();
        let (swig, root, delegate, id) =
            setup_test_with_sub_account_authority(&mut context).unwrap();
        let child = create_sub_account(&mut context, &swig, &delegate, 1, id).unwrap();
        if configured {
            set_rent_claimer_with_ed25519(&mut context, &swig, &root, 0, Pubkey::new_unique())
                .unwrap();
        }
        context.svm.airdrop(&child, 1_000_000).unwrap();
        let reserve = if configured {
            context.svm.minimum_balance_for_rent_exemption(0)
        } else {
            0
        };
        let balance = context.svm.get_account(&child).unwrap().lamports;
        if configured {
            let before = context.svm.get_account(&swig).unwrap();
            let err = withdraw_from_sub_account(
                &mut context,
                &swig,
                &child,
                &root,
                0,
                balance - reserve + 1,
            )
            .unwrap_err();
            assert!(
                format!("{err:?}").contains(&format!(
                    "custom program error: 0x{:x}",
                    swig_state::SwigAuthenticateError::PermissionDeniedInsufficientBalance as u32
                )),
                "{err:?}"
            );
            assert_eq!(context.svm.get_account(&child).unwrap().lamports, balance);
            assert_eq!(context.svm.get_account(&swig).unwrap(), before);
        }
        withdraw_from_sub_account(&mut context, &swig, &child, &root, 0, balance - reserve)
            .unwrap();
        assert_eq!(
            context.svm.get_account(&child).map_or(0, |a| a.lamports),
            reserve
        );
    }
}

#[test]
fn closing_legacy_duplicate_child_bindings_retires_every_record() {
    let mut context = setup_test_context().unwrap();
    let root = Keypair::new();
    let delegate = Keypair::new();
    let id = rand::random();
    let (swig, _) = create_swig_ed25519(&mut context, &root, id).unwrap();
    context.svm.airdrop(&root.pubkey(), 1_000_000_000).unwrap();
    context
        .svm
        .airdrop(&delegate.pubkey(), 1_000_000_000)
        .unwrap();
    add_authority_with_ed25519_root(
        &mut context,
        &swig,
        &root,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: delegate.pubkey().as_ref(),
        },
        vec![
            ClientAction::SubAccount(SubAccount::new_for_creation()),
            ClientAction::SubAccount(SubAccount::new_for_creation()),
        ],
    )
    .unwrap();
    let child = create_sub_account(&mut context, &swig, &delegate, 1, id).unwrap();

    // Inject the historical duplicate binding so this close test also works
    // after creation itself is hardened against recreating an existing child.
    let mut account = context.svm.get_account(&swig).unwrap();
    let parts = Swig::split_parts_mut(&mut account.data).unwrap();
    let role = Swig::get_mut_role(1, parts.roles).unwrap().unwrap();
    let stride = Action::LEN + SubAccount::LEN;
    let (first, second) = role.actions.split_at_mut(stride);
    second[Action::LEN..stride].copy_from_slice(&first[Action::LEN..stride]);
    context.svm.set_account(swig, account).unwrap();
    toggle_sub_account(&mut context, &swig, &child, &root, 1, 0, false).unwrap();
    strip_active_count_tail(&mut context, &swig);
    let (wallet, _) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id());
    let child_balance = context.svm.get_account(&child).unwrap().lamports;
    let before = context.svm.get_account(&wallet).unwrap().lamports;
    let ix = CloseSubAccountV1Instruction::new_with_ed25519_authority(
        swig,
        root.pubkey(),
        child,
        wallet,
        None,
        root.pubkey(),
        0,
        1,
    )
    .unwrap();
    send_single(&mut context, &root, ix).unwrap();
    assert_eq!(active_sub_account_count(&context, &swig), 0);
    assert_eq!(
        context.svm.get_account(&wallet).unwrap().lamports,
        before + child_balance
    );
    let account = context.svm.get_account(&swig).unwrap();
    let state = SwigWithRoles::from_bytes(&account.data).unwrap();
    let role = state.get_role(1).unwrap().unwrap();
    assert!(role
        .get_action::<SubAccount>(child.as_ref())
        .unwrap()
        .is_none());
    let mut count = 0;
    for action in role.actions.chunks_exact(Action::LEN + SubAccount::LEN) {
        let binding = unsafe { SubAccount::load_unchecked(&action[Action::LEN..]).unwrap() };
        assert_eq!(binding.sub_account, CLOSED_SUB_ACCOUNT);
        assert!(!binding.enabled);
        count += 1;
    }
    assert_eq!(count, 2);
}
