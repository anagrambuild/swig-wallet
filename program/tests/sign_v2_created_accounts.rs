#![cfg(not(feature = "program_scope_test"))]

mod common;

use common::*;
use litesvm_token::{spl_token, CreateAssociatedTokenAccount, CreateMint, MintTo};
use solana_sdk::{
    instruction::{AccountMeta, Instruction, InstructionError},
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::{Transaction, TransactionError},
};
use spl_token::instruction as tk;
use spl_token_2022_interface::instruction as tk22;
use swig::error::SwigError;
use swig_interface::{
    compact_instructions, AddAuthorityInstruction, AuthorityConfig, ClientAction,
};
use swig_state::{
    action::{program::Program, program_curated::ProgramCurated, token_limit::TokenLimit},
    authority::AuthorityType,
    swig::swig_wallet_address_seeds,
    IntoBytes,
};

const ATA_PROGRAM_ID: Pubkey = solana_sdk::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

fn send(
    context: &mut SwigTestContext,
    signers: &[&Keypair],
    ix: Instruction,
) -> Result<(), TransactionError> {
    context.svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&signers[0].pubkey()),
        signers,
        context.svm.latest_blockhash(),
    );
    context
        .svm
        .send_transaction(tx)
        .map(|_| ())
        .map_err(|e| e.err)
}

fn sign_v2(
    swig: Pubkey,
    wallet: Pubkey,
    authority: Pubkey,
    role_id: u32,
    inner: Vec<Instruction>,
) -> Instruction {
    let base = vec![
        AccountMeta::new(swig, false),
        AccountMeta::new(wallet, false),
        AccountMeta::new_readonly(authority, true),
    ];
    let (accounts, compact) = compact_instructions(wallet, base, inner).unwrap();
    let payload = compact.into_bytes().unwrap();
    let args = swig::actions::sign_v2::SignV2Args::new(role_id, payload.len() as u16);
    Instruction {
        program_id: program_id(),
        accounts,
        data: [args.into_bytes().unwrap(), &payload, &[2]].concat(),
    }
}

fn create_ata_ix(
    payer: Pubkey,
    ata: Pubkey,
    owner: Pubkey,
    mint: Pubkey,
    token_program: Pubkey,
) -> Instruction {
    Instruction {
        program_id: ATA_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(ata, false),
            AccountMeta::new_readonly(owner, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(token_program, false),
        ],
        data: vec![0],
    }
}

#[test]
fn limited_role_cannot_approve_delegate_on_newly_created_wallet_ata() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let mint_m = CreateMint::new(&mut context.svm, &payer)
        .decimals(6)
        .send()
        .unwrap();

    let root = Keypair::new();
    let agent = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![
            ClientAction::ProgramCurated(ProgramCurated::new()),
            ClientAction::Program(Program {
                program_id: ATA_PROGRAM_ID.to_bytes(),
            }),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint_m.to_bytes(),
                current_amount: 10,
            }),
        ],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let wallet_ata_m = Pubkey::find_program_address(
        &[wallet.as_ref(), spl_token::ID.as_ref(), mint_m.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0;
    let create_ata = create_ata_ix(agent.pubkey(), wallet_ata_m, wallet, mint_m, spl_token::ID);
    let approve = tk::approve(
        &spl_token::ID,
        &wallet_ata_m,
        &agent.pubkey(),
        &wallet,
        &[],
        u64::MAX,
    )
    .unwrap();

    let err = send(
        &mut context,
        &[&agent],
        sign_v2(swig, wallet, agent.pubkey(), 1, vec![create_ata, approve]),
    )
    .unwrap_err();
    assert_eq!(
        err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32)
        )
    );
}

#[test]
fn limited_role_cannot_approve_delegate_on_newly_created_token_2022_wallet_ata() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let mint_kp = Keypair::new();
    let mint_m = mint_kp.pubkey();
    let mint_len =
        <spl_token_2022_interface::state::Mint as solana_program::program_pack::Pack>::LEN;
    let create_mint_ixs = vec![
        solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &mint_m,
            context.svm.minimum_balance_for_rent_exemption(mint_len),
            mint_len as u64,
            &spl_token_2022_interface::ID,
        ),
        tk22::initialize_mint2(
            &spl_token_2022_interface::ID,
            &mint_m,
            &payer.pubkey(),
            None,
            6,
        )
        .unwrap(),
    ];
    context.svm.expire_blockhash();
    context
        .svm
        .send_transaction(Transaction::new_signed_with_payer(
            &create_mint_ixs,
            Some(&payer.pubkey()),
            &[&payer, &mint_kp],
            context.svm.latest_blockhash(),
        ))
        .unwrap();

    let root = Keypair::new();
    let agent = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![
            ClientAction::ProgramCurated(ProgramCurated::new()),
            ClientAction::Program(Program {
                program_id: ATA_PROGRAM_ID.to_bytes(),
            }),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint_m.to_bytes(),
                current_amount: 10,
            }),
        ],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let wallet_ata_m = Pubkey::find_program_address(
        &[
            wallet.as_ref(),
            spl_token_2022_interface::ID.as_ref(),
            mint_m.as_ref(),
        ],
        &ATA_PROGRAM_ID,
    )
    .0;
    let create_ata = create_ata_ix(
        agent.pubkey(),
        wallet_ata_m,
        wallet,
        mint_m,
        spl_token_2022_interface::ID,
    );
    let approve = tk22::approve(
        &spl_token_2022_interface::ID,
        &wallet_ata_m,
        &agent.pubkey(),
        &wallet,
        &[],
        u64::MAX,
    )
    .unwrap();

    let err = send(
        &mut context,
        &[&agent],
        sign_v2(swig, wallet, agent.pubkey(), 1, vec![create_ata, approve]),
    )
    .unwrap_err();
    assert_eq!(
        err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32)
        )
    );
}

#[test]
fn limited_role_cannot_take_over_owner_or_close_authority_on_newly_created_wallet_ata() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let mint_m = CreateMint::new(&mut context.svm, &payer)
        .decimals(6)
        .send()
        .unwrap();

    let root = Keypair::new();
    let agent = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![
            ClientAction::ProgramCurated(ProgramCurated::new()),
            ClientAction::Program(Program {
                program_id: ATA_PROGRAM_ID.to_bytes(),
            }),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint_m.to_bytes(),
                current_amount: 10,
            }),
        ],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let wallet_ata_m = Pubkey::find_program_address(
        &[wallet.as_ref(), spl_token::ID.as_ref(), mint_m.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0;

    // 1. SetAuthority(AccountOwner) takeover must fail.
    let create_ata = create_ata_ix(agent.pubkey(), wallet_ata_m, wallet, mint_m, spl_token::ID);
    let hijack_owner = tk::set_authority(
        &spl_token::ID,
        &wallet_ata_m,
        Some(&agent.pubkey()),
        tk::AuthorityType::AccountOwner,
        &wallet,
        &[],
    )
    .unwrap();
    let err = send(
        &mut context,
        &[&agent],
        sign_v2(
            swig,
            wallet,
            agent.pubkey(),
            1,
            vec![create_ata.clone(), hijack_owner],
        ),
    )
    .unwrap_err();
    assert_eq!(
        err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32)
        )
    );

    // 2. SetAuthority(CloseAccount) takeover must fail.
    let hijack_close = tk::set_authority(
        &spl_token::ID,
        &wallet_ata_m,
        Some(&agent.pubkey()),
        tk::AuthorityType::CloseAccount,
        &wallet,
        &[],
    )
    .unwrap();
    let err = send(
        &mut context,
        &[&agent],
        sign_v2(
            swig,
            wallet,
            agent.pubkey(),
            1,
            vec![create_ata, hijack_close],
        ),
    )
    .unwrap_err();
    assert_eq!(
        err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32)
        )
    );
}

#[test]
fn limited_role_cannot_bypass_token_limit_or_close_permission_on_newly_created_wallet_ata() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let mint_m = CreateMint::new(&mut context.svm, &payer)
        .decimals(6)
        .send()
        .unwrap();

    let root = Keypair::new();
    let agent = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let agent_ata = CreateAssociatedTokenAccount::new(&mut context.svm, &payer, &mint_m)
        .owner(&agent.pubkey())
        .send()
        .unwrap();
    MintTo::new(&mut context.svm, &payer, &mint_m, &agent_ata, 1_000)
        .send()
        .unwrap();

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![
            ClientAction::ProgramCurated(ProgramCurated::new()),
            ClientAction::Program(Program {
                program_id: ATA_PROGRAM_ID.to_bytes(),
            }),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint_m.to_bytes(),
                current_amount: 10,
            }),
        ],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let wallet_ata_m = Pubkey::find_program_address(
        &[wallet.as_ref(), spl_token::ID.as_ref(), mint_m.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0;
    let create_ata = create_ata_ix(agent.pubkey(), wallet_ata_m, wallet, mint_m, spl_token::ID);

    // 1. Create wallet ATA, fund it with 1_000, then drain 1_000 (exceeding TokenLimit 10) must fail.
    let fund = tk::transfer(
        &spl_token::ID,
        &agent_ata,
        &wallet_ata_m,
        &agent.pubkey(),
        &[],
        1_000,
    )
    .unwrap();
    let drain = tk::transfer(
        &spl_token::ID,
        &wallet_ata_m,
        &agent_ata,
        &wallet,
        &[],
        1_000,
    )
    .unwrap();
    let err = send(
        &mut context,
        &[&agent],
        sign_v2(
            swig,
            wallet,
            agent.pubkey(),
            1,
            vec![create_ata.clone(), fund, drain],
        ),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TransactionError::InstructionError(0, InstructionError::Custom(_))
    ));

    // 2. Create wallet ATA and close it without CloseSwigAuthority must fail.
    let close =
        tk::close_account(&spl_token::ID, &wallet_ata_m, &agent.pubkey(), &wallet, &[]).unwrap();
    let err = send(
        &mut context,
        &[&agent],
        sign_v2(swig, wallet, agent.pubkey(), 1, vec![create_ata, close]),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TransactionError::InstructionError(0, InstructionError::Custom(_))
    ));
}

#[test]
fn limited_role_can_cleanly_create_wallet_and_recipient_atas() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let mint_m = CreateMint::new(&mut context.svm, &payer)
        .decimals(6)
        .send()
        .unwrap();

    let root = Keypair::new();
    let agent = Keypair::new();
    let recipient = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![
            ClientAction::ProgramCurated(ProgramCurated::new()),
            ClientAction::Program(Program {
                program_id: ATA_PROGRAM_ID.to_bytes(),
            }),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint_m.to_bytes(),
                current_amount: 100,
            }),
        ],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let wallet_ata_m = Pubkey::find_program_address(
        &[wallet.as_ref(), spl_token::ID.as_ref(), mint_m.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0;
    let recipient_ata_m = Pubkey::find_program_address(
        &[
            recipient.pubkey().as_ref(),
            spl_token::ID.as_ref(),
            mint_m.as_ref(),
        ],
        &ATA_PROGRAM_ID,
    )
    .0;

    // 1. Cleanly creating the wallet's ATA succeeds.
    let create_wallet_ata =
        create_ata_ix(agent.pubkey(), wallet_ata_m, wallet, mint_m, spl_token::ID);
    send(
        &mut context,
        &[&agent],
        sign_v2(swig, wallet, agent.pubkey(), 1, vec![create_wallet_ata]),
    )
    .expect("clean wallet ATA creation should succeed");

    // 2. Fund wallet ATA, then create recipient ATA + transfer within TokenLimit succeeds.
    MintTo::new(&mut context.svm, &payer, &mint_m, &wallet_ata_m, 100)
        .send()
        .unwrap();
    let create_recipient_ata = create_ata_ix(
        agent.pubkey(),
        recipient_ata_m,
        recipient.pubkey(),
        mint_m,
        spl_token::ID,
    );
    let transfer = tk::transfer(
        &spl_token::ID,
        &wallet_ata_m,
        &recipient_ata_m,
        &wallet,
        &[],
        50,
    )
    .unwrap();
    send(
        &mut context,
        &[&agent],
        sign_v2(
            swig,
            wallet,
            agent.pubkey(),
            1,
            vec![create_recipient_ata, transfer],
        ),
    )
    .expect("creating recipient ATA and transferring within TokenLimit should succeed");
}

#[test]
fn limited_role_cannot_create_stake_account_with_mismatched_staker() {
    let mut context = setup_test_context().unwrap();
    let payer = context.default_payer.insecure_clone();
    let root = Keypair::new();
    let agent = Keypair::new();
    let stake_account = Keypair::new();
    context
        .svm
        .airdrop(&agent.pubkey(), 10_000_000_000)
        .unwrap();
    let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
    let wallet =
        Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id()).0;

    let add = AddAuthorityInstruction::new_with_ed25519_authority(
        swig,
        payer.pubkey(),
        root.pubkey(),
        0,
        AuthorityConfig {
            authority_type: AuthorityType::Ed25519,
            authority: agent.pubkey().as_ref(),
        },
        vec![ClientAction::ProgramCurated(ProgramCurated::new())],
    )
    .unwrap();
    send(&mut context, &[&payer, &root], add).unwrap();

    let rent = context.svm.minimum_balance_for_rent_exemption(200);
    let create_stake = solana_system_interface::instruction::create_account(
        &agent.pubkey(),
        &stake_account.pubkey(),
        rent,
        200,
        &solana_stake_interface::program::ID,
    );
    let init_stake = solana_stake_interface::instruction::initialize(
        &stake_account.pubkey(),
        &solana_stake_interface::state::Authorized {
            staker: agent.pubkey(),
            withdrawer: wallet,
        },
        &solana_stake_interface::state::Lockup::default(),
    );

    let err = send(
        &mut context,
        &[&agent, &stake_account],
        sign_v2(
            swig,
            wallet,
            agent.pubkey(),
            1,
            vec![create_stake, init_stake],
        ),
    )
    .unwrap_err();
    assert_eq!(
        err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(SwigError::AccountDataModifiedUnexpectedly as u32)
        )
    );
}
