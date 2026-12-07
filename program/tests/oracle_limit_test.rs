#![cfg(not(feature = "program_scope_test"))]

mod common;
use alloy_primitives::B256;
use alloy_signer::SignerSync;
use alloy_signer_local::{LocalSigner, PrivateKeySigner};
use common::*;
use litesvm::{
    types::{FailedTransactionMetadata, TransactionMetadata},
    LiteSVM,
};
use litesvm_token::{spl_token, CreateAssociatedTokenAccount};
use solana_ed25519_program::{
    new_ed25519_instruction_with_signature, offsets_to_ed25519_instruction, Ed25519SignatureOffsets,
};
use solana_program::program_pack::Pack;
use solana_sdk::{
    account::Account,
    clock::Clock,
    instruction::{AccountMeta, Instruction, InstructionError},
    message::{v0, VersionedMessage},
    native_token::LAMPORTS_PER_SOL,
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::{TransactionError, VersionedTransaction},
};
use spl_token_2022_interface::{instruction as token_instruction, state::Mint, ID as TOKEN_2022};
use swig::{
    developer_account::{DeveloperTier, DEVELOPER_ACCOUNT_REGISTRY_ID, DEVELOPER_ACCOUNT_SEED},
    error::SwigError,
};
use swig_interface::{AuthorityConfig, ClientAction, OracleLimitAccounts, SignV2Instruction};
use swig_state::{
    action::{
        all::All, oracle_limit::OracleLimit, oracle_recurring_limit::OracleRecurringLimit,
        program_all::ProgramAll, sol_limit::SolLimit, token_limit::TokenLimit,
    },
    authority::{programexec::ProgramExecAuthority, AuthorityType},
    oracle_quote::{DOMAIN, MAX_AGE_SLOTS, ORACLE_QUOTE_SIGNER},
    swig::{swig_wallet_address_seeds, SwigWithRoles},
    SwigAuthenticateError,
};

type TxResult = Result<TransactionMetadata, FailedTransactionMetadata>;

mod program_exec_test_program {
    solana_sdk::declare_id!("BXAu5ZWHnGun2XZjUZ9nqwiZ5dNVmofPGYdMC4rx4qLV");
}

const START_SLOT: u64 = 1_000;
const NOW: i64 = 1_800_000_000;
const DEVELOPER_ID: [u8; 32] = [9; 32];
const VALID_UNTIL: i64 = NOW + 1_000;
const BUDGET: u64 = 10_000_000;
const TRANSFER: u64 = LAMPORTS_PER_SOL / 100;
const TOKEN_TRANSFER: u64 = 1_000_000;
const SOL_RATE: (u64, u8) = (40_757_576_640_696, 49);
const TOKEN_RATE: (u64, u8) = (549_645_862_857, 39);
const ORACLE_SOL_SPEND_CEILING: u64 = 8_908;
const PRECOMPILE_INVALID_SIGNATURE: u32 = 2;

fn usd(amount: u64, (rate, shift): (u64, u8)) -> u64 {
    (amount as u128 * rate as u128).div_ceil(1u128 << shift) as u64
}

fn quote_message(slot: u64, entries: &[(Pubkey, (u64, u8))]) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&slot.to_le_bytes());
    message.push(entries.len() as u8);
    for (mint, (rate, shift)) in entries {
        message.extend_from_slice(mint.as_ref());
        message.extend_from_slice(&rate.to_le_bytes());
        message.push(*shift);
    }
    message
}

fn quote_instruction(signer: &Keypair, message: &[u8]) -> Instruction {
    let signature = <[u8; 64]>::from(signer.sign_message(message));
    new_ed25519_instruction_with_signature(message, &signature, &signer.pubkey().to_bytes())
}

fn quote_instruction_at(
    signer: &Keypair,
    message: &[u8],
    signatures: usize,
    public_key_offset: u16,
    signature_offset: u16,
) -> Instruction {
    let header = (2 + 14 * signatures) as u16;
    let message_offset = header + 96;
    let offsets = Ed25519SignatureOffsets {
        signature_offset,
        signature_instruction_index: u16::MAX,
        public_key_offset,
        public_key_instruction_index: u16::MAX,
        message_data_offset: message_offset,
        message_data_size: message.len() as u16,
        message_instruction_index: u16::MAX,
    };
    let mut instruction = offsets_to_ed25519_instruction(&vec![offsets; signatures]);
    let mut body = vec![0u8; 96];
    let key_at = (public_key_offset - header) as usize;
    let signature_at = (signature_offset - header) as usize;
    body[key_at..key_at + 32].copy_from_slice(signer.pubkey().as_ref());
    body[signature_at..signature_at + 64]
        .copy_from_slice(&<[u8; 64]>::from(signer.sign_message(message)));
    instruction.data.extend_from_slice(&body);
    instruction.data.extend_from_slice(message);
    instruction
}

fn developer_account_data(bump: u8, tier: u8, signer: &Pubkey, valid_until: i64) -> Vec<u8> {
    let mut data = vec![1, 1, bump, tier, 0, 0, 0, 0];
    data.extend_from_slice(&DEVELOPER_ID);
    data.extend_from_slice(signer.as_ref());
    data.extend_from_slice(&valid_until.to_le_bytes());
    data
}

fn send(
    svm: &mut LiteSVM,
    payer: &Pubkey,
    instructions: &[Instruction],
    signers: &[&Keypair],
) -> TxResult {
    svm.expire_blockhash();
    let message =
        v0::Message::try_compile(payer, instructions, &[], svm.latest_blockhash()).unwrap();
    let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), signers).unwrap();
    svm.send_transaction(tx)
}

fn assert_error(result: TxResult, instruction: u8, code: u32) {
    let err = result.expect_err("transaction should fail").err;
    assert_eq!(
        err,
        TransactionError::InstructionError(instruction, InstructionError::Custom(code))
    );
}

fn secp256k1_authority(wallet: &PrivateKeySigner) -> Vec<u8> {
    wallet
        .credential()
        .verifying_key()
        .to_encoded_point(false)
        .to_bytes()[1..]
        .to_vec()
}

fn secp256r1_keypair() -> (openssl::ec::EcKey<openssl::pkey::Private>, [u8; 33]) {
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        nid::Nid,
    };

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let signing_key = EcKey::generate(&group).unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let public_key = signing_key
        .public_key()
        .to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx)
        .unwrap();
    (signing_key, public_key.try_into().unwrap())
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    swig: Vec<u8>,
    wallet: u64,
    recipient: u64,
}

struct Fixture {
    context: SwigTestContext,
    quote_signer: Keypair,
    root: Keypair,
    swig: Pubkey,
    wallet: Pubkey,
    recipient: Pubkey,
    developer_account: Pubkey,
    developer_bump: u8,
    developer_signer: Keypair,
}

impl Fixture {
    fn new() -> Self {
        let quote_signer = Keypair::new();
        let mut program = std::fs::read("../target/deploy/swig.so").unwrap();
        let trusted: Vec<usize> = program
            .windows(32)
            .enumerate()
            .filter(|(_, window)| *window == ORACLE_QUOTE_SIGNER.as_slice())
            .map(|(at, _)| at)
            .collect();
        assert_eq!(
            trusted.len(),
            1,
            "the trusted quote key must occur exactly once in swig.so"
        );
        program[trusted[0]..trusted[0] + 32].copy_from_slice(quote_signer.pubkey().as_ref());

        let mut svm = LiteSVM::new();
        svm.add_program(program_id(), &program).unwrap();
        svm.warp_to_slot(START_SLOT);
        let mut clock = svm.get_sysvar::<Clock>();
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);

        let default_payer = Keypair::new();
        svm.airdrop(&default_payer.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        let mut context = SwigTestContext { svm, default_payer };

        let root = Keypair::new();
        let (swig, _) = create_swig_ed25519(&mut context, &root, rand::random()).unwrap();
        let wallet =
            Pubkey::find_program_address(&swig_wallet_address_seeds(swig.as_ref()), &program_id())
                .0;
        context.svm.airdrop(&wallet, 10 * LAMPORTS_PER_SOL).unwrap();
        let recipient = Pubkey::new_unique();
        context.svm.airdrop(&recipient, LAMPORTS_PER_SOL).unwrap();
        let developer_signer = Keypair::new();
        context
            .svm
            .airdrop(&developer_signer.pubkey(), LAMPORTS_PER_SOL)
            .unwrap();

        let (developer_account, developer_bump) = Pubkey::find_program_address(
            &[DEVELOPER_ACCOUNT_SEED, &DEVELOPER_ID],
            &Pubkey::new_from_array(DEVELOPER_ACCOUNT_REGISTRY_ID),
        );
        let mut fixture = Self {
            context,
            quote_signer,
            root,
            swig,
            wallet,
            recipient,
            developer_account,
            developer_bump,
            developer_signer,
        };
        let signer = fixture.developer_signer.pubkey();
        fixture.write_developer_account(DeveloperTier::Pro as u8, &signer, VALID_UNTIL);
        fixture
    }

    fn write_developer_account(&mut self, tier: u8, signer: &Pubkey, valid_until: i64) {
        let data = developer_account_data(self.developer_bump, tier, signer, valid_until);
        self.set_developer_account(
            self.developer_account,
            data,
            Pubkey::new_from_array(DEVELOPER_ACCOUNT_REGISTRY_ID),
        );
    }

    fn set_developer_account(&mut self, address: Pubkey, data: Vec<u8>, owner: Pubkey) {
        self.context
            .svm
            .set_account(
                address,
                Account {
                    lamports: LAMPORTS_PER_SOL,
                    data,
                    owner,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    fn add_role(&mut self, authority: AuthorityConfig, actions: Vec<ClientAction>) -> u32 {
        let identity = authority.authority.to_vec();
        add_authority_with_ed25519_root(
            &mut self.context,
            &self.swig,
            &self.root,
            authority,
            actions,
        )
        .unwrap();
        let account = self.context.svm.get_account(&self.swig).unwrap();
        let swig = SwigWithRoles::from_bytes(&account.data).unwrap();
        swig.lookup_role_id(&identity).unwrap().unwrap()
    }

    fn add_ed25519_role(&mut self, actions: Vec<ClientAction>) -> (Keypair, u32) {
        let authority = Keypair::new();
        let role_id = self.add_role(
            AuthorityConfig {
                authority_type: AuthorityType::Ed25519,
                authority: authority.pubkey().as_ref(),
            },
            actions,
        );
        (authority, role_id)
    }

    fn oracle_accounts(&self) -> OracleLimitAccounts {
        OracleLimitAccounts {
            developer_account: self.developer_account,
            developer_signer: self.developer_signer.pubkey(),
            developer_signer_writable: false,
        }
    }

    fn quote(&self, slot: u64, entries: &[(Pubkey, (u64, u8))]) -> Instruction {
        quote_instruction(&self.quote_signer, &quote_message(slot, entries))
    }

    fn sol_quote(&self) -> Instruction {
        self.quote(START_SLOT, &[(spl_token::native_mint::ID, SOL_RATE)])
    }

    fn sol_transfer(&self, lamports: u64) -> Instruction {
        solana_system_interface::instruction::transfer(&self.wallet, &self.recipient, lamports)
    }

    fn ed25519_sign(&self, authority: &Keypair, role_id: u32, inner: Instruction) -> Instruction {
        SignV2Instruction::new_ed25519_with_oracle_limit(
            self.swig,
            self.wallet,
            authority.pubkey(),
            inner,
            role_id,
            &[],
            &self.oracle_accounts(),
        )
        .unwrap()
    }

    fn send_ed25519(&mut self, authority: &Keypair, instructions: &[Instruction]) -> TxResult {
        let payer = self.context.default_payer.pubkey();
        send(
            &mut self.context.svm,
            &payer,
            instructions,
            &[
                &self.context.default_payer,
                authority,
                &self.developer_signer,
            ],
        )
    }

    fn oracle_amount(&self, role_id: u32) -> u64 {
        let account = self.context.svm.get_account(&self.swig).unwrap();
        let swig = SwigWithRoles::from_bytes(&account.data).unwrap();
        let role = swig.get_role(role_id).unwrap().unwrap();
        role.get_action::<OracleLimit>(&[]).unwrap().unwrap().amount
    }

    fn oracle_recurring_amount(&self, role_id: u32) -> u64 {
        let account = self.context.svm.get_account(&self.swig).unwrap();
        let swig = SwigWithRoles::from_bytes(&account.data).unwrap();
        let role = swig.get_role(role_id).unwrap().unwrap();
        role.get_action::<OracleRecurringLimit>(&[])
            .unwrap()
            .unwrap()
            .current_amount
    }

    fn sol_limit_amount(&self, role_id: u32) -> u64 {
        let account = self.context.svm.get_account(&self.swig).unwrap();
        let swig = SwigWithRoles::from_bytes(&account.data).unwrap();
        let role = swig.get_role(role_id).unwrap().unwrap();
        role.get_action::<SolLimit>(&[]).unwrap().unwrap().amount
    }

    fn snapshot(&self) -> Snapshot {
        let svm = &self.context.svm;
        Snapshot {
            swig: svm.get_account(&self.swig).unwrap().data,
            wallet: svm.get_balance(&self.wallet).unwrap(),
            recipient: svm.get_balance(&self.recipient).unwrap(),
        }
    }

    fn token_accounts(&mut self, token_program: &Pubkey) -> (Pubkey, Pubkey, Pubkey) {
        let payer = self.context.default_payer.insecure_clone();
        let mint_keypair = Keypair::new();
        let mint = mint_keypair.pubkey();
        let create_mint = solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &mint,
            self.context
                .svm
                .minimum_balance_for_rent_exemption(Mint::LEN),
            Mint::LEN as u64,
            token_program,
        );
        let initialize_mint =
            token_instruction::initialize_mint2(token_program, &mint, &payer.pubkey(), None, 9)
                .unwrap();
        send(
            &mut self.context.svm,
            &payer.pubkey(),
            &[create_mint, initialize_mint],
            &[&payer, &mint_keypair],
        )
        .unwrap();
        let source = CreateAssociatedTokenAccount::new(&mut self.context.svm, &payer, &mint)
            .owner(&self.wallet)
            .token_program_id(token_program)
            .send()
            .unwrap();
        let destination = CreateAssociatedTokenAccount::new(&mut self.context.svm, &payer, &mint)
            .owner(&self.recipient)
            .token_program_id(token_program)
            .send()
            .unwrap();
        let mint_to = token_instruction::mint_to(
            token_program,
            &mint,
            &source,
            &payer.pubkey(),
            &[],
            10 * TOKEN_TRANSFER,
        )
        .unwrap();
        send(
            &mut self.context.svm,
            &payer.pubkey(),
            &[mint_to],
            &[&payer],
        )
        .unwrap();
        (mint, source, destination)
    }

    fn token_balance(&self, account: &Pubkey) -> u64 {
        let data = self.context.svm.get_account(account).unwrap().data;
        u64::from_le_bytes(data[64..72].try_into().unwrap())
    }
}

fn oracle_role(amount: u64) -> Vec<ClientAction> {
    vec![
        ClientAction::ProgramAll(ProgramAll {}),
        ClientAction::OracleLimit(OracleLimit { amount }),
    ]
}

fn sol_fixture() -> (Fixture, Keypair, u32) {
    let mut fixture = Fixture::new();
    let (authority, role_id) = fixture.add_ed25519_role(oracle_role(BUDGET));
    (fixture, authority, role_id)
}

#[test_log::test]
fn new_errors_have_their_codes() {
    assert_eq!(SwigError::MissingOracleLimitAccounts as u32, 98);
}

#[test_log::test]
fn sol_spend_charges_its_ceiling_value() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let before = fixture.snapshot();

    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    let result = fixture.send_ed25519(&authority, &[quote, sign]).unwrap();

    println!(
        "CU_COMPARE oracle_sol_limit {}",
        result.compute_units_consumed
    );
    assert!(
        result.compute_units_consumed <= ORACLE_SOL_SPEND_CEILING,
        "oracle SOL spend consumed {} CU, exceeding {ORACLE_SOL_SPEND_CEILING}",
        result.compute_units_consumed
    );
    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
    let after = fixture.snapshot();
    assert_eq!(after.recipient, before.recipient + TRANSFER);
    assert_eq!(after.wallet, before.wallet - TRANSFER);
}

fn token_spend_charges_its_ceiling_value(token_program: Pubkey) {
    let (mut fixture, authority, role_id) = sol_fixture();
    let (mint, source, destination) = fixture.token_accounts(&token_program);
    let transfer = token_instruction::transfer_checked(
        &token_program,
        &source,
        &mint,
        &destination,
        &fixture.wallet,
        &[],
        TOKEN_TRANSFER,
        9,
    )
    .unwrap();

    let sign = fixture.ed25519_sign(&authority, role_id, transfer);
    let quote = fixture.quote(START_SLOT, &[(mint, TOKEN_RATE)]);
    fixture.send_ed25519(&authority, &[quote, sign]).unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TOKEN_TRANSFER, TOKEN_RATE)
    );
    assert_eq!(fixture.token_balance(&destination), TOKEN_TRANSFER);
    assert_eq!(fixture.token_balance(&source), 9 * TOKEN_TRANSFER);
}

#[test_log::test]
fn spl_token_spend_charges_its_ceiling_value() {
    token_spend_charges_its_ceiling_value(spl_token::ID);
}

#[test_log::test]
fn token_2022_spend_charges_its_ceiling_value() {
    token_spend_charges_its_ceiling_value(TOKEN_2022);
}

#[test_log::test]
fn sol_and_token_spends_share_one_quote_and_one_budget() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let (mint, source, destination) = fixture.token_accounts(&spl_token::ID);
    let token_transfer = spl_token::instruction::transfer(
        &spl_token::ID,
        &source,
        &destination,
        &fixture.wallet,
        &[],
        TOKEN_TRANSFER,
    )
    .unwrap();

    let quote = fixture.quote(
        START_SLOT,
        &[(spl_token::native_mint::ID, SOL_RATE), (mint, TOKEN_RATE)],
    );
    let sol_sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let token_sign = fixture.ed25519_sign(&authority, role_id, token_transfer);
    fixture
        .send_ed25519(&authority, &[quote, sol_sign, token_sign])
        .unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE) - usd(TOKEN_TRANSFER, TOKEN_RATE)
    );
    assert_eq!(fixture.token_balance(&destination), TOKEN_TRANSFER);
}

#[test_log::test]
fn a_spend_equal_to_the_budget_passes_and_one_micro_usd_over_fails() {
    let mut fixture = Fixture::new();
    let value = usd(TRANSFER, SOL_RATE);
    let (exact, exact_role) = fixture.add_ed25519_role(oracle_role(value));
    let (short, short_role) = fixture.add_ed25519_role(oracle_role(value - 1));

    let sign = fixture.ed25519_sign(&short, short_role, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    let before = fixture.snapshot();
    assert_error(
        fixture.send_ed25519(&short, &[quote, sign]),
        1,
        SwigAuthenticateError::PermissionDeniedOracleLimitExceeded as u32,
    );
    assert_eq!(fixture.snapshot(), before);

    let sign = fixture.ed25519_sign(&exact, exact_role, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    fixture.send_ed25519(&exact, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_amount(exact_role), 0);
}

#[test_log::test]
fn recurring_limit_resets_after_its_window() {
    let mut fixture = Fixture::new();
    let value = usd(TRANSFER, SOL_RATE);
    let (authority, role_id) = fixture.add_ed25519_role(vec![
        ClientAction::ProgramAll(ProgramAll {}),
        ClientAction::OracleRecurringLimit(OracleRecurringLimit {
            recurring_amount: value,
            window: 100,
            last_reset: 0,
            current_amount: value,
        }),
    ]);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    fixture.send_ed25519(&authority, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_recurring_amount(role_id), 0);

    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    let before = fixture.snapshot();
    assert_error(
        fixture.send_ed25519(&authority, &[quote, sign]),
        1,
        SwigAuthenticateError::PermissionDeniedOracleLimitExceeded as u32,
    );
    assert_eq!(fixture.snapshot(), before);

    let next_window = START_SLOT + 101;
    fixture.context.svm.warp_to_slot(next_window);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.quote(next_window, &[(spl_token::native_mint::ID, SOL_RATE)]);
    fixture.send_ed25519(&authority, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_recurring_amount(role_id), 0);
}

#[test_log::test]
fn sol_limit_and_oracle_limit_are_both_charged_and_both_must_fit() {
    let mut fixture = Fixture::new();
    let value = usd(TRANSFER, SOL_RATE);
    let role = |lamports: u64, micros: u64| {
        vec![
            ClientAction::ProgramAll(ProgramAll {}),
            ClientAction::SolLimit(SolLimit { amount: lamports }),
            ClientAction::OracleLimit(OracleLimit { amount: micros }),
        ]
    };
    let (both, both_role) = fixture.add_ed25519_role(role(2 * TRANSFER, 2 * value));
    let (sol_short, sol_short_role) = fixture.add_ed25519_role(role(TRANSFER - 1, 2 * value));
    let (usd_short, usd_short_role) = fixture.add_ed25519_role(role(2 * TRANSFER, value - 1));

    let sign = fixture.ed25519_sign(&both, both_role, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    fixture.send_ed25519(&both, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_amount(both_role), value);
    assert_eq!(fixture.sol_limit_amount(both_role), TRANSFER);

    for (authority, role_id, code) in [
        (
            &sol_short,
            sol_short_role,
            SwigAuthenticateError::PermissionDeniedInsufficientBalance,
        ),
        (
            &usd_short,
            usd_short_role,
            SwigAuthenticateError::PermissionDeniedOracleLimitExceeded,
        ),
    ] {
        let sign = fixture.ed25519_sign(authority, role_id, fixture.sol_transfer(TRANSFER));
        let quote = fixture.sol_quote();
        let before = fixture.snapshot();
        assert_error(
            fixture.send_ed25519(authority, &[quote, sign]),
            1,
            code as u32,
        );
        assert_eq!(fixture.snapshot(), before);
    }
}

#[test_log::test]
fn oracle_limit_and_recurring_limit_are_both_charged_and_both_must_fit() {
    let mut fixture = Fixture::new();
    let value = usd(TRANSFER, SOL_RATE);
    let role = |fixed: u64, recurring: u64| {
        vec![
            ClientAction::ProgramAll(ProgramAll {}),
            ClientAction::OracleLimit(OracleLimit { amount: fixed }),
            ClientAction::OracleRecurringLimit(OracleRecurringLimit {
                recurring_amount: recurring,
                window: 100,
                last_reset: 0,
                current_amount: recurring,
            }),
        ]
    };
    let (both, both_role) = fixture.add_ed25519_role(role(2 * value, 2 * value));
    let (fixed_short, fixed_short_role) = fixture.add_ed25519_role(role(value - 1, 2 * value));
    let (recurring_short, recurring_short_role) =
        fixture.add_ed25519_role(role(2 * value, value - 1));

    let sign = fixture.ed25519_sign(&both, both_role, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    fixture.send_ed25519(&both, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_amount(both_role), value);
    assert_eq!(fixture.oracle_recurring_amount(both_role), value);

    for (authority, role_id) in [
        (&fixed_short, fixed_short_role),
        (&recurring_short, recurring_short_role),
    ] {
        let sign = fixture.ed25519_sign(authority, role_id, fixture.sol_transfer(TRANSFER));
        let quote = fixture.sol_quote();
        let before = fixture.snapshot();
        assert_error(
            fixture.send_ed25519(authority, &[quote, sign]),
            1,
            SwigAuthenticateError::PermissionDeniedOracleLimitExceeded as u32,
        );
        assert_eq!(fixture.snapshot(), before);
    }
}

fn secp256k1_spend(developer_signer_pays: bool, inner_reads_developer_signer: bool) {
    let mut fixture = Fixture::new();
    let wallet = LocalSigner::random();
    let authority = secp256k1_authority(&wallet);
    let role_id = fixture.add_role(
        AuthorityConfig {
            authority_type: AuthorityType::Secp256k1,
            authority: &authority,
        },
        oracle_role(BUDGET),
    );

    let accounts = OracleLimitAccounts {
        developer_signer_writable: developer_signer_pays,
        ..fixture.oracle_accounts()
    };
    let mut transfer = fixture.sol_transfer(TRANSFER);
    if inner_reads_developer_signer {
        transfer.accounts.push(AccountMeta::new_readonly(
            fixture.developer_signer.pubkey(),
            false,
        ));
    }
    let sign = SignV2Instruction::new_secp256k1_with_oracle_limit(
        fixture.swig,
        fixture.wallet,
        |payload: &[u8]| -> [u8; 65] {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&payload[..32]);
            wallet.sign_hash_sync(&B256::from(hash)).unwrap().as_bytes()
        },
        START_SLOT,
        1,
        transfer,
        role_id,
        &[],
        &accounts,
    )
    .unwrap();
    let quote = fixture.sol_quote();
    let (payer, signers) = if developer_signer_pays {
        (
            fixture.developer_signer.pubkey(),
            vec![&fixture.developer_signer],
        )
    } else {
        (
            fixture.context.default_payer.pubkey(),
            vec![&fixture.context.default_payer, &fixture.developer_signer],
        )
    };
    send(&mut fixture.context.svm, &payer, &[quote, sign], &signers).unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
}

#[test_log::test]
fn secp256k1_authority_spends_with_the_oracle_tail() {
    secp256k1_spend(false, false);
}

#[test_log::test]
fn secp256k1_authority_spends_with_the_developer_signer_as_fee_payer() {
    secp256k1_spend(true, false);
}

#[test_log::test]
fn secp256k1_developer_signer_may_pay_and_be_read_only_in_the_inner_instruction() {
    secp256k1_spend(true, true);
}

fn secp256r1_spend(developer_signer_pays: bool, inner_reads_developer_signer: bool) {
    let mut fixture = Fixture::new();
    let (signing_key, public_key) = secp256r1_keypair();
    let role_id = fixture.add_role(
        AuthorityConfig {
            authority_type: AuthorityType::Secp256r1,
            authority: &public_key,
        },
        oracle_role(BUDGET),
    );

    let accounts = OracleLimitAccounts {
        developer_signer_writable: developer_signer_pays,
        ..fixture.oracle_accounts()
    };
    let mut transfer = fixture.sol_transfer(TRANSFER);
    if inner_reads_developer_signer {
        transfer.accounts.push(AccountMeta::new_readonly(
            fixture.developer_signer.pubkey(),
            false,
        ));
    }
    let signing_fn = |message_hash: &[u8]| -> [u8; 64] {
        solana_secp256r1_program::sign_message(
            message_hash,
            &signing_key.private_key_to_der().unwrap(),
        )
        .unwrap()
    };
    let instructions = SignV2Instruction::new_secp256r1_with_oracle_limit(
        fixture.swig,
        fixture.wallet,
        signing_fn,
        START_SLOT,
        1,
        transfer,
        role_id,
        &public_key,
        &[],
        &accounts,
    )
    .unwrap();
    let quote = fixture.sol_quote();
    let (payer, signers) = if developer_signer_pays {
        (
            fixture.developer_signer.pubkey(),
            vec![&fixture.developer_signer],
        )
    } else {
        (
            fixture.context.default_payer.pubkey(),
            vec![&fixture.context.default_payer, &fixture.developer_signer],
        )
    };
    send(
        &mut fixture.context.svm,
        &payer,
        &[quote, instructions[0].clone(), instructions[1].clone()],
        &signers,
    )
    .unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
}

#[test_log::test]
fn secp256r1_authority_spends_with_its_instruction_between_quote_and_sign() {
    secp256r1_spend(false, false);
}

#[test_log::test]
fn secp256r1_authority_spends_with_the_developer_signer_as_fee_payer() {
    secp256r1_spend(true, false);
}

#[test_log::test]
fn secp256r1_developer_signer_may_pay_and_be_read_only_in_the_inner_instruction() {
    secp256r1_spend(true, true);
}

fn program_exec_spend(target_ix_index: Option<u8>) {
    let mut fixture = Fixture::new();
    let program = std::fs::read("../target/deploy/test_program_authority.so").unwrap();
    fixture
        .context
        .svm
        .add_program(program_exec_test_program::ID, &program)
        .unwrap();
    let discriminator = [1, 2, 3, 4, 5, 6, 7, 8];
    let authority = ProgramExecAuthority::create_authority_data(
        &program_exec_test_program::ID.to_bytes(),
        &discriminator,
    );
    let role_id = fixture.add_role(
        AuthorityConfig {
            authority_type: AuthorityType::ProgramExec,
            authority: &authority,
        },
        oracle_role(BUDGET),
    );

    let preceding = Instruction {
        program_id: program_exec_test_program::ID,
        accounts: vec![
            AccountMeta::new_readonly(fixture.swig, false),
            AccountMeta::new_readonly(fixture.wallet, false),
            AccountMeta::new_readonly(Pubkey::new_unique(), false),
            AccountMeta::new_readonly(program_id(), false),
        ],
        data: discriminator.to_vec(),
    };
    let payer = fixture.context.default_payer.pubkey();
    let instructions = SignV2Instruction::new_program_exec_with_oracle_limit(
        fixture.swig,
        fixture.wallet,
        payer,
        preceding,
        fixture.sol_transfer(TRANSFER),
        role_id,
        target_ix_index,
        &[],
        &fixture.oracle_accounts(),
    )
    .unwrap();
    let quote = fixture.sol_quote();
    send(
        &mut fixture.context.svm,
        &payer,
        &[quote, instructions[0].clone(), instructions[1].clone()],
        &[&fixture.context.default_payer, &fixture.developer_signer],
    )
    .unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
}

#[test_log::test]
fn program_exec_authority_spends_with_its_instruction_between_quote_and_sign() {
    program_exec_spend(None);
}

#[test_log::test]
fn program_exec_authority_spends_with_an_explicit_instruction_index() {
    program_exec_spend(Some(1));
}

#[test_log::test]
fn unrestricted_role_spends_without_tail_or_quote_and_keeps_its_oracle_limit() {
    let mut fixture = Fixture::new();
    let (authority, role_id) = fixture.add_ed25519_role(vec![
        ClientAction::All(All {}),
        ClientAction::OracleLimit(OracleLimit { amount: 1 }),
    ]);
    let before = fixture.snapshot();

    let sign = SignV2Instruction::new_ed25519_with_signers(
        fixture.swig,
        fixture.wallet,
        authority.pubkey(),
        fixture.sol_transfer(TRANSFER),
        role_id,
        &[],
    )
    .unwrap();
    let payer = fixture.context.default_payer.pubkey();
    send(
        &mut fixture.context.svm,
        &payer,
        &[sign],
        &[&fixture.context.default_payer, &authority],
    )
    .unwrap();

    assert_eq!(fixture.oracle_amount(role_id), 1);
    assert_eq!(fixture.snapshot().recipient, before.recipient + TRANSFER);
}

fn assert_rejected(fixture: &mut Fixture, authority: &Keypair, sign: Instruction, code: u32) {
    let developer_signs = sign
        .accounts
        .iter()
        .any(|meta| meta.pubkey == fixture.developer_signer.pubkey() && meta.is_signer);
    let quote = fixture.sol_quote();
    let before = fixture.snapshot();
    let payer = fixture.context.default_payer.pubkey();
    let signers: Vec<&Keypair> = if developer_signs {
        vec![
            &fixture.context.default_payer,
            authority,
            &fixture.developer_signer,
        ]
    } else {
        vec![&fixture.context.default_payer, authority]
    };
    let result = send(&mut fixture.context.svm, &payer, &[quote, sign], &signers);
    assert_error(result, 1, code);
    assert_eq!(fixture.snapshot(), before);
}

#[test_log::test]
fn missing_tail_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = SignV2Instruction::new_ed25519_with_signers(
        fixture.swig,
        fixture.wallet,
        authority.pubkey(),
        fixture.sol_transfer(TRANSFER),
        role_id,
        &[],
    )
    .unwrap();
    let quote = fixture.sol_quote();
    let before = fixture.snapshot();
    let payer = fixture.context.default_payer.pubkey();
    let result = send(
        &mut fixture.context.svm,
        &payer,
        &[quote, sign],
        &[&fixture.context.default_payer, &authority],
    );
    assert_error(result, 1, SwigError::MissingOracleLimitAccounts as u32);
    assert_eq!(fixture.snapshot(), before);
}

#[test_log::test]
fn wrong_account_in_the_sysvar_slot_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let mut sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let at = sign.accounts.len() - 3;
    sign.accounts[at].pubkey = Pubkey::new_unique();
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::MissingOracleLimitAccounts as u32,
    );
}

#[test_log::test]
fn writable_developer_account_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let mut sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let at = sign.accounts.len() - 2;
    sign.accounts[at].is_writable = true;
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::WritableDeveloperProofAccount as u32,
    );
}

#[test_log::test]
fn developer_account_with_the_wrong_owner_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    let data = developer_account_data(
        fixture.developer_bump,
        DeveloperTier::Pro as u8,
        &signer,
        VALID_UNTIL,
    );
    fixture.set_developer_account(fixture.developer_account, data, Pubkey::new_unique());
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::InvalidDeveloperAccount as u32,
    );
}

#[test_log::test]
fn corrupted_developer_account_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    let mut data = developer_account_data(
        fixture.developer_bump,
        DeveloperTier::Pro as u8,
        &signer,
        VALID_UNTIL,
    );
    data[0] = 2;
    fixture.set_developer_account(
        fixture.developer_account,
        data,
        Pubkey::new_from_array(DEVELOPER_ACCOUNT_REGISTRY_ID),
    );
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::InvalidDeveloperAccount as u32,
    );
}

#[test_log::test]
fn developer_account_bytes_away_from_their_pda_are_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    let data = developer_account_data(
        fixture.developer_bump,
        DeveloperTier::Pro as u8,
        &signer,
        VALID_UNTIL,
    );
    let elsewhere = Pubkey::new_unique();
    fixture.set_developer_account(
        elsewhere,
        data,
        Pubkey::new_from_array(DEVELOPER_ACCOUNT_REGISTRY_ID),
    );
    let mut sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let at = sign.accounts.len() - 2;
    sign.accounts[at].pubkey = elsewhere;
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::InvalidDeveloperAccount as u32,
    );
}

#[test_log::test]
fn expired_developer_account_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    fixture.write_developer_account(DeveloperTier::Pro as u8, &signer, NOW);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::DeveloperAccountExpired as u32,
    );
}

#[test_log::test]
fn free_tier_developer_account_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    fixture.write_developer_account(DeveloperTier::Free as u8, &signer, VALID_UNTIL);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::InsufficientDeveloperTier as u32,
    );
}

#[test_log::test]
fn developer_account_without_a_signer_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    fixture.write_developer_account(DeveloperTier::Pro as u8, &Pubkey::default(), VALID_UNTIL);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::DeveloperSignerNotSet as u32,
    );
}

#[test_log::test]
fn wrong_developer_signer_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    fixture.write_developer_account(DeveloperTier::Pro as u8, &Pubkey::new_unique(), VALID_UNTIL);
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::DeveloperSignerMismatch as u32,
    );
}

#[test_log::test]
fn developer_signer_that_did_not_sign_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let mut sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let at = sign.accounts.len() - 1;
    sign.accounts[at].is_signer = false;
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::MissingDeveloperSignature as u32,
    );
}

fn assert_quote_rejected(
    fixture: &mut Fixture,
    authority: &Keypair,
    instructions: Vec<Instruction>,
    index: u8,
    code: SwigAuthenticateError,
) {
    let before = fixture.snapshot();
    let result = fixture.send_ed25519(authority, &instructions);
    assert_error(result, index, code as u32);
    assert_eq!(fixture.snapshot(), before);
}

fn sol_quote_message(slot: u64) -> Vec<u8> {
    quote_message(slot, &[(spl_token::native_mint::ID, SOL_RATE)])
}

#[test_log::test]
fn missing_quote_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![sign],
        0,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMissing,
    );
}

#[test_log::test]
fn quote_after_sign_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![sign, quote],
        0,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMissing,
    );
}

#[test_log::test]
fn quote_signed_by_another_key_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = quote_instruction(&Keypair::new(), &sol_quote_message(START_SLOT));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteUntrustedSigner,
    );
}

#[test_log::test]
fn nearest_ed25519_instruction_before_sign_is_the_quote() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let untrusted = quote_instruction(&Keypair::new(), &sol_quote_message(START_SLOT));
    let quote = fixture.sol_quote();
    fixture
        .send_ed25519(&authority, &[untrusted.clone(), quote.clone(), sign])
        .unwrap();
    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );

    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, untrusted, sign],
        2,
        SwigAuthenticateError::PermissionDeniedOracleQuoteUntrustedSigner,
    );
}

#[test_log::test]
fn quote_with_two_signatures_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let (public_key_offset, signature_offset) = (30, 62);
    let quote = quote_instruction_at(
        &fixture.quote_signer,
        &sol_quote_message(START_SLOT),
        2,
        public_key_offset,
        signature_offset,
    );
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed,
    );
}

#[test_log::test]
fn quote_with_non_canonical_offsets_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let (public_key_offset, signature_offset) = (80, 16);
    let quote = quote_instruction_at(
        &fixture.quote_signer,
        &sol_quote_message(START_SLOT),
        1,
        public_key_offset,
        signature_offset,
    );
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed,
    );
}

#[test_log::test]
fn quote_older_than_its_maximum_age_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = quote_instruction(
        &fixture.quote_signer,
        &sol_quote_message(START_SLOT - MAX_AGE_SLOTS - 1),
    );
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteStale,
    );

    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = quote_instruction(
        &fixture.quote_signer,
        &sol_quote_message(START_SLOT - MAX_AGE_SLOTS),
    );
    fixture.send_ed25519(&authority, &[quote, sign]).unwrap();
}

#[test_log::test]
fn quote_from_a_future_slot_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = quote_instruction(&fixture.quote_signer, &sol_quote_message(START_SLOT + 1));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteStale,
    );
}

#[test_log::test]
fn quote_without_the_spent_mint_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.quote(START_SLOT, &[(Pubkey::new_unique(), TOKEN_RATE)]);
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMintNotQuoted,
    );
}

#[test_log::test]
fn spend_whose_value_does_not_fit_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.quote(START_SLOT, &[(spl_token::native_mint::ID, (u64::MAX, 1))]);
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteValueTooLarge,
    );
}

#[test_log::test]
fn developer_account_error_wins_over_an_over_budget_spend() {
    let mut fixture = Fixture::new();
    let (authority, role_id) = fixture.add_ed25519_role(oracle_role(1));
    let signer = fixture.developer_signer.pubkey();
    fixture.write_developer_account(DeveloperTier::Pro as u8, &signer, NOW);

    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let quote = fixture.sol_quote();
    let before = fixture.snapshot();
    assert_error(
        fixture.send_ed25519(&authority, &[quote, sign]),
        1,
        SwigError::DeveloperAccountExpired as u32,
    );
    assert_eq!(fixture.snapshot(), before);
}

#[test_log::test]
fn token_spend_one_micro_usd_over_the_budget_is_rejected() {
    let mut fixture = Fixture::new();
    let (authority, role_id) =
        fixture.add_ed25519_role(oracle_role(usd(TOKEN_TRANSFER, TOKEN_RATE) - 1));
    let (mint, source, destination) = fixture.token_accounts(&spl_token::ID);
    let transfer = spl_token::instruction::transfer(
        &spl_token::ID,
        &source,
        &destination,
        &fixture.wallet,
        &[],
        TOKEN_TRANSFER,
    )
    .unwrap();

    let sign = fixture.ed25519_sign(&authority, role_id, transfer);
    let quote = fixture.quote(START_SLOT, &[(mint, TOKEN_RATE)]);
    let balances = [source, destination].map(|account| fixture.token_balance(&account));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleLimitExceeded,
    );
    assert_eq!(
        [source, destination].map(|account| fixture.token_balance(&account)),
        balances
    );
}

#[test_log::test]
fn token_spend_with_only_sol_quoted_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let (_, source, destination) = fixture.token_accounts(&spl_token::ID);
    let transfer = spl_token::instruction::transfer(
        &spl_token::ID,
        &source,
        &destination,
        &fixture.wallet,
        &[],
        TOKEN_TRANSFER,
    )
    .unwrap();

    let sign = fixture.ed25519_sign(&authority, role_id, transfer);
    let quote = fixture.sol_quote();
    let balances = [source, destination].map(|account| fixture.token_balance(&account));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![quote, sign],
        1,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMintNotQuoted,
    );
    assert_eq!(
        [source, destination].map(|account| fixture.token_balance(&account)),
        balances
    );
}

#[test_log::test]
fn token_limit_and_oracle_limit_are_both_charged_and_both_must_fit() {
    let mut fixture = Fixture::new();
    let (mint, source, destination) = fixture.token_accounts(&spl_token::ID);
    let value = usd(TOKEN_TRANSFER, TOKEN_RATE);
    let role = |tokens: u64, micros: u64| {
        vec![
            ClientAction::ProgramAll(ProgramAll {}),
            ClientAction::TokenLimit(TokenLimit {
                token_mint: mint.to_bytes(),
                current_amount: tokens,
            }),
            ClientAction::OracleLimit(OracleLimit { amount: micros }),
        ]
    };
    let (both, both_role) = fixture.add_ed25519_role(role(2 * TOKEN_TRANSFER, 2 * value));
    let (token_short, token_short_role) =
        fixture.add_ed25519_role(role(TOKEN_TRANSFER - 1, 2 * value));
    let (usd_short, usd_short_role) = fixture.add_ed25519_role(role(2 * TOKEN_TRANSFER, value - 1));
    let wallet = fixture.wallet;
    let transfer = || {
        spl_token::instruction::transfer(
            &spl_token::ID,
            &source,
            &destination,
            &wallet,
            &[],
            TOKEN_TRANSFER,
        )
        .unwrap()
    };

    let sign = fixture.ed25519_sign(&both, both_role, transfer());
    let quote = fixture.quote(START_SLOT, &[(mint, TOKEN_RATE)]);
    fixture.send_ed25519(&both, &[quote, sign]).unwrap();
    assert_eq!(fixture.oracle_amount(both_role), value);
    let account = fixture.context.svm.get_account(&fixture.swig).unwrap();
    let swig = SwigWithRoles::from_bytes(&account.data).unwrap();
    let token_limit = swig
        .get_role(both_role)
        .unwrap()
        .unwrap()
        .get_action::<TokenLimit>(mint.as_ref())
        .unwrap()
        .unwrap()
        .current_amount;
    assert_eq!(token_limit, TOKEN_TRANSFER);

    for (authority, role_id, code) in [
        (
            &token_short,
            token_short_role,
            SwigAuthenticateError::PermissionDeniedInsufficientBalance,
        ),
        (
            &usd_short,
            usd_short_role,
            SwigAuthenticateError::PermissionDeniedOracleLimitExceeded,
        ),
    ] {
        let sign = fixture.ed25519_sign(authority, role_id, transfer());
        let quote = fixture.quote(START_SLOT, &[(mint, TOKEN_RATE)]);
        let balances = [source, destination].map(|account| fixture.token_balance(&account));
        assert_quote_rejected(&mut fixture, authority, vec![quote, sign], 1, code);
        assert_eq!(
            [source, destination].map(|account| fixture.token_balance(&account)),
            balances
        );
    }
}

#[test_log::test]
fn zero_lamport_spend_without_the_tail_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = SignV2Instruction::new_ed25519_with_signers(
        fixture.swig,
        fixture.wallet,
        authority.pubkey(),
        fixture.sol_transfer(0),
        role_id,
        &[],
    )
    .unwrap();
    let before = fixture.snapshot();
    let payer = fixture.context.default_payer.pubkey();
    let result = send(
        &mut fixture.context.svm,
        &payer,
        &[sign],
        &[&fixture.context.default_payer, &authority],
    );
    assert_error(result, 0, SwigError::MissingOracleLimitAccounts as u32);
    assert_eq!(fixture.snapshot(), before);
}

#[test_log::test]
fn zero_lamport_spend_without_a_quote_is_rejected() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(0));
    assert_quote_rejected(
        &mut fixture,
        &authority,
        vec![sign],
        0,
        SwigAuthenticateError::PermissionDeniedOracleQuoteMissing,
    );
}

#[test_log::test]
fn expired_developer_account_is_rejected_before_the_transfer_runs() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let signer = fixture.developer_signer.pubkey();
    fixture.write_developer_account(DeveloperTier::Pro as u8, &signer, NOW);
    let overdraft = fixture.context.svm.get_balance(&fixture.wallet).unwrap() + 1;
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(overdraft));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigError::DeveloperAccountExpired as u32,
    );
}

fn secp256k1_credit_developer_signer(developer_signer_writable: bool) {
    let mut fixture = Fixture::new();
    let wallet = LocalSigner::random();
    let authority = secp256k1_authority(&wallet);
    let role_id = fixture.add_role(
        AuthorityConfig {
            authority_type: AuthorityType::Secp256k1,
            authority: &authority,
        },
        oracle_role(BUDGET),
    );

    let developer_signer = fixture.developer_signer.pubkey();
    let accounts = OracleLimitAccounts {
        developer_signer_writable,
        ..fixture.oracle_accounts()
    };
    let pay_developer_signer = solana_system_interface::instruction::transfer(
        &fixture.wallet,
        &developer_signer,
        TRANSFER,
    );
    let sign = SignV2Instruction::new_secp256k1_with_oracle_limit(
        fixture.swig,
        fixture.wallet,
        |payload: &[u8]| -> [u8; 65] {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&payload[..32]);
            wallet.sign_hash_sync(&B256::from(hash)).unwrap().as_bytes()
        },
        START_SLOT,
        1,
        pay_developer_signer,
        role_id,
        &[],
        &accounts,
    )
    .unwrap();
    let quote = fixture.sol_quote();
    let before = fixture.context.svm.get_balance(&developer_signer).unwrap();
    let payer = fixture.context.default_payer.pubkey();
    send(
        &mut fixture.context.svm,
        &payer,
        &[quote, sign],
        &[&fixture.context.default_payer, &fixture.developer_signer],
    )
    .unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
    assert_eq!(
        fixture.context.svm.get_balance(&developer_signer).unwrap(),
        before + TRANSFER
    );
}

#[test_log::test]
fn secp256k1_inner_instruction_may_credit_the_developer_signer() {
    secp256k1_credit_developer_signer(true);
}

#[test_log::test]
fn secp256k1_inner_instruction_may_credit_the_developer_signer_without_the_writable_flag() {
    secp256k1_credit_developer_signer(false);
}

#[test_log::test]
fn secp256r1_inner_instruction_may_credit_the_developer_signer() {
    let mut fixture = Fixture::new();
    let (signing_key, public_key) = secp256r1_keypair();
    let role_id = fixture.add_role(
        AuthorityConfig {
            authority_type: AuthorityType::Secp256r1,
            authority: &public_key,
        },
        oracle_role(BUDGET),
    );

    let developer_signer = fixture.developer_signer.pubkey();
    let accounts = OracleLimitAccounts {
        developer_signer_writable: true,
        ..fixture.oracle_accounts()
    };
    let pay_developer_signer = solana_system_interface::instruction::transfer(
        &fixture.wallet,
        &developer_signer,
        TRANSFER,
    );
    let signing_fn = |message_hash: &[u8]| -> [u8; 64] {
        solana_secp256r1_program::sign_message(
            message_hash,
            &signing_key.private_key_to_der().unwrap(),
        )
        .unwrap()
    };
    let instructions = SignV2Instruction::new_secp256r1_with_oracle_limit(
        fixture.swig,
        fixture.wallet,
        signing_fn,
        START_SLOT,
        1,
        pay_developer_signer,
        role_id,
        &public_key,
        &[],
        &accounts,
    )
    .unwrap();
    let quote = fixture.sol_quote();
    let before = fixture.context.svm.get_balance(&developer_signer).unwrap();
    let payer = fixture.context.default_payer.pubkey();
    send(
        &mut fixture.context.svm,
        &payer,
        &[quote, instructions[0].clone(), instructions[1].clone()],
        &[&fixture.context.default_payer, &fixture.developer_signer],
    )
    .unwrap();

    assert_eq!(
        fixture.oracle_amount(role_id),
        BUDGET - usd(TRANSFER, SOL_RATE)
    );
    assert_eq!(
        fixture.context.svm.get_balance(&developer_signer).unwrap(),
        before + TRANSFER
    );
}

#[test_log::test]
fn tampered_quote_fails_in_the_ed25519_precompile() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    let mut quote = fixture.sol_quote();
    let last = quote.data.len() - 1;
    quote.data[last] ^= 1;
    let before = fixture.snapshot();
    assert_error(
        fixture.send_ed25519(&authority, &[quote, sign]),
        0,
        PRECOMPILE_INVALID_SIGNATURE,
    );
    assert_eq!(fixture.snapshot(), before);
}
