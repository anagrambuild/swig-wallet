#![cfg(not(feature = "program_scope_test"))]

mod common;
use common::*;
use litesvm::{
    types::{FailedTransactionMetadata, TransactionMetadata},
    LiteSVM,
};
use litesvm_token::spl_token;
use solana_ed25519_program::{
    new_ed25519_instruction_with_signature, offsets_to_ed25519_instruction, Ed25519SignatureOffsets,
};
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
use swig::{
    developer_account::{DeveloperTier, DEVELOPER_ACCOUNT_REGISTRY_ID, DEVELOPER_ACCOUNT_SEED},
    error::SwigError,
};
use swig_interface::{AuthorityConfig, ClientAction, OracleLimitAccounts, SignV2Instruction};
use swig_state::{
    action::{all::All, oracle_limit::OracleLimit, program_all::ProgramAll},
    authority::AuthorityType,
    oracle_quote::{DOMAIN, MAX_AGE_SLOTS, ORACLE_QUOTE_SIGNER},
    swig::{swig_wallet_address_seeds, SwigWithRoles},
    SwigAuthenticateError,
};

type TxResult = Result<TransactionMetadata, FailedTransactionMetadata>;

const START_SLOT: u64 = 1_000;
const NOW: i64 = 1_800_000_000;
const DEVELOPER_ID: [u8; 32] = [9; 32];
const VALID_UNTIL: i64 = NOW + 1_000;
const BUDGET: u64 = 10_000_000;
const TRANSFER: u64 = LAMPORTS_PER_SOL / 100;
const SOL_RATE: (u64, u8) = (40_757_576_640_696, 49);
const PRECOMPILE_INVALID_SIGNATURE: u32 = 2;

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

    fn snapshot(&self) -> Snapshot {
        let svm = &self.context.svm;
        Snapshot {
            swig: svm.get_account(&self.swig).unwrap().data,
            wallet: svm.get_balance(&self.wallet).unwrap(),
            recipient: svm.get_balance(&self.recipient).unwrap(),
        }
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

#[test_log::test]
fn oracle_limit_alone_does_not_authorize_a_spend() {
    let (mut fixture, authority, role_id) = sol_fixture();
    let sign = fixture.ed25519_sign(&authority, role_id, fixture.sol_transfer(TRANSFER));
    assert_rejected(
        &mut fixture,
        &authority,
        sign,
        SwigAuthenticateError::PermissionDeniedMissingPermission as u32,
    );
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
