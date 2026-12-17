use super::*;

// Captured from devnet at CoYMqVqhpTpmrb5um1yzoUHoaG6ugfki8X7Hc56QHGpd.
const ENTERPRISE: &str = "0101ff0300000000a24d760d41063bdbf73a7238ec2a9a33178f9f89260ed2c8902107cc4f8515af245ca8f01ea9656624be8d8a2b2b1e6be470f449bb7f15100eb3d92c5b084d8a18bd196b00000000";
// Captured from devnet at 5kEaNpxvw55A7xvi9VwrsSJ38YSXWvYMzF3sRjt9gLdz.
const PRO_WITHOUT_SIGNER: &str = "0101fd010000000032d5acf88bb082e49e21e2eacbf7be490d8cafef67e1dd484d3429ffcf7efcd4000000000000000000000000000000000000000000000000000000000000000088cf1e6b00000000";
const ENTERPRISE_VALID_UNTIL: i64 = 1_796_848_920;
const INVALID: Option<u32> = Some(SwigError::InvalidDeveloperAccount as u32);
const TIERS: [DeveloperTier; 4] = [
    DeveloperTier::Free,
    DeveloperTier::Pro,
    DeveloperTier::Ultra,
    DeveloperTier::Enterprise,
];

#[repr(C, align(8))]
struct AccountData([u8; DeveloperAccount::LEN]);

fn captured(hex_data: &str) -> AccountData {
    let mut data = AccountData([0; DeveloperAccount::LEN]);
    data.0.copy_from_slice(&hex::decode(hex_data).unwrap());
    data
}

fn enterprise_signer() -> Pubkey {
    DeveloperAccount::load(&captured(ENTERPRISE).0)
        .unwrap()
        .signer
}

fn address(account: &DeveloperAccount) -> String {
    solana_sdk::pubkey::Pubkey::create_program_address(
        &[
            DEVELOPER_ACCOUNT_SEED,
            &account.developer_account_id,
            &[account.bump],
        ],
        &solana_sdk::pubkey::Pubkey::new_from_array(DEVELOPER_ACCOUNT_REGISTRY_ID),
    )
    .unwrap()
    .to_string()
}

fn load_error(data: &[u8]) -> Option<u32> {
    DeveloperAccount::load(data).err().map(|error| error as u32)
}

fn sponsor(
    data: &AccountData,
    signer_key: &Pubkey,
    signed: bool,
    required_tier: DeveloperTier,
    now: i64,
) -> Result<(), u32> {
    let account = DeveloperAccount::load(&data.0).unwrap();
    check_developer_sponsorship(account, signer_key, signed, required_tier, now)
        .map_err(|error| error as u32)
}

#[test]
fn captured_devnet_accounts_decode() {
    let data = captured(ENTERPRISE);
    let account = DeveloperAccount::load(&data.0).unwrap();
    assert_eq!(account.bump, 255);
    assert!(matches!(account.tier(), Ok(DeveloperTier::Enterprise)));
    assert_ne!(account.signer, [0; 32]);
    assert_eq!(account.valid_until, ENTERPRISE_VALID_UNTIL);
    assert_eq!(
        address(account),
        "CoYMqVqhpTpmrb5um1yzoUHoaG6ugfki8X7Hc56QHGpd"
    );

    let data = captured(PRO_WITHOUT_SIGNER);
    let account = DeveloperAccount::load(&data.0).unwrap();
    assert_eq!(account.bump, 253);
    assert!(matches!(account.tier(), Ok(DeveloperTier::Pro)));
    assert_eq!(account.signer, [0; 32]);
    assert_eq!(account.valid_until, 1_797_181_320);
    assert_eq!(
        address(account),
        "5kEaNpxvw55A7xvi9VwrsSJ38YSXWvYMzF3sRjt9gLdz"
    );
}

#[test]
fn sponsorship_passes_for_a_live_account_with_its_signer() {
    assert_eq!(
        sponsor(
            &captured(ENTERPRISE),
            &enterprise_signer(),
            true,
            DeveloperTier::Pro,
            ENTERPRISE_VALID_UNTIL - 1,
        ),
        Ok(())
    );
}

#[test]
fn sponsorship_rejects_an_account_at_or_after_valid_until() {
    let data = captured(ENTERPRISE);
    let expired = Err(SwigError::DeveloperAccountExpired as u32);
    for now in [ENTERPRISE_VALID_UNTIL, ENTERPRISE_VALID_UNTIL + 1] {
        assert_eq!(
            sponsor(&data, &enterprise_signer(), true, DeveloperTier::Pro, now),
            expired
        );
    }
}

#[test]
fn sponsorship_passes_exactly_when_the_tier_meets_the_requirement() {
    for tier in TIERS {
        let mut data = captured(ENTERPRISE);
        data.0[3] = tier as u8;
        for required_tier in TIERS {
            let expected = if tier as u8 >= required_tier as u8 {
                Ok(())
            } else {
                Err(SwigError::InsufficientDeveloperTier as u32)
            };
            assert_eq!(
                sponsor(&data, &enterprise_signer(), true, required_tier, 0),
                expected,
                "tier {tier:?}, required {required_tier:?}"
            );
        }
    }
}

#[test]
fn sponsorship_rejects_an_unset_signer() {
    assert_eq!(
        sponsor(
            &captured(PRO_WITHOUT_SIGNER),
            &[0; 32],
            true,
            DeveloperTier::Pro,
            0
        ),
        Err(SwigError::DeveloperSignerNotSet as u32)
    );
}

#[test]
fn sponsorship_rejects_a_different_signer() {
    assert_eq!(
        sponsor(&captured(ENTERPRISE), &[8; 32], true, DeveloperTier::Pro, 0),
        Err(SwigError::DeveloperSignerMismatch as u32)
    );
}

#[test]
fn sponsorship_rejects_a_matching_signer_that_did_not_sign() {
    assert_eq!(
        sponsor(
            &captured(ENTERPRISE),
            &enterprise_signer(),
            false,
            DeveloperTier::Pro,
            0
        ),
        Err(SwigError::MissingDeveloperSignature as u32)
    );
}

#[test]
fn load_rejects_a_wrong_length_or_misaligned_data() {
    #[repr(C, align(8))]
    struct Wide([u8; DeveloperAccount::LEN + 8]);

    let len = DeveloperAccount::LEN;
    let mut wide = Wide([0; DeveloperAccount::LEN + 8]);
    wide.0[..len].copy_from_slice(&captured(ENTERPRISE).0);
    assert_eq!(load_error(&wide.0[..len]), None);
    assert_eq!(load_error(&wide.0[..len - 1]), INVALID);
    assert_eq!(load_error(&wide.0[..len + 1]), INVALID);
    assert_eq!(load_error(&[]), INVALID);

    wide.0.copy_within(..len, 1);
    assert_eq!(load_error(&wide.0[1..len + 1]), INVALID);
}

#[test]
fn load_rejects_a_wrong_discriminator_or_version() {
    for index in [0, 1] {
        for value in [0, 2] {
            let mut data = captured(ENTERPRISE);
            data.0[index] = value;
            assert_eq!(load_error(&data.0), INVALID, "byte {index} = {value}");
        }
    }
}

#[test]
fn load_rejects_non_zero_padding() {
    for index in 4..8 {
        let mut data = captured(ENTERPRISE);
        data.0[index] = 1;
        assert_eq!(load_error(&data.0), INVALID, "padding byte {index}");
    }
}

#[test]
fn load_rejects_an_unknown_tier() {
    let mut data = captured(ENTERPRISE);
    data.0[3] = 4;
    assert_eq!(load_error(&data.0), INVALID);
}

#[test]
fn load_rejects_a_zero_developer_account_id() {
    let mut data = captured(ENTERPRISE);
    data.0[8..40].fill(0);
    assert_eq!(load_error(&data.0), INVALID);
}

#[test]
fn developer_account_errors_have_stable_codes() {
    assert_eq!(SwigError::AuthorizationLockDurationSelfUpdate as u32, 90);
    assert_eq!(SwigError::WritableDeveloperProofAccount as u32, 91);
    assert_eq!(SwigError::InvalidDeveloperAccount as u32, 92);
    assert_eq!(SwigError::DeveloperAccountExpired as u32, 93);
    assert_eq!(SwigError::InsufficientDeveloperTier as u32, 94);
    assert_eq!(SwigError::DeveloperSignerNotSet as u32, 95);
    assert_eq!(SwigError::DeveloperSignerMismatch as u32, 96);
    assert_eq!(SwigError::MissingDeveloperSignature as u32, 97);
}
