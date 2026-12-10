use pinocchio::{program_error::ProgramError, pubkey::Pubkey};
use pinocchio_pubkey::pubkey;

use crate::SwigAuthenticateError;

// The Developer Account Registry admin key signs quotes.
// Not mainnet-ready: quotes carry no cluster or timestamp; devnet quotes later replay on mainnet.
pub const ORACLE_QUOTE_SIGNER: Pubkey = pubkey!("G4f3KyYA9Wyz38bjyt25csB1cod3w8WxFoSPYUqwTFad");
pub const ED25519_PROGRAM_ID: Pubkey = pubkey!("Ed25519SigVerify111111111111111111111111111");
pub const MAX_AGE_SLOTS: u64 = 16;

pub const DOMAIN: [u8; 8] = *b"SWIGQT01";
const HEADER_LEN: usize = 17;
const ENTRY_LEN: usize = 41;
const COUNT_AT: usize = 16;
const MAX_SHIFT: u8 = 63;

const PUBLIC_KEY_AT: usize = 16;
const SIGNATURE_AT: usize = 48;
const MESSAGE_AT: usize = 112;

#[inline(always)]
pub fn signed_message(ed25519_data: &[u8]) -> Result<&[u8], ProgramError> {
    let Some((head, message)) = ed25519_data.split_at_checked(MESSAGE_AT) else {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
    };
    let Ok(size) = u16::try_from(message.len()) else {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
    };
    let [size_0, size_1] = size.to_le_bytes();
    // One signature with every part in this instruction: the only bytes the runtime verified.
    let layout = [
        1, 0, 48, 0, 0xFF, 0xFF, 16, 0, 0xFF, 0xFF, 112, 0, size_0, size_1, 0xFF, 0xFF,
    ];
    if head[..PUBLIC_KEY_AT] != layout {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
    }
    // black_box keeps the key as bytes in the binary, which tests replace.
    if head[PUBLIC_KEY_AT..SIGNATURE_AT] != *core::hint::black_box(&ORACLE_QUOTE_SIGNER) {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteUntrustedSigner.into());
    }

    Ok(message)
}

#[inline(always)]
pub fn quote_entries(message: &[u8], current_slot: u64) -> Result<&[u8], ProgramError> {
    let Some((header, entries)) = message.split_at_checked(HEADER_LEN) else {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
    };
    let count = header[COUNT_AT] as usize;
    if header[..DOMAIN.len()] != DOMAIN || count == 0 || entries.len() != count * ENTRY_LEN {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
    }
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&header[DOMAIN.len()..COUNT_AT]);
    let slot = u64::from_le_bytes(slot);
    if slot > current_slot || current_slot - slot > MAX_AGE_SLOTS {
        return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteStale.into());
    }

    Ok(entries)
}

#[inline(always)]
pub fn usd_micros(entries: &[u8], mint: &[u8], amount: u64) -> Result<u64, ProgramError> {
    for entry in entries.chunks_exact(ENTRY_LEN) {
        let (key, price) = entry.split_at(32);
        if key == mint {
            let mut rate = [0u8; 8];
            rate.copy_from_slice(&price[..8]);
            let shift = price[8];
            if shift == 0 || shift > MAX_SHIFT {
                return Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed.into());
            }
            let product = amount as u128 * u64::from_le_bytes(rate) as u128;
            let value = (product + (1u128 << shift) - 1) >> shift;
            return u64::try_from(value).map_err(|_| {
                SwigAuthenticateError::PermissionDeniedOracleQuoteValueTooLarge.into()
            });
        }
    }

    Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMintNotQuoted.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MALFORMED: ProgramError =
        ProgramError::Custom(SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed as u32);
    const STALE: ProgramError =
        ProgramError::Custom(SwigAuthenticateError::PermissionDeniedOracleQuoteStale as u32);

    fn message(slot: u64, entries: &[([u8; 32], u64, u8)]) -> Vec<u8> {
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(&slot.to_le_bytes());
        message.push(entries.len() as u8);
        for (mint, rate, shift) in entries {
            message.extend_from_slice(mint);
            message.extend_from_slice(&rate.to_le_bytes());
            message.push(*shift);
        }
        message
    }

    #[test]
    fn quote_errors_take_their_codes() {
        let codes = [
            SwigAuthenticateError::PermissionDeniedOracleQuoteMissing,
            SwigAuthenticateError::PermissionDeniedOracleQuoteMalformed,
            SwigAuthenticateError::PermissionDeniedOracleQuoteUntrustedSigner,
            SwigAuthenticateError::PermissionDeniedOracleQuoteStale,
            SwigAuthenticateError::PermissionDeniedOracleQuoteMintNotQuoted,
            SwigAuthenticateError::PermissionDeniedOracleQuoteValueTooLarge,
            SwigAuthenticateError::PermissionDeniedOracleLimitExceeded,
        ]
        .map(|error| error as u32);
        assert_eq!(codes, [3040, 3041, 3042, 3043, 3044, 3045, 3046]);
    }

    #[test]
    fn a_value_is_exact_or_rounded_up_and_must_fit_in_a_u64() {
        let quote = message(1_000, &[([1; 32], 2, 1), ([2; 32], 3, 1), ([3; 32], 5, 1)]);
        let entries = quote_entries(&quote, 1_000).unwrap();
        assert_eq!(usd_micros(entries, &[1; 32], u64::MAX), Ok(u64::MAX));
        assert_eq!(usd_micros(entries, &[3; 32], 3), Ok(8));
        assert_eq!(
            usd_micros(entries, &[2; 32], u64::MAX),
            Err(SwigAuthenticateError::PermissionDeniedOracleQuoteValueTooLarge.into())
        );
    }

    #[test]
    fn a_quote_is_fresh_for_max_age_slots() {
        let quote = message(1_000, &[([7; 32], 1, 36)]);
        assert!(quote_entries(&quote, 1_000).is_ok());
        assert!(quote_entries(&quote, 1_000 + MAX_AGE_SLOTS).is_ok());
        assert_eq!(quote_entries(&quote, 1_001 + MAX_AGE_SLOTS), Err(STALE));
        assert_eq!(quote_entries(&quote, 999), Err(STALE));
    }

    #[test]
    fn a_message_must_be_a_whole_quote() {
        let quote = message(1_000, &[([7; 32], 1, 36)]);
        assert_eq!(
            quote_entries(&quote[..quote.len() - 1], 1_000),
            Err(MALFORMED)
        );
        let mut wrong_domain = quote.clone();
        wrong_domain[0] ^= 1;
        assert_eq!(quote_entries(&wrong_domain, 1_000), Err(MALFORMED));
        assert_eq!(quote_entries(&message(1_000, &[]), 1_000), Err(MALFORMED));
        assert_eq!(quote_entries(&quote[..16], 1_000), Err(MALFORMED));
        let mut undercounted = message(1_000, &[([7; 32], 1, 36), ([8; 32], 1, 36)]);
        undercounted[COUNT_AT] = 1;
        assert_eq!(quote_entries(&undercounted, 1_000), Err(MALFORMED));
    }

    #[test]
    fn a_read_finds_its_mint_and_refuses_others() {
        let quote = message(
            1_000,
            &[
                ([1; 32], 3, 1),
                ([2; 32], 5, 1),
                ([3; 32], 7, 0),
                ([5; 32], 7, 64),
                ([6; 32], 7, 255),
            ],
        );
        let entries = quote_entries(&quote, 1_000).unwrap();
        assert_eq!(usd_micros(entries, &[2; 32], 3), Ok(8));
        assert_eq!(
            usd_micros(entries, &[4; 32], 3),
            Err(SwigAuthenticateError::PermissionDeniedOracleQuoteMintNotQuoted.into())
        );
        assert_eq!(usd_micros(entries, &[3; 32], 3), Err(MALFORMED));
        assert_eq!(usd_micros(entries, &[5; 32], 3), Err(MALFORMED));
        assert_eq!(usd_micros(entries, &[6; 32], 3), Err(MALFORMED));
    }

    const REFERENCE_MESSAGE: &str = "53574947515430310084d7170000000003069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001b8a8e09c1125000031c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61c94772f97f00000027bc07c56e60ad3d3f177382eac6548fba1fd32cfd90ca02b3e7cfa185fdce7398f06481000000000024";
    const REFERENCE_INSTRUCTION: &str = "01003000ffff1000ffff70008c00ffffea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c4e5e07aa01bb83599a513252f5b75cbe90a4600d29574c16e636eb894d4d20fe23d89760404a633e265b0c0d9f1940c083ae199f8ececfcd2c95b2846544000053574947515430310084d7170000000003069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001b8a8e09c1125000031c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61c94772f97f00000027bc07c56e60ad3d3f177382eac6548fba1fd32cfd90ca02b3e7cfa185fdce7398f06481000000000024";
    const REFERENCE_SLOT: u64 = 400_000_000;
    const WSOL: Pubkey = pubkey!("So11111111111111111111111111111111111111112");
    const USDC: Pubkey = pubkey!("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
    const BONK: Pubkey = pubkey!("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263");
    const REFERENCE_SIGNER: Pubkey = pubkey!("GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB");

    #[test]
    fn the_reference_vector_parses_and_prices() {
        let message = hex::decode(REFERENCE_MESSAGE).unwrap();
        assert_eq!(message.len(), 140);
        let entries = quote_entries(&message, REFERENCE_SLOT).unwrap();
        assert_eq!(usd_micros(entries, &WSOL, 1_000_000_000), Ok(72_400_001));
        assert_eq!(usd_micros(entries, &USDC, 1_000_000), Ok(999_801));
        assert_eq!(usd_micros(entries, &BONK, 100_000_000_000), Ok(12_340_001));

        assert!(quote_entries(&message, REFERENCE_SLOT + 16).is_ok());
        assert_eq!(quote_entries(&message, REFERENCE_SLOT + 17), Err(STALE));
        assert_eq!(quote_entries(&message, REFERENCE_SLOT - 1), Err(STALE));
    }

    #[test]
    fn the_reference_instruction_is_checked_against_the_trusted_key() {
        let data = hex::decode(REFERENCE_INSTRUCTION).unwrap();
        assert_eq!(data.len(), 252);
        assert_eq!(
            &data[PUBLIC_KEY_AT..SIGNATURE_AT],
            REFERENCE_SIGNER.as_slice()
        );
        assert_eq!(
            signed_message(&data),
            Err(SwigAuthenticateError::PermissionDeniedOracleQuoteUntrustedSigner.into())
        );

        let mut trusted = data.clone();
        trusted[PUBLIC_KEY_AT..SIGNATURE_AT].copy_from_slice(&ORACLE_QUOTE_SIGNER);
        assert_eq!(
            signed_message(&trusted),
            Ok(hex::decode(REFERENCE_MESSAGE).unwrap().as_slice())
        );
    }

    #[test]
    fn a_quote_instruction_must_have_the_builder_layout() {
        let mut data = hex::decode(REFERENCE_INSTRUCTION).unwrap();
        data[PUBLIC_KEY_AT..SIGNATURE_AT].copy_from_slice(&ORACLE_QUOTE_SIGNER);
        assert_eq!(signed_message(&data[..MESSAGE_AT - 1]), Err(MALFORMED));
        for at in 0..PUBLIC_KEY_AT {
            let mut changed = data.clone();
            changed[at] ^= 1;
            assert_eq!(signed_message(&changed), Err(MALFORMED), "header byte {at}");
        }
        let mut longer = data.clone();
        longer.push(0);
        assert_eq!(signed_message(&longer), Err(MALFORMED));
    }
}
