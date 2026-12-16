use super::*;

#[test]
fn sub_account_receipt_counts_only_its_own_refundable_rent() {
    use crate::isolation::tests::{account, with_accounts};
    use solana_sdk::pubkey::Pubkey as SdkPubkey;

    let parent = [1; 32];
    let child = [2; 32];
    let recipient = SdkPubkey::new_unique();
    let reserve = 500u64;
    let token = |owner: &[u8; 32]| {
        let mut data = vec![0; super::super::TOKEN_ACCOUNT_BASE_DATA_LEN];
        data[TOKEN_MINT_RANGE].copy_from_slice(&native_wsol_mint(&crate::SPL_TOKEN_ID));
        data[TOKEN_AUTHORITY_RANGE].copy_from_slice(owner);
        data[TOKEN_STATE_INDEX] = 1;
        data[109..113].copy_from_slice(&1u32.to_le_bytes());
        data[113..121].copy_from_slice(&reserve.to_le_bytes());
        account(crate::SPL_TOKEN_ID, data)
    };
    let states = [
        (recipient, account(crate::SYSTEM_PROGRAM_ID, vec![]), false),
        (SdkPubkey::new_unique(), token(&child), false),
        (SdkPubkey::new_unique(), token(&parent), false),
    ];
    with_accounts(&states, |accounts| {
        let mut aliases = accounts.to_vec();
        aliases.push(accounts[1].clone());
        let accounts = aliases.as_slice();
        let mut claim = RentClaim::new();
        claim
            .snapshot_for_owners(accounts, &recipient.to_bytes(), &parent, &[&child])
            .unwrap();
        assert_eq!(claim.sources.as_slice().len(), 1);
        assert_eq!(claim.sources.as_slice()[0].index, 1);
        // Supply synthetic post-close balances to the receipt verifier.
        (unsafe { accounts[1].borrow_mut_data_unchecked() })[TOKEN_STATE_INDEX] = 0;
        assert_eq!(
            claim.verify_closed_sources(accounts, &[&child]),
            Err(SwigError::InvalidRentClaimerDestination.into())
        );
        *unsafe { accounts[0].borrow_mut_lamports_unchecked() } += reserve;
        assert_eq!(claim.verify_closed_sources(accounts, &[&child]), Ok(()));
    });
}

#[test]
fn only_initialized_or_frozen_accounts_are_live() {
    let mut data = [0; super::super::TOKEN_ACCOUNT_BASE_DATA_LEN];
    for (state, expected) in [(0, false), (1, true), (2, true), (3, false)] {
        data[TOKEN_STATE_INDEX] = state;
        assert_eq!(live_token_account(&data), expected);
    }
    assert!(!live_token_account(&[]));
}
