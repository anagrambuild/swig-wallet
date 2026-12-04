pub mod falcon512;
pub mod mldsa44;
pub(crate) mod secp256k1;
pub(crate) mod secp256r1;
pub mod winternitz;
pub mod xmss;

use solana_sdk::{hash as sha256, instruction::AccountMeta};
use swig_state::{authority::secp256k1::AccountsPayload, IntoBytes, Transmutable};

fn account_payload(accounts: &[AccountMeta]) -> anyhow::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(accounts.len() * AccountsPayload::LEN);
    for account in accounts {
        payload.extend_from_slice(
            AccountsPayload::new(
                account.pubkey.to_bytes(),
                account.is_writable,
                account.is_signer,
            )
            .into_bytes()
            .map_err(|error| anyhow::anyhow!("Failed to serialize account meta: {error:?}"))?,
        );
    }
    Ok(payload)
}

pub(crate) fn signing_digest(
    domain: &[u8],
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    extra: &[u8],
) -> anyhow::Result<[u8; 32]> {
    let serialized_accounts = account_payload(accounts)?;
    let role_id_bytes = role_id.to_le_bytes();
    let slot_bytes = current_slot.to_le_bytes();
    let digest = sha256::hashv(&[
        domain,
        &role_id_bytes,
        signed_data,
        &serialized_accounts,
        &slot_bytes,
        extra,
    ]);
    Ok(digest.to_bytes())
}
