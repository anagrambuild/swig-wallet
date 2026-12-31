use solana_sdk::instruction::AccountMeta;
use swig_state::authority::winternitz::{
    WINTERNITZ_DOMAIN, WINTERNITZ_PUBKEY_LEN, WINTERNITZ_SIG_LEN,
};

use super::signing_digest;

/// Computes the 32-byte SHA-256 signing digest for a Winternitz authority.
pub fn winternitz_signing_digest(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    next_public_key: &[u8; WINTERNITZ_PUBKEY_LEN],
) -> anyhow::Result<[u8; 32]> {
    signing_digest(
        WINTERNITZ_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        next_public_key,
    )
}

/// Builds a Winternitz (rotate-on-sign) `authority_payload`:
/// `slot (8 B) || next_public_key (41 B) || signature (849 B)`.
pub fn build_authority_payload<F>(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    next_public_key: &[u8; WINTERNITZ_PUBKEY_LEN],
    mut sign_fn: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&[u8; 32]) -> [u8; WINTERNITZ_SIG_LEN],
{
    let digest = winternitz_signing_digest(
        role_id,
        accounts,
        signed_data,
        current_slot,
        next_public_key,
    )?;
    let sig = sign_fn(&digest);

    let mut payload = Vec::with_capacity(8 + WINTERNITZ_PUBKEY_LEN + WINTERNITZ_SIG_LEN);
    payload.extend_from_slice(&current_slot.to_le_bytes());
    payload.extend_from_slice(next_public_key);
    payload.extend_from_slice(&sig);
    Ok(payload)
}
