use solana_sdk::instruction::AccountMeta;
use swig_state::authority::xmss::{XMSS_DOMAIN, XMSS_SIG_LEN};

use super::signing_digest;

/// Computes the 32-byte SHA-256 signing digest for an XMSS authority.
pub fn xmss_signing_digest(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
) -> anyhow::Result<[u8; 32]> {
    signing_digest(
        XMSS_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &[],
    )
}

/// Builds an XMSS (256-leaf) `authority_payload`:
/// `slot (8 B) || signature (1,037 B)`.
pub fn build_authority_payload<F>(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    mut sign_fn: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&[u8; 32]) -> [u8; XMSS_SIG_LEN],
{
    let digest = xmss_signing_digest(role_id, accounts, signed_data, current_slot)?;
    let sig = sign_fn(&digest);

    let mut payload = Vec::with_capacity(8 + XMSS_SIG_LEN);
    payload.extend_from_slice(&current_slot.to_le_bytes());
    payload.extend_from_slice(&sig);
    Ok(payload)
}
