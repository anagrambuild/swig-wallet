use solana_sdk::instruction::AccountMeta;
use swig_state::authority::falcon512::{FALCON512_DOMAIN, FALCON512_SIG_MAX_LEN};

use super::signing_digest;

/// Computes the 32-byte SHA-256 signing digest for a Falcon-512 authority.
pub fn falcon512_signing_digest(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    counter: u32,
) -> anyhow::Result<[u8; 32]> {
    signing_digest(
        FALCON512_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &counter.to_le_bytes(),
    )
}

/// Builds a Falcon-512 `authority_payload`:
/// `slot (8 B) || counter (4 B) || signature (666 B, zero-padded compressed 0x39)`.
pub fn build_authority_payload<F>(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    counter: u32,
    mut sign_fn: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&[u8; 32]) -> Vec<u8>,
{
    let digest = falcon512_signing_digest(role_id, accounts, signed_data, current_slot, counter)?;
    let sig = sign_fn(&digest);
    if sig.is_empty() || sig.len() > FALCON512_SIG_MAX_LEN {
        return Err(anyhow::anyhow!(
            "Invalid Falcon-512 signature length: {} (expected 1..={})",
            sig.len(),
            FALCON512_SIG_MAX_LEN
        ));
    }

    let mut payload = vec![0u8; 8 + 4 + FALCON512_SIG_MAX_LEN];
    payload[0..8].copy_from_slice(&current_slot.to_le_bytes());
    payload[8..12].copy_from_slice(&counter.to_le_bytes());
    payload[12..12 + sig.len()].copy_from_slice(&sig);
    Ok(payload)
}
