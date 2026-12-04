use solana_sdk::instruction::AccountMeta;
use swig_state::authority::mldsa44::MLDSA44_DOMAIN;

use super::signing_digest;

const MLDSA44_SIG_LEN: usize = 2420;

/// Computes the 32-byte SHA-256 signing digest for an ML-DSA-44 authority.
pub fn mldsa44_signing_digest(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    counter: u32,
) -> anyhow::Result<[u8; 32]> {
    signing_digest(
        MLDSA44_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &counter.to_le_bytes(),
    )
}

/// Builds an ML-DSA-44 (FIPS 204) `authority_payload`:
/// `slot (8 B) || counter (4 B) || signature (2,420 B)`.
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
    let digest = mldsa44_signing_digest(role_id, accounts, signed_data, current_slot, counter)?;
    let sig = sign_fn(&digest);
    if sig.len() != MLDSA44_SIG_LEN {
        return Err(anyhow::anyhow!(
            "Invalid ML-DSA-44 signature length: {} (expected {})",
            sig.len(),
            MLDSA44_SIG_LEN
        ));
    }

    let mut payload = Vec::with_capacity(8 + 4 + MLDSA44_SIG_LEN);
    payload.extend_from_slice(&current_slot.to_le_bytes());
    payload.extend_from_slice(&counter.to_le_bytes());
    payload.extend_from_slice(&sig);
    Ok(payload)
}
