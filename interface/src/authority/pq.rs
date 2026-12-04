//! Post-quantum authority payload builders for `swig-interface`.
//!
//! Produces exact domain-separated SHA-256 digests and `authority_payload`
//! byte buffers matching `swig-state`'s on-chain PQ verifiers.

use solana_sdk::{hash as sha256, instruction::AccountMeta};
use swig_state::authority::{
    falcon512::{FALCON512_DOMAIN, FALCON512_SIG_MAX_LEN},
    mldsa44::MLDSA44_DOMAIN,
    winternitz::{WINTERNITZ_DOMAIN, WINTERNITZ_PUBKEY_LEN, WINTERNITZ_SIG_LEN},
    xmss::{XMSS_DOMAIN, XMSS_SIG_LEN},
};

use super::account_payload;

/// Computes the exact 32-byte SHA-256 digest verified on-chain by `swig_state::authority::pq::hash_pq_payload`.
pub fn pq_signing_digest(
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

/// Builds a Falcon-512 `authority_payload`:
/// `slot (8 B) || counter (4 B) || signature (666 B, zero-padded compressed 0x39)`.
pub fn build_falcon512_authority_payload<F>(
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
    let digest = pq_signing_digest(
        FALCON512_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &counter.to_le_bytes(),
    )?;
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

/// Builds a Winternitz (rotate-on-sign) `authority_payload`:
/// `slot (8 B) || next_public_key (41 B) || signature (849 B)`.
pub fn build_winternitz_authority_payload<F>(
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
    let digest = pq_signing_digest(
        WINTERNITZ_DOMAIN,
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

/// Builds an XMSS (256-leaf) `authority_payload`:
/// `slot (8 B) || signature (1,037 B)`.
pub fn build_xmss_authority_payload<F>(
    role_id: u32,
    accounts: &[AccountMeta],
    signed_data: &[u8],
    current_slot: u64,
    mut sign_fn: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&[u8; 32]) -> [u8; XMSS_SIG_LEN],
{
    let digest = pq_signing_digest(
        XMSS_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &[],
    )?;
    let sig = sign_fn(&digest);

    let mut payload = Vec::with_capacity(8 + XMSS_SIG_LEN);
    payload.extend_from_slice(&current_slot.to_le_bytes());
    payload.extend_from_slice(&sig);
    Ok(payload)
}

/// Builds an ML-DSA-44 (FIPS 204) `authority_payload`:
/// `slot (8 B) || counter (4 B) || signature (2,420 B)`.
pub fn build_mldsa44_authority_payload<F>(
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
    const MLDSA44_SIG_LEN: usize = 2420;
    let digest = pq_signing_digest(
        MLDSA44_DOMAIN,
        role_id,
        accounts,
        signed_data,
        current_slot,
        &counter.to_le_bytes(),
    )?;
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
