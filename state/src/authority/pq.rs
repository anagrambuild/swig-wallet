//! Shared post-quantum authentication helpers.
//!
//! Provides domain-separated SHA-256 payload hashing and slot-age validation
//! used by Falcon-512, Winternitz, XMSS, and ML-DSA-44 authorities.

#[cfg(target_os = "solana")]
use pinocchio::syscalls::sol_sha256;
use pinocchio::{account_info::AccountInfo, program_error::ProgramError};

use crate::{IntoBytes, SwigAuthenticateError, Transmutable};

/// Maximum age (in slots) for a post-quantum signature to be considered valid.
pub const MAX_SIGNATURE_AGE_IN_SLOTS: u64 = 2_000;

/// Maximum number of accounts hashed into a single signing payload.
pub const MAX_AUTHENTICATED_ACCOUNTS: usize = 64;

#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
struct PqAccountEntry {
    pubkey: [u8; 32],
    is_writable: bool,
    is_signer: bool,
    _padding: [u8; 6],
}

impl Transmutable for PqAccountEntry {
    const LEN: usize = core::mem::size_of::<PqAccountEntry>();
}

impl IntoBytes for PqAccountEntry {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl From<&AccountInfo> for PqAccountEntry {
    fn from(account: &AccountInfo) -> Self {
        Self {
            pubkey: *account.key(),
            is_writable: account.is_writable(),
            is_signer: account.is_signer(),
            _padding: [0; 6],
        }
    }
}

/// Validates that `authority_slot` is not in the future and within `MAX_SIGNATURE_AGE_IN_SLOTS`.
#[inline(always)]
pub fn validate_slot_age(
    authority_slot: u64,
    current_slot: u64,
    err: SwigAuthenticateError,
) -> Result<(), ProgramError> {
    if current_slot < authority_slot || current_slot - authority_slot > MAX_SIGNATURE_AGE_IN_SLOTS {
        return Err(err.into());
    }
    Ok(())
}

/// Computes a domain-separated 32-byte SHA-256 digest over:
/// `domain || role_id_le || data_payload || serialized_accounts || authority_slot_le || extra`.
pub fn hash_pq_payload(
    domain: &[u8],
    role_id: u32,
    data_payload: &[u8],
    account_infos: &[AccountInfo],
    authority_slot: u64,
    extra: &[u8],
) -> Result<[u8; 32], ProgramError> {
    if account_infos.len() > MAX_AUTHENTICATED_ACCOUNTS {
        return Err(SwigAuthenticateError::InvalidAuthorityPayload.into());
    }

    let mut accounts_buf = [0u8; MAX_AUTHENTICATED_ACCOUNTS * PqAccountEntry::LEN];
    let mut cursor = 0usize;
    for account in account_infos {
        let end = cursor + PqAccountEntry::LEN;
        accounts_buf[cursor..end].copy_from_slice(PqAccountEntry::from(account).into_bytes()?);
        cursor = end;
    }

    let role_id_bytes = role_id.to_le_bytes();
    let slot_bytes = authority_slot.to_le_bytes();
    let slices: &[&[u8]] = &[
        domain,
        &role_id_bytes,
        data_payload,
        &accounts_buf[..cursor],
        &slot_bytes,
        extra,
    ];

    let mut digest = [0u8; 32];

    #[cfg(target_os = "solana")]
    {
        let res = unsafe {
            sol_sha256(
                slices.as_ptr() as *const u8,
                slices.len() as u64,
                digest.as_mut_ptr(),
            )
        };
        if res != 0 {
            return Err(SwigAuthenticateError::InvalidDataPayload.into());
        }
    }

    #[cfg(not(target_os = "solana"))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for slice in slices {
            hasher.update(slice);
        }
        digest.copy_from_slice(&hasher.finalize());
    }

    Ok(digest)
}
