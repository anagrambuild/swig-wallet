//! Winternitz (DKKW25 target-sum WOTS) post-quantum authority implementation.
//!
//! Uses `solana-winternitz` with rotate-on-sign semantics: each authentication
//! payload includes `next_public_key (41 bytes)` inside the signed digest and
//! rotates `self.public_key` on-chain upon successful verification.

use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use solana_winternitz::{Signature as WinternitzSignature, VerifyingKey as WinternitzVerifyingKey};
use swig_assertions::sol_assert_bytes_eq;

use super::{
    ed25519::ed25519_authenticate,
    pq::{hash_pq_payload, validate_slot_age},
    Authority, AuthorityInfo, AuthorityType,
};
use crate::{IntoBytes, SwigAuthenticateError, SwigStateError, Transmutable, TransmutableMut};

/// Domain separation prefix for Winternitz signing digests.
pub const WINTERNITZ_DOMAIN: &[u8] = b"swig-winternitz-v1";

/// Length of a `solana-winternitz` verifying key in bytes.
pub const WINTERNITZ_PUBKEY_LEN: usize = 41;

/// Length of a `solana-winternitz` signature in bytes.
pub const WINTERNITZ_SIG_LEN: usize = 849;

/// Minimum payload length: `slot (8) + next_public_key (41) + signature (849)`.
pub const WINTERNITZ_PAYLOAD_LEN: usize = 8 + WINTERNITZ_PUBKEY_LEN + WINTERNITZ_SIG_LEN;

/// Creation parameters for a session-based Winternitz authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct CreateWinternitzSessionAuthority {
    /// Initial Winternitz verifying key (41 bytes).
    pub public_key: [u8; WINTERNITZ_PUBKEY_LEN],
    /// Padding to 8-byte alignment (41 + 7 = 48).
    _padding: [u8; 7],
    /// Initial Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum duration a session can be valid for (in slots).
    pub max_session_length: u64,
}

impl CreateWinternitzSessionAuthority {
    pub fn new(
        public_key: [u8; WINTERNITZ_PUBKEY_LEN],
        session_key: [u8; 32],
        max_session_length: u64,
    ) -> Self {
        Self {
            public_key,
            _padding: [0; 7],
            session_key,
            max_session_length,
        }
    }
}

impl Transmutable for CreateWinternitzSessionAuthority {
    const LEN: usize = core::mem::size_of::<CreateWinternitzSessionAuthority>();
}

impl TransmutableMut for CreateWinternitzSessionAuthority {}

impl IntoBytes for CreateWinternitzSessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

/// Standard Winternitz authority with rotate-on-sign key evolution.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct WinternitzAuthority {
    /// Current one-time Winternitz verifying key (41 bytes).
    pub public_key: [u8; WINTERNITZ_PUBKEY_LEN],
    /// Padding to 8-byte alignment.
    _padding: [u8; 7],
}

impl Transmutable for WinternitzAuthority {
    const LEN: usize = core::mem::size_of::<WinternitzAuthority>();
}

impl TransmutableMut for WinternitzAuthority {}

impl IntoBytes for WinternitzAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for WinternitzAuthority {
    const TYPE: AuthorityType = AuthorityType::Winternitz;
    const SESSION_BASED: bool = false;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        if create_data.len() != WINTERNITZ_PUBKEY_LEN {
            return Err(SwigStateError::InvalidRoleData.into());
        }
        WinternitzVerifyingKey::ref_from_bytes(create_data)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { WinternitzAuthority::load_mut_unchecked(bytes)? };
        authority.public_key.copy_from_slice(create_data);
        authority._padding = [0; 7];
        Ok(())
    }
}

impl AuthorityInfo for WinternitzAuthority {
    fn authority_type(&self) -> AuthorityType {
        Self::TYPE
    }

    fn length(&self) -> usize {
        Self::LEN
    }

    fn session_based(&self) -> bool {
        Self::SESSION_BASED
    }

    fn match_data(&self, data: &[u8]) -> bool {
        data.len() == WINTERNITZ_PUBKEY_LEN && self.public_key.as_slice() == data
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.public_key)
    }

    fn signature_odometer(&self) -> Option<u32> {
        None
    }

    fn authenticate(
        &mut self,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        self.authenticate_with_role_id(0, account_infos, authority_payload, data_payload, slot)
    }

    fn authenticate_with_role_id(
        &mut self,
        role_id: u32,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        winternitz_authenticate(
            role_id,
            &mut self.public_key,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

/// Session-based Winternitz authority with rotate-on-sign key evolution.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct WinternitzSessionAuthority {
    /// Current one-time Winternitz verifying key (41 bytes).
    pub public_key: [u8; WINTERNITZ_PUBKEY_LEN],
    /// Padding to 8-byte alignment.
    _padding: [u8; 7],
    /// Active Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum allowed session duration (in slots).
    pub max_session_age: u64,
    /// Slot when the current session expires.
    pub current_session_expiration: u64,
}

impl Transmutable for WinternitzSessionAuthority {
    const LEN: usize = core::mem::size_of::<WinternitzSessionAuthority>();
}

impl TransmutableMut for WinternitzSessionAuthority {}

impl IntoBytes for WinternitzSessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for WinternitzSessionAuthority {
    const TYPE: AuthorityType = AuthorityType::WinternitzSession;
    const SESSION_BASED: bool = true;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        let create = unsafe { CreateWinternitzSessionAuthority::load_unchecked(create_data)? };
        WinternitzVerifyingKey::ref_from_bytes(&create.public_key)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { WinternitzSessionAuthority::load_mut_unchecked(bytes)? };
        authority.public_key = create.public_key;
        authority._padding = [0; 7];
        authority.session_key = create.session_key;
        authority.max_session_age = create.max_session_length;
        authority.current_session_expiration = 0;
        Ok(())
    }
}

impl AuthorityInfo for WinternitzSessionAuthority {
    fn authority_type(&self) -> AuthorityType {
        Self::TYPE
    }

    fn length(&self) -> usize {
        Self::LEN
    }

    fn session_based(&self) -> bool {
        Self::SESSION_BASED
    }

    fn match_data(&self, data: &[u8]) -> bool {
        data.len() == WINTERNITZ_PUBKEY_LEN && self.public_key.as_slice() == data
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.public_key)
    }

    fn signature_odometer(&self) -> Option<u32> {
        None
    }

    fn authenticate_session(
        &mut self,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        _data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        if slot > self.current_session_expiration {
            return Err(SwigAuthenticateError::PermissionDeniedSessionExpired.into());
        }
        if authority_payload.is_empty() {
            return Err(SwigAuthenticateError::InvalidAuthorityPayload.into());
        }
        ed25519_authenticate(
            account_infos,
            authority_payload[0] as usize,
            &self.session_key,
        )
    }

    fn start_session(
        &mut self,
        session_key: [u8; 32],
        current_slot: u64,
        duration: u64,
    ) -> Result<(), ProgramError> {
        if duration > self.max_session_age {
            return Err(SwigAuthenticateError::InvalidSessionDuration.into());
        }
        if sol_assert_bytes_eq(&self.session_key, &session_key, 32) {
            return Err(SwigAuthenticateError::InvalidSessionKeyCannotReuseSessionKey.into());
        }
        self.current_session_expiration = current_slot + duration;
        self.session_key = session_key;
        Ok(())
    }

    fn authenticate(
        &mut self,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        self.authenticate_with_role_id(0, account_infos, authority_payload, data_payload, slot)
    }

    fn authenticate_with_role_id(
        &mut self,
        role_id: u32,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        winternitz_authenticate(
            role_id,
            &mut self.public_key,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

fn winternitz_authenticate(
    role_id: u32,
    current_public_key: &mut [u8; WINTERNITZ_PUBKEY_LEN],
    authority_payload: &[u8],
    data_payload: &[u8],
    current_slot: u64,
    account_infos: &[AccountInfo],
) -> Result<(), ProgramError> {
    if authority_payload.len() < WINTERNITZ_PAYLOAD_LEN {
        return Err(SwigAuthenticateError::InvalidAuthorityPayload.into());
    }

    let authority_slot = u64::from_le_bytes(
        authority_payload[0..8]
            .try_into()
            .map_err(|_| SwigAuthenticateError::InvalidAuthorityPayload)?,
    );
    let next_public_key = &authority_payload[8..8 + WINTERNITZ_PUBKEY_LEN];
    let sig_bytes = &authority_payload[8 + WINTERNITZ_PUBKEY_LEN..WINTERNITZ_PAYLOAD_LEN];

    validate_slot_age(
        authority_slot,
        current_slot,
        SwigAuthenticateError::PermissionDeniedWinternitzInvalidSignatureAge,
    )?;

    // Validate the replacement verifying key before verifying/rotating.
    WinternitzVerifyingKey::ref_from_bytes(next_public_key)
        .map_err(|_| ProgramError::from(SwigAuthenticateError::InvalidAuthorityPayload))?;

    let digest = hash_pq_payload(
        WINTERNITZ_DOMAIN,
        role_id,
        data_payload,
        account_infos,
        authority_slot,
        next_public_key,
    )?;

    let key = WinternitzVerifyingKey::ref_from_bytes(current_public_key).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedWinternitzInvalidSignature)
    })?;
    let sig = WinternitzSignature::ref_from_bytes(sig_bytes).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedWinternitzInvalidSignature)
    })?;

    key.verify(&digest, sig).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedWinternitzInvalidSignature)
    })?;

    // Rotate to the next one-time public key.
    current_public_key.copy_from_slice(next_public_key);
    Ok(())
}
