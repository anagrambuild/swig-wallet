//! XMSS (256-leaf DKKW25 generalized XMSS) post-quantum authority implementation.
//!
//! Uses `solana-xmss` with a 32-byte (256-bit) on-chain used-leaf bitmap so
//! each leaf can authenticate at most once, even if signatures arrive out of order.

use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use solana_xmss::{Signature as XmssSignature, VerifyingKey as XmssVerifyingKey};
use swig_assertions::sol_assert_bytes_eq;

use super::{
    ed25519::ed25519_authenticate,
    pq::{hash_pq_payload, validate_slot_age},
    Authority, AuthorityInfo, AuthorityType,
};
use crate::{IntoBytes, SwigAuthenticateError, SwigStateError, Transmutable, TransmutableMut};

/// Domain separation prefix for XMSS signing digests.
pub const XMSS_DOMAIN: &[u8] = b"swig-xmss-v1";

/// Length of a `solana-xmss` verifying key in bytes.
pub const XMSS_PUBKEY_LEN: usize = 41;

/// Length of a `solana-xmss` signature in bytes.
pub const XMSS_SIG_LEN: usize = 1037;

/// Minimum payload length: `slot (8) + signature (1037)`.
pub const XMSS_PAYLOAD_LEN: usize = 8 + XMSS_SIG_LEN;

/// Creation parameters for a session-based XMSS authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct CreateXmssSessionAuthority {
    /// XMSS verifying key (41 bytes).
    pub public_key: [u8; XMSS_PUBKEY_LEN],
    /// Padding to 8-byte alignment (41 + 7 = 48).
    _padding: [u8; 7],
    /// Initial Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum duration a session can be valid for (in slots).
    pub max_session_length: u64,
}

impl CreateXmssSessionAuthority {
    pub fn new(
        public_key: [u8; XMSS_PUBKEY_LEN],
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

impl Transmutable for CreateXmssSessionAuthority {
    const LEN: usize = core::mem::size_of::<CreateXmssSessionAuthority>();
}

impl TransmutableMut for CreateXmssSessionAuthority {}

impl IntoBytes for CreateXmssSessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

/// Standard XMSS authority with a 256-bit used-leaf bitmap.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct XmssAuthority {
    /// XMSS root verifying key (41 bytes).
    pub public_key: [u8; XMSS_PUBKEY_LEN],
    /// Padding to 8-byte alignment.
    _padding: [u8; 7],
    /// 256-bit bitmap tracking which leaves (0..255) have already been used.
    pub used_leaves: [u8; 32],
}

impl Transmutable for XmssAuthority {
    const LEN: usize = core::mem::size_of::<XmssAuthority>();
}

impl TransmutableMut for XmssAuthority {}

impl IntoBytes for XmssAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for XmssAuthority {
    const TYPE: AuthorityType = AuthorityType::Xmss;
    const SESSION_BASED: bool = false;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        if create_data.len() != XMSS_PUBKEY_LEN {
            return Err(SwigStateError::InvalidRoleData.into());
        }
        XmssVerifyingKey::ref_from_bytes(create_data)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { XmssAuthority::load_mut_unchecked(bytes)? };
        authority.public_key.copy_from_slice(create_data);
        authority._padding = [0; 7];
        authority.used_leaves = [0; 32];
        Ok(())
    }
}

impl AuthorityInfo for XmssAuthority {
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
        data.len() == XMSS_PUBKEY_LEN && self.public_key.as_slice() == data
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
        xmss_authenticate(
            role_id,
            &self.public_key,
            &mut self.used_leaves,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

/// Session-based XMSS authority with a 256-bit used-leaf bitmap.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct XmssSessionAuthority {
    /// XMSS root verifying key (41 bytes).
    pub public_key: [u8; XMSS_PUBKEY_LEN],
    /// Padding to 8-byte alignment.
    _padding: [u8; 7],
    /// 256-bit bitmap tracking which leaves (0..255) have already been used.
    pub used_leaves: [u8; 32],
    /// Active Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum allowed session duration (in slots).
    pub max_session_age: u64,
    /// Slot when the current session expires.
    pub current_session_expiration: u64,
}

impl Transmutable for XmssSessionAuthority {
    const LEN: usize = core::mem::size_of::<XmssSessionAuthority>();
}

impl TransmutableMut for XmssSessionAuthority {}

impl IntoBytes for XmssSessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for XmssSessionAuthority {
    const TYPE: AuthorityType = AuthorityType::XmssSession;
    const SESSION_BASED: bool = true;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        let create = unsafe { CreateXmssSessionAuthority::load_unchecked(create_data)? };
        XmssVerifyingKey::ref_from_bytes(&create.public_key)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { XmssSessionAuthority::load_mut_unchecked(bytes)? };
        authority.public_key = create.public_key;
        authority._padding = [0; 7];
        authority.used_leaves = [0; 32];
        authority.session_key = create.session_key;
        authority.max_session_age = create.max_session_length;
        authority.current_session_expiration = 0;
        Ok(())
    }
}

impl AuthorityInfo for XmssSessionAuthority {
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
        data.len() == XMSS_PUBKEY_LEN && self.public_key.as_slice() == data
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
        xmss_authenticate(
            role_id,
            &self.public_key,
            &mut self.used_leaves,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

fn xmss_authenticate(
    role_id: u32,
    public_key: &[u8; XMSS_PUBKEY_LEN],
    used_leaves: &mut [u8; 32],
    authority_payload: &[u8],
    data_payload: &[u8],
    current_slot: u64,
    account_infos: &[AccountInfo],
) -> Result<(), ProgramError> {
    if authority_payload.len() < XMSS_PAYLOAD_LEN {
        return Err(SwigAuthenticateError::InvalidAuthorityPayload.into());
    }

    let authority_slot = u64::from_le_bytes(
        authority_payload[0..8]
            .try_into()
            .map_err(|_| SwigAuthenticateError::InvalidAuthorityPayload)?,
    );
    let sig_bytes = &authority_payload[8..XMSS_PAYLOAD_LEN];

    validate_slot_age(
        authority_slot,
        current_slot,
        SwigAuthenticateError::PermissionDeniedXmssInvalidSignatureAge,
    )?;

    let sig = XmssSignature::ref_from_bytes(sig_bytes).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedXmssInvalidSignature)
    })?;

    let leaf = sig.leaf() as usize;
    let byte_idx = leaf / 8;
    let bit_mask = 1u8 << (leaf % 8);
    if (used_leaves[byte_idx] & bit_mask) != 0 {
        return Err(SwigAuthenticateError::PermissionDeniedXmssLeafReused.into());
    }

    let digest = hash_pq_payload(
        XMSS_DOMAIN,
        role_id,
        data_payload,
        account_infos,
        authority_slot,
        &[],
    )?;

    let key = XmssVerifyingKey::ref_from_bytes(public_key).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedXmssInvalidSignature)
    })?;

    key.verify(&digest, sig).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedXmssInvalidSignature)
    })?;

    used_leaves[byte_idx] |= bit_mask;
    Ok(())
}
