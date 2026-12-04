//! ML-DSA-44 (FIPS 204) post-quantum authority implementation.
//!
//! Uses `solana-ml-dsa` (standard SHAKE128/256 mode, empty FIPS 204 context)
//! storing the 1,312-byte compact verifying key on-chain so authority creation
//! fits within a single Solana account reallocation (<= 10 KB).

use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use solana_ml_dsa::ml_dsa_44::{
    Signature as MlDsa44Signature, VerifyingKey as MlDsa44VerifyingKey,
    PUBLIC_KEY_LEN as MLDSA44_PUBKEY_LEN, SIGNATURE_LEN as MLDSA44_SIG_LEN,
};
use swig_assertions::sol_assert_bytes_eq;

use super::{
    ed25519::ed25519_authenticate,
    pq::{hash_pq_payload, validate_slot_age},
    Authority, AuthorityInfo, AuthorityType,
};
use crate::{IntoBytes, SwigAuthenticateError, SwigStateError, Transmutable, TransmutableMut};

/// Domain separation prefix for ML-DSA-44 signing digests.
pub const MLDSA44_DOMAIN: &[u8] = b"swig-mldsa44-v1";

/// Minimum payload length: `slot (8) + counter (4) + signature (2420)`.
pub const MLDSA44_PAYLOAD_LEN: usize = 8 + 4 + MLDSA44_SIG_LEN;

/// Creation parameters for a session-based ML-DSA-44 authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct CreateMlDsa44SessionAuthority {
    /// Compact ML-DSA-44 verifying key (1,312 bytes; divisible by 8).
    pub public_key: [u8; MLDSA44_PUBKEY_LEN],
    /// Initial Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum duration a session can be valid for (in slots).
    pub max_session_length: u64,
}

impl CreateMlDsa44SessionAuthority {
    pub fn new(
        public_key: [u8; MLDSA44_PUBKEY_LEN],
        session_key: [u8; 32],
        max_session_length: u64,
    ) -> Self {
        Self {
            public_key,
            session_key,
            max_session_length,
        }
    }
}

impl Transmutable for CreateMlDsa44SessionAuthority {
    const LEN: usize = core::mem::size_of::<CreateMlDsa44SessionAuthority>();
}

impl TransmutableMut for CreateMlDsa44SessionAuthority {}

impl IntoBytes for CreateMlDsa44SessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

/// Standard ML-DSA-44 authority storing the 1,312-byte compact verifying key.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct MlDsa44Authority {
    /// Compact ML-DSA-44 verifying key (1,312 bytes).
    pub public_key: [u8; MLDSA44_PUBKEY_LEN],
    /// Signature counter to prevent replay attacks.
    pub signature_odometer: u32,
    /// Padding to 8-byte alignment.
    _padding: [u8; 4],
}

impl Transmutable for MlDsa44Authority {
    const LEN: usize = core::mem::size_of::<MlDsa44Authority>();
}

impl TransmutableMut for MlDsa44Authority {}

impl IntoBytes for MlDsa44Authority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for MlDsa44Authority {
    const TYPE: AuthorityType = AuthorityType::MlDsa44;
    const SESSION_BASED: bool = false;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        if create_data.len() != MLDSA44_PUBKEY_LEN {
            return Err(SwigStateError::InvalidRoleData.into());
        }
        MlDsa44VerifyingKey::<false>::ref_from_bytes(create_data)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { MlDsa44Authority::load_mut_unchecked(bytes)? };
        authority.public_key.copy_from_slice(create_data);
        authority.signature_odometer = 0;
        authority._padding = [0; 4];
        Ok(())
    }
}

impl AuthorityInfo for MlDsa44Authority {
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
        data.len() == MLDSA44_PUBKEY_LEN && self.public_key.as_slice() == data
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.public_key)
    }

    fn signature_odometer(&self) -> Option<u32> {
        Some(self.signature_odometer)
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
        mldsa44_authenticate(
            role_id,
            &self.public_key,
            &mut self.signature_odometer,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

/// Session-based ML-DSA-44 authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct MlDsa44SessionAuthority {
    /// Compact ML-DSA-44 verifying key (1,312 bytes).
    pub public_key: [u8; MLDSA44_PUBKEY_LEN],
    /// Signature counter to prevent replay attacks.
    pub signature_odometer: u32,
    /// Padding to 8-byte alignment.
    _padding: [u8; 4],
    /// Active Ed25519 session key.
    pub session_key: [u8; 32],
    /// Maximum allowed session duration (in slots).
    pub max_session_age: u64,
    /// Slot when the current session expires.
    pub current_session_expiration: u64,
}

impl Transmutable for MlDsa44SessionAuthority {
    const LEN: usize = core::mem::size_of::<MlDsa44SessionAuthority>();
}

impl TransmutableMut for MlDsa44SessionAuthority {}

impl IntoBytes for MlDsa44SessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for MlDsa44SessionAuthority {
    const TYPE: AuthorityType = AuthorityType::MlDsa44Session;
    const SESSION_BASED: bool = true;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        let create = unsafe { CreateMlDsa44SessionAuthority::load_unchecked(create_data)? };
        MlDsa44VerifyingKey::<false>::ref_from_bytes(&create.public_key)
            .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;

        let authority = unsafe { MlDsa44SessionAuthority::load_mut_unchecked(bytes)? };
        authority.public_key = create.public_key;
        authority.signature_odometer = 0;
        authority._padding = [0; 4];
        authority.session_key = create.session_key;
        authority.max_session_age = create.max_session_length;
        authority.current_session_expiration = 0;
        Ok(())
    }
}

impl AuthorityInfo for MlDsa44SessionAuthority {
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
        data.len() == MLDSA44_PUBKEY_LEN && self.public_key.as_slice() == data
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.public_key)
    }

    fn signature_odometer(&self) -> Option<u32> {
        Some(self.signature_odometer)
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
        mldsa44_authenticate(
            role_id,
            &self.public_key,
            &mut self.signature_odometer,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

fn mldsa44_authenticate(
    role_id: u32,
    public_key: &[u8; MLDSA44_PUBKEY_LEN],
    signature_odometer: &mut u32,
    authority_payload: &[u8],
    data_payload: &[u8],
    current_slot: u64,
    account_infos: &[AccountInfo],
) -> Result<(), ProgramError> {
    if authority_payload.len() < MLDSA44_PAYLOAD_LEN {
        return Err(SwigAuthenticateError::InvalidAuthorityPayload.into());
    }

    let authority_slot = u64::from_le_bytes(
        authority_payload[0..8]
            .try_into()
            .map_err(|_| SwigAuthenticateError::InvalidAuthorityPayload)?,
    );
    let counter = u32::from_le_bytes(
        authority_payload[8..12]
            .try_into()
            .map_err(|_| SwigAuthenticateError::InvalidAuthorityPayload)?,
    );

    validate_slot_age(
        authority_slot,
        current_slot,
        SwigAuthenticateError::PermissionDeniedMlDsa44InvalidSignatureAge,
    )?;

    let expected_counter = signature_odometer.wrapping_add(1);
    if counter != expected_counter {
        return Err(SwigAuthenticateError::PermissionDeniedMlDsa44SignatureReused.into());
    }

    let digest = hash_pq_payload(
        MLDSA44_DOMAIN,
        role_id,
        data_payload,
        account_infos,
        authority_slot,
        &counter.to_le_bytes(),
    )?;

    let key = MlDsa44VerifyingKey::<false>::ref_from_bytes(public_key).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedMlDsa44InvalidSignature)
    })?;
    let sig_bytes = &authority_payload[12..12 + MLDSA44_SIG_LEN];
    let sig = MlDsa44Signature::ref_from_bytes(sig_bytes).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedMlDsa44InvalidSignature)
    })?;

    key.verify(&digest, sig).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedMlDsa44InvalidSignature)
    })?;

    *signature_odometer = counter;
    Ok(())
}
