//! Falcon-512 post-quantum authority implementation.
//!
//! Uses `solana-falcon512` (standard SHAKE256 mode) with pre-prepared 1,024-byte
//! NTT-form public keys stored on-chain for zero-copy verification.

use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use solana_falcon512::{
    Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature, FALCON_512_PREPARED_PUBKEY_LEN,
    FALCON_512_PUBKEY_LEN,
};
use swig_assertions::sol_assert_bytes_eq;

use super::{
    ed25519::ed25519_authenticate,
    pq::{hash_pq_payload, validate_slot_age},
    Authority, AuthorityInfo, AuthorityType,
};
use crate::{IntoBytes, SwigAuthenticateError, SwigStateError, Transmutable, TransmutableMut};

/// Domain separation prefix for Falcon-512 signing digests.
pub const FALCON512_DOMAIN: &[u8] = b"swig-falcon512-v1";

/// Maximum wire length of a compressed Falcon-512 signature in bytes.
pub const FALCON512_SIG_MAX_LEN: usize = 666;

/// Minimum payload header length: `slot (8) + counter (4)`.
pub const FALCON512_HEADER_LEN: usize = 12;

/// Creation parameters for a session-based Falcon-512 authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct CreateFalcon512SessionAuthority {
    /// Wire-format Falcon-512 public key (897 bytes).
    pub public_key: [u8; FALCON_512_PUBKEY_LEN],
    /// Padding to 8-byte alignment (897 + 7 = 904).
    _padding: [u8; 7],
    /// Initial session key (Ed25519 pubkey).
    pub session_key: [u8; 32],
    /// Maximum duration a session can be valid for (in slots).
    pub max_session_length: u64,
}

impl CreateFalcon512SessionAuthority {
    pub fn new(
        public_key: [u8; FALCON_512_PUBKEY_LEN],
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

impl Transmutable for CreateFalcon512SessionAuthority {
    const LEN: usize = core::mem::size_of::<CreateFalcon512SessionAuthority>();
}

impl TransmutableMut for CreateFalcon512SessionAuthority {}

impl IntoBytes for CreateFalcon512SessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

/// Standard Falcon-512 authority storing the 1,024-byte prepared NTT-form public key.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct Falcon512Authority {
    /// Pre-prepared Falcon-512 public key (1,024 bytes, 2-byte aligned).
    pub prepared_pubkey: [u8; FALCON_512_PREPARED_PUBKEY_LEN],
    /// Signature counter to prevent replay attacks.
    pub signature_odometer: u32,
    /// Padding to 8-byte alignment.
    _padding: [u8; 4],
}

impl Transmutable for Falcon512Authority {
    const LEN: usize = core::mem::size_of::<Falcon512Authority>();
}

impl TransmutableMut for Falcon512Authority {}

impl IntoBytes for Falcon512Authority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for Falcon512Authority {
    const TYPE: AuthorityType = AuthorityType::Falcon512;
    const SESSION_BASED: bool = false;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        let authority = unsafe { Falcon512Authority::load_mut_unchecked(bytes)? };
        prepare_into_storage(create_data, &mut authority.prepared_pubkey)?;
        authority.signature_odometer = 0;
        authority._padding = [0; 4];
        Ok(())
    }
}

impl AuthorityInfo for Falcon512Authority {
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
        match_prepared_pubkey(&self.prepared_pubkey, data)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.prepared_pubkey)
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
        falcon512_authenticate(
            role_id,
            &self.prepared_pubkey,
            &mut self.signature_odometer,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

/// Session-based Falcon-512 authority.
#[derive(Debug, no_padding::NoPadding)]
#[repr(C, align(8))]
pub struct Falcon512SessionAuthority {
    /// Pre-prepared Falcon-512 public key (1,024 bytes, 2-byte aligned).
    pub prepared_pubkey: [u8; FALCON_512_PREPARED_PUBKEY_LEN],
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

impl Transmutable for Falcon512SessionAuthority {
    const LEN: usize = core::mem::size_of::<Falcon512SessionAuthority>();
}

impl TransmutableMut for Falcon512SessionAuthority {}

impl IntoBytes for Falcon512SessionAuthority {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

impl Authority for Falcon512SessionAuthority {
    const TYPE: AuthorityType = AuthorityType::Falcon512Session;
    const SESSION_BASED: bool = true;

    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError> {
        let create = unsafe { CreateFalcon512SessionAuthority::load_unchecked(create_data)? };
        let authority = unsafe { Falcon512SessionAuthority::load_mut_unchecked(bytes)? };
        prepare_into_storage(&create.public_key, &mut authority.prepared_pubkey)?;
        authority.signature_odometer = 0;
        authority._padding = [0; 4];
        authority.session_key = create.session_key;
        authority.max_session_age = create.max_session_length;
        authority.current_session_expiration = 0;
        Ok(())
    }
}

impl AuthorityInfo for Falcon512SessionAuthority {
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
        match_prepared_pubkey(&self.prepared_pubkey, data)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn identity(&self) -> Result<&[u8], ProgramError> {
        Ok(&self.prepared_pubkey)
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
        falcon512_authenticate(
            role_id,
            &self.prepared_pubkey,
            &mut self.signature_odometer,
            authority_payload,
            data_payload,
            slot,
            account_infos,
        )
    }
}

/// Prepares a wire-format (897-byte) or already-prepared (1,024-byte) Falcon-512 public key
/// into `dst`.
pub fn prepare_into_storage(
    input: &[u8],
    dst: &mut [u8; FALCON_512_PREPARED_PUBKEY_LEN],
) -> Result<(), ProgramError> {
    match input.len() {
        FALCON_512_PUBKEY_LEN => {
            let pk = Falcon512Pubkey::<false>::try_from(input)
                .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;
            let prepared = pk
                .try_prepare_pubkey()
                .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;
            dst.copy_from_slice(prepared.as_bytes());
            Ok(())
        },
        FALCON_512_PREPARED_PUBKEY_LEN => {
            // Validate alignment/slice via try_from_slice before storing.
            dst.copy_from_slice(input);
            let _ = Falcon512PreparedPubkey::<false>::try_from_slice(dst)
                .map_err(|_| ProgramError::from(SwigStateError::InvalidAuthorityData))?;
            Ok(())
        },
        _ => Err(SwigStateError::InvalidRoleData.into()),
    }
}

fn match_prepared_pubkey(stored: &[u8; FALCON_512_PREPARED_PUBKEY_LEN], data: &[u8]) -> bool {
    match data.len() {
        FALCON_512_PREPARED_PUBKEY_LEN => stored.as_slice() == data,
        FALCON_512_PUBKEY_LEN => {
            let Ok(pk) = Falcon512Pubkey::<false>::try_from(data) else {
                return false;
            };
            let Ok(prepared) = pk.try_prepare_pubkey() else {
                return false;
            };
            stored.as_slice() == prepared.as_bytes()
        },
        _ => false,
    }
}

fn falcon512_authenticate(
    role_id: u32,
    prepared_pubkey_bytes: &[u8; FALCON_512_PREPARED_PUBKEY_LEN],
    signature_odometer: &mut u32,
    authority_payload: &[u8],
    data_payload: &[u8],
    current_slot: u64,
    account_infos: &[AccountInfo],
) -> Result<(), ProgramError> {
    if authority_payload.len() <= FALCON512_HEADER_LEN {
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
        SwigAuthenticateError::PermissionDeniedFalcon512InvalidSignatureAge,
    )?;

    let expected_counter = signature_odometer.wrapping_add(1);
    if counter != expected_counter {
        return Err(SwigAuthenticateError::PermissionDeniedFalcon512SignatureReused.into());
    }

    let digest = hash_pq_payload(
        FALCON512_DOMAIN,
        role_id,
        data_payload,
        account_infos,
        authority_slot,
        &counter.to_le_bytes(),
    )?;

    let prepared = Falcon512PreparedPubkey::<false>::try_from_slice(prepared_pubkey_bytes)
        .map_err(|_| {
            ProgramError::from(SwigAuthenticateError::PermissionDeniedFalcon512InvalidSignature)
        })?;
    let sig_bytes = &authority_payload[FALCON512_HEADER_LEN..];
    let signature = Falcon512Signature::try_from_slice(sig_bytes).map_err(|_| {
        ProgramError::from(SwigAuthenticateError::PermissionDeniedFalcon512InvalidSignature)
    })?;

    if !signature.verify_with_prepared(&digest, prepared) {
        return Err(SwigAuthenticateError::PermissionDeniedFalcon512InvalidSignature.into());
    }

    *signature_odometer = counter;
    Ok(())
}
