//! Authority module for the state crate.
//!
//! This module provides functionality for managing different types of
//! authorities in the Swig wallet system. It includes support for various
//! authentication methods like Ed25519 and Secp256k1, with both standard and
//! session-based variants.

pub mod counter;
pub mod ed25519;
pub mod falcon512;
pub mod mldsa44;
pub mod pq;
pub mod programexec;
pub mod secp256k1;
pub mod secp256r1;
pub mod winternitz;
pub mod xmss;

use std::any::Any;

use ed25519::{ED25519Authority, Ed25519SessionAuthority};
use falcon512::{Falcon512Authority, Falcon512SessionAuthority};
use mldsa44::{MlDsa44Authority, MlDsa44SessionAuthority};
use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use programexec::{session::ProgramExecSessionAuthority, ProgramExecAuthority};
use secp256k1::{Secp256k1Authority, Secp256k1SessionAuthority};
use secp256r1::{Secp256r1Authority, Secp256r1SessionAuthority};
use winternitz::{WinternitzAuthority, WinternitzSessionAuthority};
use xmss::{XmssAuthority, XmssSessionAuthority};

use crate::{IntoBytes, SwigAuthenticateError, Transmutable, TransmutableMut};

/// Trait for authority data structures.
///
/// The `Authority` trait defines the interface for different types of
/// authentication authorities in the system. Each authority type has its own
/// specific data format and authentication mechanism.
pub trait Authority: Transmutable + TransmutableMut + IntoBytes {
    /// The type of authority this implementation represents
    const TYPE: AuthorityType;
    /// Whether this authority supports session-based authentication
    const SESSION_BASED: bool;

    /// Sets the authority data from raw bytes.
    ///
    /// # Arguments
    /// * `create_data` - The raw data to create the authority from
    /// * `bytes` - The buffer to write the authority data to
    fn set_into_bytes(create_data: &[u8], bytes: &mut [u8]) -> Result<(), ProgramError>;
}

/// Trait for authority information and operations.
///
/// This trait defines the interface for interacting with authorities,
/// including authentication and session management.
pub trait AuthorityInfo {
    /// Returns the type of this authority
    fn authority_type(&self) -> AuthorityType;

    /// Returns the length of the authority data in bytes
    fn length(&self) -> usize;

    /// Returns whether this authority supports session-based authentication
    fn session_based(&self) -> bool;

    /// Checks if this authority matches the provided data
    fn match_data(&self, data: &[u8]) -> bool;

    /// Returns this authority as a dynamic Any type
    fn as_any(&self) -> &dyn Any;

    /// Returns the identity bytes for this authority
    fn identity(&self) -> Result<&[u8], ProgramError>;

    /// Returns the signature odometer for this authority if it exists
    fn signature_odometer(&self) -> Option<u32>;

    /// Authenticates a session-based operation.
    ///
    /// # Arguments
    /// * `account_infos` - Account information for the operation
    /// * `authority_payload` - Authority-specific payload data
    /// * `data_payload` - Operation-specific payload data
    /// * `slot` - Current slot number
    fn authenticate_session(
        &mut self,
        _account_infos: &[AccountInfo],
        _authority_payload: &[u8],
        _data_payload: &[u8],
        _slot: u64,
    ) -> Result<(), ProgramError> {
        Err(SwigAuthenticateError::AuthorityDoesNotSupportSessionBasedAuth.into())
    }

    /// Starts a new authentication session.
    ///
    /// # Arguments
    /// * `session_key` - Key for the new session
    /// * `current_slot` - Current slot number
    /// * `duration` - Duration of the session
    fn start_session(
        &mut self,
        _session_key: [u8; 32],
        _current_slot: u64,
        _duration: u64,
    ) -> Result<(), ProgramError> {
        Err(SwigAuthenticateError::AuthorityDoesNotSupportSessionBasedAuth.into())
    }

    /// Authenticates a standard (non-session) operation.
    ///
    /// # Arguments
    /// * `account_infos` - Account information for the operation
    /// * `authority_payload` - Authority-specific payload data
    /// * `data_payload` - Operation-specific payload data
    /// * `slot` - Current slot number
    fn authenticate(
        &mut self,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError>;

    /// Authenticates a standard (non-session) operation with the authenticated role's ID.
    ///
    /// Authorities that bind `role_id` into their signing digest (such as post-quantum
    /// authorities) override this method.
    fn authenticate_with_role_id(
        &mut self,
        _role_id: u32,
        account_infos: &[AccountInfo],
        authority_payload: &[u8],
        data_payload: &[u8],
        slot: u64,
    ) -> Result<(), ProgramError> {
        self.authenticate(account_infos, authority_payload, data_payload, slot)
    }
}

/// Represents different types of authorities supported by the system.
#[derive(Debug, PartialEq, Copy, Clone)]
#[repr(u16)]
pub enum AuthorityType {
    /// No authority (invalid state)
    None,
    /// Standard Ed25519 authority
    Ed25519,
    /// Session-based Ed25519 authority
    Ed25519Session,
    /// Standard Secp256k1 authority
    Secp256k1,
    /// Session-based Secp256k1 authority
    Secp256k1Session,
    /// Standard Secp256r1 authority (for passkeys)
    Secp256r1,
    /// Session-based Secp256r1 authority
    Secp256r1Session,
    /// Program execution authority
    ProgramExec,
    /// Session-based Program execution authority
    ProgramExecSession,
    /// Post-quantum Falcon-512 authority
    Falcon512,
    /// Session-based post-quantum Falcon-512 authority
    Falcon512Session,
    /// Post-quantum Winternitz (WOTS) authority with rotate-on-sign
    Winternitz,
    /// Session-based post-quantum Winternitz (WOTS) authority
    WinternitzSession,
    /// Post-quantum XMSS (256-leaf) authority
    Xmss,
    /// Session-based post-quantum XMSS (256-leaf) authority
    XmssSession,
    /// Post-quantum ML-DSA-44 (FIPS 204) authority
    MlDsa44,
    /// Session-based post-quantum ML-DSA-44 (FIPS 204) authority
    MlDsa44Session,
}

impl TryFrom<u16> for AuthorityType {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            // SAFETY: `value` is guaranteed to be in the range of the enum variants.
            1 => Ok(AuthorityType::Ed25519),
            2 => Ok(AuthorityType::Ed25519Session),
            3 => Ok(AuthorityType::Secp256k1),
            4 => Ok(AuthorityType::Secp256k1Session),
            5 => Ok(AuthorityType::Secp256r1),
            6 => Ok(AuthorityType::Secp256r1Session),
            7 => Ok(AuthorityType::ProgramExec),
            8 => Ok(AuthorityType::ProgramExecSession),
            9 => Ok(AuthorityType::Falcon512),
            10 => Ok(AuthorityType::Falcon512Session),
            11 => Ok(AuthorityType::Winternitz),
            12 => Ok(AuthorityType::WinternitzSession),
            13 => Ok(AuthorityType::Xmss),
            14 => Ok(AuthorityType::XmssSession),
            15 => Ok(AuthorityType::MlDsa44),
            16 => Ok(AuthorityType::MlDsa44Session),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

/// Returns the length in bytes for a given authority type.
///
/// # Arguments
/// * `authority_type` - The type of authority to get the length for
///
/// # Returns
/// * `Ok(usize)` - The length in bytes for the authority type
/// * `Err(ProgramError)` - If the authority type is not supported
pub const fn authority_type_to_length(
    authority_type: &AuthorityType,
) -> Result<usize, ProgramError> {
    match authority_type {
        AuthorityType::Ed25519 => Ok(ED25519Authority::LEN),
        AuthorityType::Ed25519Session => Ok(Ed25519SessionAuthority::LEN),
        AuthorityType::Secp256k1 => Ok(Secp256k1Authority::LEN),
        AuthorityType::Secp256k1Session => Ok(Secp256k1SessionAuthority::LEN),
        AuthorityType::Secp256r1 => Ok(Secp256r1Authority::LEN),
        AuthorityType::Secp256r1Session => Ok(Secp256r1SessionAuthority::LEN),
        AuthorityType::ProgramExec => Ok(ProgramExecAuthority::LEN),
        AuthorityType::ProgramExecSession => Ok(ProgramExecSessionAuthority::LEN),
        AuthorityType::Falcon512 => Ok(Falcon512Authority::LEN),
        AuthorityType::Falcon512Session => Ok(Falcon512SessionAuthority::LEN),
        AuthorityType::Winternitz => Ok(WinternitzAuthority::LEN),
        AuthorityType::WinternitzSession => Ok(WinternitzSessionAuthority::LEN),
        AuthorityType::Xmss => Ok(XmssAuthority::LEN),
        AuthorityType::XmssSession => Ok(XmssSessionAuthority::LEN),
        AuthorityType::MlDsa44 => Ok(MlDsa44Authority::LEN),
        AuthorityType::MlDsa44Session => Ok(MlDsa44SessionAuthority::LEN),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
