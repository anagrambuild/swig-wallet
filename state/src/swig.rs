//! Core Swig wallet functionality implementation.
//!
//! This module provides the core functionality for the Swig wallet system,
//! including account management, role-based access control, and sub-account
//! handling. It implements the main Swig account structure and associated
//! helper functions.

extern crate alloc;

use no_padding::NoPadding;
use pinocchio::{instruction::Seed, program_error::ProgramError};

use crate::{
    action::{program_scope::ProgramScope, Action, ActionLoader, Actionable},
    authority::{
        ed25519::{ED25519Authority, Ed25519SessionAuthority},
        falcon512::{Falcon512Authority, Falcon512SessionAuthority},
        mldsa44::{MlDsa44Authority, MlDsa44SessionAuthority},
        programexec::{session::ProgramExecSessionAuthority, ProgramExecAuthority},
        secp256k1::{Secp256k1Authority, Secp256k1SessionAuthority},
        secp256r1::{Secp256r1Authority, Secp256r1SessionAuthority},
        winternitz::{WinternitzAuthority, WinternitzSessionAuthority},
        xmss::{XmssAuthority, XmssSessionAuthority},
        Authority, AuthorityInfo, AuthorityType,
    },
    role::{Position, Role, RoleMut},
    Discriminator, IntoBytes, SwigStateError, Transmutable, TransmutableMut,
};

/// Generates config seeds for the legacy `swig` namespace only.
/// For an existing config of either namespace, use [`config_seeds`].
#[inline(always)]
pub fn swig_account_seeds(id: &[u8]) -> [&[u8]; 2] {
    [b"swig".as_ref(), id]
}

/// Generates legacy config seeds with a bump. See [`config_seeds`] for stored
/// configs.
#[inline(always)]
pub fn swig_account_seeds_with_bump<'a>(id: &'a [u8], bump: &'a [u8]) -> [&'a [u8]; 3] {
    [b"swig".as_ref(), id, bump]
}

/// Creates legacy config signer seeds. See [`config_seeds`] for stored configs.
pub fn swig_account_signer<'a>(id: &'a [u8], bump: &'a [u8; 1]) -> [Seed<'a>; 3] {
    [
        b"swig".as_ref().into(),
        id.as_ref().into(),
        bump.as_ref().into(),
    ]
}

/// Loads `[prefix, id, bump]` from a config's header and strictly validated
/// tail. An absent prefix entry means `swig`; reserved configs store their
/// commitment in `id`. The ID alone cannot identify the config's namespace or
/// address.
///
/// Programs can use these seeds for signing; clients and indexers can pass them
/// to their public-key library's `create_program_address` with the program ID.
/// Callers must separately verify the account owner and derived address.
pub fn config_seeds(account_data: &[u8]) -> Result<[&[u8]; 3], ProgramError> {
    if account_data.first() != Some(&(Discriminator::SwigConfigAccount as u8)) {
        return Err(ProgramError::InvalidAccountData);
    }
    let parts = Swig::split_parts(account_data)?;
    Ok([
        crate::tail::config_seed_prefix::read(parts.tail)?,
        &parts.state.id,
        core::slice::from_ref(&parts.state.bump),
    ])
}

/// Generates the seeds for a Swig wallet address account.
#[inline(always)]
pub fn swig_wallet_address_seeds(swig_key: &[u8]) -> [&[u8]; 2] {
    [b"swig-wallet-address".as_ref(), swig_key]
}

/// Generates the seeds for a Swig wallet address account with bump seed.
#[inline(always)]
pub fn swig_wallet_address_seeds_with_bump<'a>(
    swig_key: &'a [u8],
    bump: &'a [u8],
) -> [&'a [u8]; 3] {
    [b"swig-wallet-address".as_ref(), swig_key, bump]
}

/// Creates a signer seeds array for a Swig wallet address account.
pub fn swig_wallet_address_signer<'a>(swig_key: &'a [u8], bump: &'a [u8; 1]) -> [Seed<'a>; 3] {
    [
        b"swig-wallet-address".as_ref().into(),
        swig_key.into(),
        bump.as_ref().into(),
    ]
}

/// Generates the seeds for a sub-account.
#[inline(always)]
pub fn sub_account_seeds<'a>(swig_id: &'a [u8], role_id: &'a [u8]) -> [&'a [u8]; 3] {
    [b"sub-account".as_ref(), swig_id, role_id]
}

/// Generates the seeds for a sub-account with bump seed.
#[inline(always)]
pub fn sub_account_seeds_with_bump<'a>(
    swig_id: &'a [u8],
    role_id: &'a [u8],
    bump: &'a [u8],
) -> [&'a [u8]; 4] {
    [b"sub-account".as_ref(), swig_id, role_id, bump]
}

/// Creates a signer seeds array for a sub-account.
pub fn sub_account_signer<'a>(
    swig_id: &'a [u8],
    role_id: &'a [u8],
    bump: &'a [u8; 1],
) -> [Seed<'a>; 4] {
    [
        b"sub-account".as_ref().into(),
        swig_id.into(),
        role_id.into(),
        bump.as_ref().into(),
    ]
}

/// Generates seeds for V2 state bound to the parent config public key.
/// The address-specific namespace excludes legacy ID-derived state.
///
/// `id_le` is the little-endian `subacc_id`. It is typed as a fixed 4-byte
/// array so a wrong-length seed is a compile error rather than a silently
/// different PDA.
#[inline(always)]
pub fn sub_account_v2_state_seeds<'a>(swig_address: &'a [u8], id_le: &'a [u8; 4]) -> [&'a [u8]; 3] {
    [
        b"sub-account-v2-state-address".as_ref(),
        swig_address,
        id_le,
    ]
}

/// Generates the seeds for a V2 sub-account state account with bump seed.
#[inline(always)]
pub fn sub_account_v2_state_seeds_with_bump<'a>(
    swig_address: &'a [u8],
    id_le: &'a [u8; 4],
    bump: &'a [u8; 1],
) -> [&'a [u8]; 4] {
    [
        b"sub-account-v2-state-address".as_ref(),
        swig_address,
        id_le,
        bump,
    ]
}

/// Creates a signer seeds array for a V2 sub-account state account.
pub fn sub_account_v2_state_signer<'a>(
    swig_address: &'a [u8],
    id_le: &'a [u8; 4],
    bump: &'a [u8; 1],
) -> [Seed<'a>; 4] {
    [
        b"sub-account-v2-state-address".as_ref().into(),
        swig_address.into(),
        id_le.as_ref().into(),
        bump.as_ref().into(),
    ]
}

/// Generates seeds for a V2 asset account bound to the parent config public key.
///
/// `id_le` is the little-endian `subacc_id`, typed as a fixed 4-byte array for
/// the same reason as [`sub_account_v2_state_seeds`].
#[inline(always)]
pub fn sub_account_v2_asset_seeds<'a>(swig_address: &'a [u8], id_le: &'a [u8; 4]) -> [&'a [u8]; 3] {
    [b"sub-account-v2-address".as_ref(), swig_address, id_le]
}

/// Generates the seeds for a V2 sub-account asset account with bump seed.
#[inline(always)]
pub fn sub_account_v2_asset_seeds_with_bump<'a>(
    swig_address: &'a [u8],
    id_le: &'a [u8; 4],
    bump: &'a [u8; 1],
) -> [&'a [u8]; 4] {
    [
        b"sub-account-v2-address".as_ref(),
        swig_address,
        id_le,
        bump,
    ]
}

/// Creates a signer seeds array for a V2 sub-account asset account.
pub fn sub_account_v2_asset_signer<'a>(
    swig_address: &'a [u8],
    id_le: &'a [u8; 4],
    bump: &'a [u8; 1],
) -> [Seed<'a>; 4] {
    [
        b"sub-account-v2-address".as_ref().into(),
        swig_address.into(),
        id_le.as_ref().into(),
        bump.as_ref().into(),
    ]
}

/// Builder for constructing and modifying Swig accounts.
pub struct SwigBuilder<'a> {
    /// Buffer for role data
    pub role_buffer: &'a mut [u8],
    /// Reference to the Swig account being built
    pub swig: &'a mut Swig,
}

impl<'a> SwigBuilder<'a> {
    /// Creates a new SwigBuilder from account buffer and Swig data.
    pub fn create(account_buffer: &'a mut [u8], swig: Swig) -> Result<Self, ProgramError> {
        let (swig_bytes, roles_bytes) = account_buffer.split_at_mut(Swig::LEN);
        let bytes = swig.into_bytes()?;
        swig_bytes[0..].copy_from_slice(bytes);
        let builder = Self {
            role_buffer: roles_bytes,
            swig: unsafe { Swig::load_mut_unchecked(swig_bytes)? },
        };
        Ok(builder)
    }

    /// Creates a new SwigBuilder from raw account bytes.
    pub fn new_from_bytes(account_buffer: &'a mut [u8]) -> Result<Self, ProgramError> {
        let (swig_bytes, roles_bytes) = account_buffer.split_at_mut(Swig::LEN);
        let swig = unsafe { Swig::load_mut_unchecked(swig_bytes)? };
        let builder = Self {
            role_buffer: roles_bytes,
            swig,
        };
        Ok(builder)
    }

    /// Removes a role from the Swig account.
    ///
    /// Returns a tuple of (new_data_end, old_data_len) on success.
    pub fn remove_role(&mut self, id: u32) -> Result<(usize, usize), ProgramError> {
        // Find the role to remove
        let mut cursor = 0;
        let mut found_offset = None;
        let role_buffer_len = self.role_buffer.len();

        // First pass: scan all roles and collect their positions and boundaries
        for _i in 0..self.swig.roles {
            if cursor >= role_buffer_len {
                break; // Safety check to prevent out-of-bounds access
            }

            if cursor + Position::LEN > role_buffer_len {
                return Err(ProgramError::InvalidAccountData); // Not enough data
                                                              // for a position
            }

            let position = unsafe {
                Position::load_unchecked(&self.role_buffer[cursor..cursor + Position::LEN])?
            };

            // Record position info for all roles
            let role_id = position.id();
            let boundary = position.boundary() as usize;

            // Check for invalid boundary
            if boundary > role_buffer_len {
                return Err(ProgramError::InvalidAccountData);
            }

            // Check if this is the role we want to remove
            if role_id == id {
                found_offset = Some((cursor, boundary));
            }

            cursor = boundary;
        }

        // If role found, remove it and adjust other roles
        if let Some((offset, boundary)) = found_offset {
            // Calculate the size of data to be removed
            let removal_size = boundary - offset;

            // Shift all data after the removed role to fill the gap
            let remaining_len = role_buffer_len - boundary;
            if remaining_len > 0 {
                self.role_buffer
                    .copy_within(boundary..boundary + remaining_len, offset);
            }

            // Update the boundaries of remaining roles
            cursor = offset;
            let new_end = offset + remaining_len;

            while cursor < new_end {
                if cursor + Position::LEN > role_buffer_len {
                    break; // Safety check
                }

                let position = unsafe {
                    Position::load_mut_unchecked(
                        &mut self.role_buffer[cursor..cursor + Position::LEN],
                    )?
                };

                // Calculate and write the new boundary (subtract the removal size)
                if position.boundary as usize > removal_size {
                    position.boundary -= removal_size as u32;
                    cursor = position.boundary as usize;
                } else {
                    // Invalid boundary, break to avoid infinite loop
                    break;
                }
            }
            // Zero out the now-unused data at the end
            let new_data_end = role_buffer_len - removal_size;
            if new_data_end < role_buffer_len {
                self.role_buffer[new_data_end..].fill(0);
            }
            let old_data_len = self.role_buffer.len() - new_data_end;
            // Update the role count in the Swig struct
            self.swig.roles -= 1;
            return Ok((new_data_end, old_data_len));
        }

        Err(SwigStateError::RoleNotFound.into())
    }

    /// Calculates the actual number of actions in the provided actions data.
    ///
    /// This function iterates through the actions data and counts the number of
    /// valid actions by parsing action headers and their boundaries.
    ///
    /// # Arguments
    /// * `actions_data` - Raw bytes containing action data
    ///
    /// # Returns
    /// * `Result<u8, ProgramError>` - The number of actions found, or error if
    ///   invalid data
    fn calculate_num_actions(actions_data: &[u8]) -> Result<u8, ProgramError> {
        let mut cursor = 0;
        let mut count = 0u8;

        while cursor < actions_data.len() {
            if cursor + Action::LEN > actions_data.len() {
                return Err(ProgramError::InvalidInstructionData);
            }

            let action_header =
                unsafe { Action::load_unchecked(&actions_data[cursor..cursor + Action::LEN])? };
            cursor += Action::LEN;

            let action_len = action_header.length() as usize;
            if cursor + action_len > actions_data.len() {
                return Err(SwigStateError::InvalidAuthorityMustHaveAtLeastOneAction.into());
            }

            let action_data = &actions_data[cursor..cursor + action_len];
            if !ActionLoader::validate_layout(action_header.permission()?, action_data)? {
                return Err(ProgramError::InvalidInstructionData);
            }

            cursor += action_len;
            count = count
                .checked_add(1)
                .ok_or(ProgramError::InvalidInstructionData)?;
        }

        if count == 0 {
            return Err(SwigStateError::InvalidAuthorityMustHaveAtLeastOneAction.into());
        }

        Ok(count)
    }

    /// Adds a new role to the Swig account.
    ///
    /// # Arguments
    /// * `authority_type` - The type of authority for this role
    /// * `authority_data` - Raw bytes containing the authority data
    /// * `actions_data` - Raw bytes containing the actions data
    ///
    /// # Returns
    /// * `Result<(), ProgramError>` - Success or error status
    pub fn add_role(
        &mut self,
        authority_type: AuthorityType,
        authority_data: &[u8],
        actions_data: &'a [u8],
    ) -> Result<(), ProgramError> {
        // Calculate the actual number of actions from the actions data
        let num_actions = Self::calculate_num_actions(actions_data)?;

        // check number of roles and iterate to last boundary
        let mut cursor = 0;
        // iterate and transmute each position to get boundary if not the last then jump
        // to next boundary
        for _i in 0..self.swig.roles {
            let position = unsafe {
                Position::load_unchecked(&self.role_buffer[cursor..cursor + Position::LEN]).unwrap()
            };
            cursor = position.boundary() as usize;
        }
        let auth_offset = cursor + Position::LEN;
        let authority_length = match authority_type {
            AuthorityType::Ed25519 => {
                ED25519Authority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + ED25519Authority::LEN],
                )?;
                ED25519Authority::LEN
            },
            AuthorityType::Ed25519Session => {
                Ed25519SessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + Ed25519SessionAuthority::LEN],
                )?;
                Ed25519SessionAuthority::LEN
            },
            AuthorityType::Secp256k1 => {
                Secp256k1Authority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + Secp256k1Authority::LEN],
                )?;
                Secp256k1Authority::LEN
            },
            AuthorityType::Secp256k1Session => {
                Secp256k1SessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer
                        [auth_offset..auth_offset + Secp256k1SessionAuthority::LEN],
                )?;
                Secp256k1SessionAuthority::LEN
            },
            AuthorityType::Secp256r1 => {
                Secp256r1Authority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + Secp256r1Authority::LEN],
                )?;
                Secp256r1Authority::LEN
            },
            AuthorityType::Secp256r1Session => {
                Secp256r1SessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer
                        [auth_offset..auth_offset + Secp256r1SessionAuthority::LEN],
                )?;
                Secp256r1SessionAuthority::LEN
            },
            AuthorityType::ProgramExec => {
                ProgramExecAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + ProgramExecAuthority::LEN],
                )?;
                ProgramExecAuthority::LEN
            },
            AuthorityType::ProgramExecSession => {
                ProgramExecSessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer
                        [auth_offset..auth_offset + ProgramExecSessionAuthority::LEN],
                )?;
                ProgramExecSessionAuthority::LEN
            },
            AuthorityType::Falcon512 => {
                Falcon512Authority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + Falcon512Authority::LEN],
                )?;
                Falcon512Authority::LEN
            },
            AuthorityType::Falcon512Session => {
                Falcon512SessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer
                        [auth_offset..auth_offset + Falcon512SessionAuthority::LEN],
                )?;
                Falcon512SessionAuthority::LEN
            },
            AuthorityType::Winternitz => {
                WinternitzAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + WinternitzAuthority::LEN],
                )?;
                WinternitzAuthority::LEN
            },
            AuthorityType::WinternitzSession => {
                WinternitzSessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer
                        [auth_offset..auth_offset + WinternitzSessionAuthority::LEN],
                )?;
                WinternitzSessionAuthority::LEN
            },
            AuthorityType::Xmss => {
                XmssAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + XmssAuthority::LEN],
                )?;
                XmssAuthority::LEN
            },
            AuthorityType::XmssSession => {
                XmssSessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + XmssSessionAuthority::LEN],
                )?;
                XmssSessionAuthority::LEN
            },
            AuthorityType::MlDsa44 => {
                MlDsa44Authority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + MlDsa44Authority::LEN],
                )?;
                MlDsa44Authority::LEN
            },
            AuthorityType::MlDsa44Session => {
                MlDsa44SessionAuthority::set_into_bytes(
                    authority_data,
                    &mut self.role_buffer[auth_offset..auth_offset + MlDsa44SessionAuthority::LEN],
                )?;
                MlDsa44SessionAuthority::LEN
            },
            _ => return Err(SwigStateError::InvalidAuthorityData.into()),
        };
        if matches!(
            authority_type,
            AuthorityType::Secp256k1
                | AuthorityType::Secp256k1Session
                | AuthorityType::Secp256r1
                | AuthorityType::Secp256r1Session
        ) {
            let identity = crate::authority::counter::SecpCounter {
                authority_type,
                public_key: self.role_buffer[auth_offset..auth_offset + 33]
                    .try_into()
                    .unwrap(),
                counter: 0,
            };
            let counter = crate::authority::counter::inherited_counter(
                &self.role_buffer[..cursor],
                &identity,
            )?;
            self.role_buffer[auth_offset + 36..auth_offset + 40]
                .copy_from_slice(&counter.to_le_bytes());
        }
        let size = authority_length + actions_data.len();
        let boundary = cursor + Position::LEN + size;
        // add role to the end of the buffer

        let position = unsafe {
            Position::load_mut_unchecked(&mut self.role_buffer[cursor..cursor + Position::LEN])?
        };
        position.authority_type = authority_type as u16;
        position.authority_length = authority_length as u16;
        position.num_actions = num_actions as u16;
        position.boundary = boundary as u32;
        position.id = self.swig.role_counter;
        cursor += Position::LEN;
        cursor += authority_length;
        let mut action_cursor = 0;
        let actions_start_cursor_pos = cursor;
        for _i in 0..num_actions {
            let header = &actions_data[action_cursor..action_cursor + Action::LEN];
            let action_header = unsafe { Action::load_unchecked(header)? };
            action_cursor += Action::LEN;
            let action_slice =
                &actions_data[action_cursor..action_cursor + action_header.length() as usize];
            action_cursor += action_header.length() as usize;

            if ActionLoader::validate_layout(action_header.permission()?, action_slice)? {
                self.role_buffer[cursor..cursor + Action::LEN].copy_from_slice(header);
                // Position where next action starts within actions buffer
                let current_action_pos_in_actions = cursor - actions_start_cursor_pos;
                let next_action_pos_in_actions =
                    current_action_pos_in_actions + Action::LEN + action_header.length() as usize;
                // Change boundary to the new boundary position which is
                // next_action_pos_in_actions
                self.role_buffer[cursor + 4..cursor + 8]
                    .copy_from_slice(&(next_action_pos_in_actions as u32).to_le_bytes());
                cursor += Action::LEN;
                self.role_buffer[cursor..cursor + action_header.length() as usize]
                    .copy_from_slice(action_slice);
                cursor += action_header.length() as usize;
            } else {
                return Err(ProgramError::InvalidAccountData);
            }
        }
        self.swig.roles += 1;
        self.swig.role_counter += 1;
        Ok(())
    }
}

/// Main Swig account structure.
#[repr(C, align(8))]
#[derive(Debug, PartialEq, NoPadding)]
pub struct Swig {
    /// Account type discriminator
    pub discriminator: u8,
    /// PDA bump seed
    pub bump: u8,
    /// Config seed: the caller's ID for legacy wallets, or the reservation
    /// commitment for reserved wallets. This is not the config PDA; derive
    /// that address with the prefix and bump from [`config_seeds`].
    pub id: [u8; 32],
    /// Number of roles in this account
    pub roles: u16,
    /// Counter for generating unique role IDs
    pub role_counter: u32,
    /// Wallet address bump seed
    pub wallet_bump: u8,
    pub _padding: [u8; 3],
    /// Counter for generating unique V2 sub-account IDs.
    ///
    /// Occupies former padding, so the header stays 48 bytes and existing
    /// accounts (whose padding is zeroed) read a counter of 0 with no migration.
    pub sub_account_counter: u32,
}

/// Immutable split view of a Swig account buffer.
pub struct SwigParts<'a> {
    pub state: &'a Swig,
    pub roles: &'a [u8],
    pub tail: &'a [u8],
}

/// Mutable split view of a Swig account buffer.
pub struct SwigPartsMut<'a> {
    pub state: &'a mut Swig,
    pub roles: &'a mut [u8],
    pub tail: &'a mut [u8],
}

impl Swig {
    /// Creates a new Swig account.
    pub fn new(id: [u8; 32], bump: u8, wallet_bump: u8) -> Self {
        Self {
            discriminator: Discriminator::SwigConfigAccount as u8,
            id,
            bump,
            roles: 0,
            role_counter: 0,
            wallet_bump,
            _padding: [0; 3],
            sub_account_counter: 0,
        }
    }

    /// Returns the absolute end offset of the roles region in the full account buffer.
    ///
    /// Layout:
    /// `[Swig::LEN header][roles bytes][optional tail bytes]`
    pub fn roles_end_offset(account_data: &[u8]) -> Result<usize, ProgramError> {
        if account_data.len() < Swig::LEN {
            return Err(ProgramError::InvalidAccountData);
        }

        let state = unsafe { Swig::load_unchecked(&account_data[..Swig::LEN])? };
        let roles_and_tail = &account_data[Swig::LEN..];
        let mut cursor = 0usize;

        for _ in 0..state.roles {
            if cursor + Position::LEN > roles_and_tail.len() {
                return Err(ProgramError::InvalidAccountData);
            }

            let position = unsafe {
                Position::load_unchecked(&roles_and_tail[cursor..cursor + Position::LEN])?
            };
            let boundary = position.boundary() as usize;
            if boundary < cursor + Position::LEN || boundary > roles_and_tail.len() {
                return Err(ProgramError::InvalidAccountData);
            }
            cursor = boundary;
        }

        Ok(Swig::LEN + cursor)
    }

    /// Splits a full account buffer into `[roles, tail]` slices.
    pub fn split_roles_and_tail<'a>(
        account_data: &'a [u8],
    ) -> Result<(&'a [u8], &'a [u8]), ProgramError> {
        let parts = Self::split_parts(account_data)?;
        Ok((parts.roles, parts.tail))
    }

    /// Mutable variant of [`Self::split_roles_and_tail`].
    pub fn split_roles_and_tail_mut<'a>(
        account_data: &'a mut [u8],
    ) -> Result<(&'a mut [u8], &'a mut [u8]), ProgramError> {
        let parts = Self::split_parts_mut(account_data)?;
        Ok((parts.roles, parts.tail))
    }

    /// Splits a full account buffer into typed header state + roles + tail.
    pub fn split_parts<'a>(account_data: &'a [u8]) -> Result<SwigParts<'a>, ProgramError> {
        let roles_end = Self::roles_end_offset(account_data)?;
        let state = unsafe { Swig::load_unchecked(&account_data[..Swig::LEN])? };
        let roles = &account_data[Swig::LEN..roles_end];
        let tail = &account_data[roles_end..];
        Ok(SwigParts { state, roles, tail })
    }

    /// Mutable variant of [`Self::split_parts`].
    pub fn split_parts_mut<'a>(
        account_data: &'a mut [u8],
    ) -> Result<SwigPartsMut<'a>, ProgramError> {
        let roles_end = Self::roles_end_offset(account_data)?;
        let roles_len = roles_end - Swig::LEN;
        let (swig_header, roles_and_tail) = account_data.split_at_mut(Swig::LEN);
        let (roles, tail) = roles_and_tail.split_at_mut(roles_len);
        let state = unsafe { Swig::load_mut_unchecked(swig_header)? };
        Ok(SwigPartsMut { state, roles, tail })
    }

    /// Gets a mutable reference to a role by ID.
    pub fn get_mut_role(id: u32, roles: &mut [u8]) -> Result<Option<RoleMut<'_>>, ProgramError> {
        let Some(offset) = Self::find_role_offset(id, roles)? else {
            return Ok(None);
        };
        Self::get_mut_role_at(offset, roles).map(Some)
    }

    /// Finds a role by ID, validating each position before following its boundary.
    pub(crate) fn find_role_offset(id: u32, roles: &[u8]) -> Result<Option<usize>, ProgramError> {
        let mut offset = 0;
        while offset < roles.len() {
            let pos_end = offset
                .checked_add(Position::LEN)
                .ok_or(ProgramError::InvalidAccountData)?;
            let bytes = roles
                .get(offset..pos_end)
                .ok_or(ProgramError::InvalidAccountData)?;
            // Position contains only integer fields; do not form a reference at an untrusted boundary.
            let position = unsafe { (bytes.as_ptr() as *const Position).read_unaligned() };
            let boundary = position.boundary() as usize;
            if boundary < pos_end || boundary > roles.len() {
                return Err(ProgramError::InvalidAccountData);
            }
            if position.id() == id {
                return Ok(Some(offset));
            }
            offset = boundary;
        }
        Ok(None)
    }

    /// Loads a role at a validated position offset without walking preceding roles again.
    #[inline(always)]
    pub fn get_mut_role_at(offset: usize, roles: &mut [u8]) -> Result<RoleMut<'_>, ProgramError> {
        if (roles.as_ptr() as usize).wrapping_add(offset) & (core::mem::align_of::<Position>() - 1)
            != 0
        {
            return Err(ProgramError::InvalidAccountData);
        }
        let bytes = roles
            .get_mut(offset..)
            .ok_or(ProgramError::InvalidAccountData)?;
        if bytes.len() < Position::LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        let (position, remaning) = bytes.split_at_mut(Position::LEN);
        let position = unsafe { Position::load_unchecked(position)? };
        let authority_length = position.authority_length() as usize;
        let boundary = position.boundary() as usize;
        let authority_type = position.authority_type()?;
        if boundary < offset + Position::LEN + authority_length
            || boundary - offset - Position::LEN > remaning.len()
            || authority_length != crate::authority::authority_type_to_length(&authority_type)?
        {
            return Err(ProgramError::InvalidAccountData);
        }
        let (authority, actions) = remaning.split_at_mut(authority_length);

        let auth: &mut dyn AuthorityInfo = match position.authority_type()? {
            AuthorityType::Ed25519 => unsafe { ED25519Authority::load_mut_unchecked(authority)? },
            AuthorityType::Ed25519Session => unsafe {
                Ed25519SessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::Secp256k1 => unsafe {
                Secp256k1Authority::load_mut_unchecked(authority)?
            },
            AuthorityType::Secp256k1Session => unsafe {
                Secp256k1SessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::Secp256r1 => unsafe {
                Secp256r1Authority::load_mut_unchecked(authority)?
            },
            AuthorityType::Secp256r1Session => unsafe {
                Secp256r1SessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::ProgramExec => unsafe {
                ProgramExecAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::ProgramExecSession => unsafe {
                ProgramExecSessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::Falcon512 => unsafe {
                Falcon512Authority::load_mut_unchecked(authority)?
            },
            AuthorityType::Falcon512Session => unsafe {
                Falcon512SessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::Winternitz => unsafe {
                WinternitzAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::WinternitzSession => unsafe {
                WinternitzSessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::Xmss => unsafe { XmssAuthority::load_mut_unchecked(authority)? },
            AuthorityType::XmssSession => unsafe {
                XmssSessionAuthority::load_mut_unchecked(authority)?
            },
            AuthorityType::MlDsa44 => unsafe { MlDsa44Authority::load_mut_unchecked(authority)? },
            AuthorityType::MlDsa44Session => unsafe {
                MlDsa44SessionAuthority::load_mut_unchecked(authority)?
            },
            _ => return Err(ProgramError::InvalidAccountData),
        };

        let action_data_end =
            position.boundary() as usize - (offset + Position::LEN + authority_length);
        let (actions, _rest) = unsafe { actions.split_at_mut_unchecked(action_data_end) };
        let role = RoleMut {
            position,
            authority: auth,
            num_actions: position.num_actions() as u8,
            actions,
        };
        Ok(role)
    }
}

impl Transmutable for Swig {
    const LEN: usize = core::mem::size_of::<Self>();
}

impl TransmutableMut for Swig {}

impl IntoBytes for Swig {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        let bytes =
            unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) };
        Ok(bytes)
    }
}

/// Wrapper structure for a Swig account with its roles.
pub struct SwigWithRoles<'a> {
    /// Reference to the Swig account state
    pub state: &'a Swig,
    /// Raw bytes containing role data
    roles: &'a [u8],
}

impl<'a> SwigWithRoles<'a> {
    /// Creates a new SwigWithRoles from raw bytes.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.len() < Swig::LEN {
            return Err(ProgramError::InvalidAccountData);
        }

        let roles_end = Swig::roles_end_offset(bytes)?;
        let state = unsafe { Swig::load_unchecked(&bytes[..Swig::LEN])? };
        let roles = &bytes[Swig::LEN..roles_end];

        Ok(SwigWithRoles { state, roles })
    }

    /// Looks up a role ID by authority data.
    pub fn lookup_role_id(&'a self, authority_data: &'a [u8]) -> Result<Option<u32>, ProgramError> {
        self.lookup_role_id_with_type(authority_data, None)
    }

    /// Finds the first matching role in the requested authority family.
    pub fn lookup_role_id_with_type(
        &self,
        authority_data: &[u8],
        requested: Option<AuthorityType>,
    ) -> Result<Option<u32>, ProgramError> {
        let mut cursor = 0;

        for _i in 0..self.state.roles {
            let offset = cursor + Position::LEN;
            let position =
                unsafe { Position::load_unchecked(self.roles.get_unchecked(cursor..offset))? };
            let auth_type = position.authority_type()?;
            let auth_len = position.authority_length() as usize;

            // Load the authority based on its type
            let authority: &dyn AuthorityInfo = match auth_type {
                AuthorityType::Ed25519 => unsafe {
                    ED25519Authority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Ed25519Session => unsafe {
                    Ed25519SessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Secp256k1 => unsafe {
                    Secp256k1Authority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Secp256k1Session => unsafe {
                    Secp256k1SessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Secp256r1 => unsafe {
                    Secp256r1Authority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Secp256r1Session => unsafe {
                    Secp256r1SessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::ProgramExec => unsafe {
                    ProgramExecAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::ProgramExecSession => unsafe {
                    ProgramExecSessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Falcon512 => unsafe {
                    Falcon512Authority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Falcon512Session => unsafe {
                    Falcon512SessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Winternitz => unsafe {
                    WinternitzAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::WinternitzSession => unsafe {
                    WinternitzSessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::Xmss => unsafe {
                    XmssAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::XmssSession => unsafe {
                    XmssSessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::MlDsa44 => unsafe {
                    MlDsa44Authority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                AuthorityType::MlDsa44Session => unsafe {
                    MlDsa44SessionAuthority::load_unchecked(
                        self.roles.get_unchecked(offset..offset + auth_len),
                    )?
                },
                _ => return Err(ProgramError::InvalidAccountData),
            };

            // Check if this authority matches the provided data
            // The match_data method requires data of the correct length
            if requested.map_or(true, |kind| kind == auth_type)
                && authority_data.len() >= 32
                && authority.match_data(authority_data)
            {
                return Ok(Some(position.id()));
            }

            // Move cursor to the next role boundary
            cursor = position.boundary() as usize;
        }

        // No matching role found
        Ok(None)
    }

    /// Gets a reference to a role by ID.
    pub fn get_role(&'a self, id: u32) -> Result<Option<Role<'a>>, ProgramError> {
        let mut cursor = 0;
        for _i in 0..self.state.roles {
            let offset = cursor + Position::LEN;
            let position =
                unsafe { Position::load_unchecked(self.roles.get_unchecked(cursor..offset))? };
            if position.id() == id {
                let authority: &dyn AuthorityInfo =
                    match position.authority_type()? {
                        AuthorityType::Ed25519 => unsafe {
                            ED25519Authority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Ed25519Session => unsafe {
                            Ed25519SessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Secp256k1 => unsafe {
                            Secp256k1Authority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Secp256k1Session => unsafe {
                            Secp256k1SessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Secp256r1 => unsafe {
                            Secp256r1Authority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Secp256r1Session => unsafe {
                            Secp256r1SessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::ProgramExec => unsafe {
                            ProgramExecAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::ProgramExecSession => unsafe {
                            ProgramExecSessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Falcon512 => unsafe {
                            Falcon512Authority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Falcon512Session => unsafe {
                            Falcon512SessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Winternitz => unsafe {
                            WinternitzAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::WinternitzSession => unsafe {
                            WinternitzSessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::Xmss => unsafe {
                            XmssAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::XmssSession => unsafe {
                            XmssSessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::MlDsa44 => unsafe {
                            MlDsa44Authority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        AuthorityType::MlDsa44Session => unsafe {
                            MlDsa44SessionAuthority::load_unchecked(self.roles.get_unchecked(
                                offset..offset + position.authority_length() as usize,
                            ))?
                        },
                        _ => return Err(ProgramError::InvalidAccountData),
                    };

                return Ok(Some(Role {
                    position,
                    authority,
                    actions: unsafe {
                        self.roles.get_unchecked(
                            offset + position.authority_length() as usize
                                ..position.boundary() as usize,
                        )
                    },
                }));
            }
            cursor = position.boundary() as usize;
        }
        Ok(None)
    }

    /// Finds a program scope by target account.
    pub fn find_program_scope_by_target(
        &self,
        target_account: &[u8],
    ) -> Option<(u8, ProgramScope)> {
        for role_id in 0..self.state.role_counter {
            if let Ok(Some(role)) = self.get_role(role_id) {
                let mut cursor = 0;
                while cursor < role.actions.len() {
                    if cursor + Action::LEN > role.actions.len() {
                        break;
                    }

                    // Load the action header
                    if let Ok(action_header) = unsafe {
                        Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN])
                    } {
                        cursor += Action::LEN;

                        // Check if we have enough data for the action content
                        let action_len = action_header.length() as usize;
                        if cursor + action_len > role.actions.len() {
                            break;
                        }

                        // Try to load as ProgramScope
                        if action_header.permission().ok() == Some(ProgramScope::TYPE) {
                            let action_data = &role.actions[cursor..cursor + action_len];
                            if action_data.len() == core::mem::size_of::<ProgramScope>() {
                                // SAFETY: We've verified the length matches exactly
                                let program_scope = unsafe {
                                    core::mem::transmute_copy::<
                                        [u8; core::mem::size_of::<ProgramScope>()],
                                        ProgramScope,
                                    >(
                                        action_data.try_into().unwrap()
                                    )
                                };

                                if program_scope.target_account == target_account {
                                    return Some((role_id as u8, program_scope));
                                }
                            }
                        }

                        cursor += action_len;
                    } else {
                        break;
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        action::{all::All, manage_authority::ManageAuthority, sol_limit::SolLimit, Actionable},
        authority::ed25519::ED25519Authority,
        tail::{rent_claimer, SavedTail},
        Transmutable,
    };

    #[repr(C, align(8))]
    struct AlignedBuffer<const N: usize>([u8; N]);

    impl<const N: usize> AlignedBuffer<N> {
        fn new() -> Self {
            Self([0u8; N])
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    fn calculate_buffer_size(num_roles: usize, action_bytes_per_role: usize) -> usize {
        Swig::LEN
            + (num_roles * (Position::LEN + ED25519Authority::LEN + action_bytes_per_role))
            + 64
    }

    fn setup_precise_test_buffer(
        num_roles: usize,
        action_bytes_per_role: usize,
    ) -> (Vec<u8>, [u8; 32], u8) {
        let buffer_size = calculate_buffer_size(num_roles, action_bytes_per_role);
        let mut account_buffer = vec![0u8; buffer_size + 8];
        let offset = account_buffer.as_ptr().align_offset(8);
        if offset != 0 {
            account_buffer.drain(..offset);
        }
        account_buffer.truncate(buffer_size);
        let id = [1; 32];
        let bump = 255;
        (account_buffer, id, bump)
    }

    fn setup_test_buffer() -> (AlignedBuffer<{ Swig::LEN + 256 }>, [u8; 32], u8) {
        let account_buffer = AlignedBuffer::new();
        let id = [1; 32];
        let bump = 255;
        (account_buffer, id, bump)
    }

    fn setup_large_test_buffer() -> (AlignedBuffer<{ Swig::LEN + 512 }>, [u8; 32], u8) {
        let account_buffer = AlignedBuffer::new();
        let id = [1; 32];
        let bump = 255;
        (account_buffer, id, bump)
    }

    #[test]
    fn test_swig_creation() {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let (mut _account_buffer_2, id, bump_2) = setup_test_buffer();
        let swig = Swig::new(id, bump, bump_2);

        // Test all fields of the Swig struct
        assert_eq!(swig.discriminator, 1);
        assert_eq!(swig.id, id);
        assert_eq!(swig.bump, bump);
        assert_eq!(swig.wallet_bump, bump_2);
        assert_eq!(swig.roles, 0);
        assert_eq!(swig.role_counter, 0);
        // assert_eq!(swig.reserved_lamports, 0);

        // Test builder creation and verify buffer state
        let buffer_slice = account_buffer.as_mut_slice();
        let buffer_len = buffer_slice.len();
        let builder = SwigBuilder::create(buffer_slice, swig).unwrap();
        assert_eq!(builder.swig.id, id);
        assert_eq!(builder.swig.bump, bump);
        assert_eq!(builder.swig.roles, 0);
        assert_eq!(builder.swig.role_counter, 0);
        assert_eq!(builder.role_buffer.len(), buffer_len - Swig::LEN);
    }

    #[test]
    fn test_swig_account_seeds() {
        let id = [1; 32];
        let bump = [255];

        // Test basic seeds
        let seeds = swig_account_seeds(&id);
        assert_eq!(seeds.len(), 2);
        assert_eq!(seeds[0], b"swig");
        assert_eq!(seeds[1], &id);

        // Test seeds with bump
        let seeds_with_bump = swig_account_seeds_with_bump(&id, &bump);
        assert_eq!(seeds_with_bump.len(), 3);
        assert_eq!(seeds_with_bump[0], b"swig");
        assert_eq!(seeds_with_bump[1], &id);
        assert_eq!(seeds_with_bump[2], &bump);

        // Test signer seeds
        let signer_seeds = swig_account_signer(&id, &[255]);
        assert_eq!(signer_seeds.len(), 3);
        assert_eq!(signer_seeds[0].as_ref(), b"swig");
        assert_eq!(signer_seeds[1].as_ref(), &id);
        assert_eq!(signer_seeds[2].as_ref(), &[255]);
    }

    #[test]
    fn test_add_single_role() {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        let action_data = All {}.into_bytes().unwrap();
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        // Test role addition
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();

        // Verify Swig state after role addition
        assert_eq!(builder.swig.roles, 1);
        assert_eq!(builder.swig.role_counter, 1);

        // Verify role can be found and has correct data
        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();
        let role = swig_with_roles.get_role(0).unwrap().unwrap();

        // Verify authority type
        assert_eq!(
            role.position.authority_type().unwrap(),
            AuthorityType::Ed25519
        );

        // Verify role ID
        assert_eq!(role.position.id(), 0);

        // Verify we have actions data
        assert!(!role.actions.is_empty());
    }

    #[test]
    fn test_role_lookup() {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        let action_data = All {}.into_bytes().unwrap();
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();

        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();

        // Test successful role lookup
        let role = swig_with_roles.get_role(0).unwrap();
        assert!(role.is_some());
        let role = role.unwrap();
        assert_eq!(role.position.id(), 0);
        assert_eq!(
            role.position.authority_type().unwrap(),
            AuthorityType::Ed25519
        );
        assert_eq!(role.position.num_actions(), 1);

        // Test non-existent role lookup
        let role = swig_with_roles.get_role(999).unwrap();
        assert!(role.is_none());

        // Test boundary role lookup
        let role = swig_with_roles.get_role(u32::MAX).unwrap();
        assert!(role.is_none());
    }

    #[test]
    fn test_multiple_roles() {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        let authority1 = ED25519Authority {
            public_key: [2; 32],
        };

        let authority2 = ED25519Authority {
            public_key: [3; 32],
        };

        let action_data = All {}.into_bytes().unwrap();
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        // Add and verify first role
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();
        assert_eq!(builder.swig.roles, 1);
        assert_eq!(builder.swig.role_counter, 1);

        // Add and verify second role
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority2.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();
        assert_eq!(builder.swig.roles, 2);
        assert_eq!(builder.swig.role_counter, 2);

        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();

        // Verify roles have correct IDs and types
        let role1 = swig_with_roles.get_role(0).unwrap().unwrap();
        assert_eq!(role1.position.id(), 0);
        assert_eq!(
            role1.position.authority_type().unwrap(),
            AuthorityType::Ed25519
        );

        let role2 = swig_with_roles.get_role(1).unwrap().unwrap();
        assert_eq!(role2.position.id(), 1);
        assert_eq!(
            role2.position.authority_type().unwrap(),
            AuthorityType::Ed25519
        );
    }

    #[test]
    fn test_get_mut_role() -> Result<(), ProgramError> {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        let sol_limit = SolLimit { amount: 1000 };
        let action_data = sol_limit.into_bytes().unwrap();
        let action = Action::new(
            SolLimit::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        // Add a role
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();

        // Get a reference to the roles buffer for later modification
        let buffer_slice = account_buffer.as_mut_slice();
        let roles_buffer = &mut buffer_slice[Swig::LEN..];

        // Get mutable role and modify SolLimit
        let role_id = 0;
        if let Some(role) = Swig::get_mut_role(role_id, roles_buffer)? {
            // Navigate to the SolLimit action
            let mut cursor = 0;
            let action_data = role.actions;

            for _ in 0..role.num_actions {
                let action_header =
                    unsafe { Action::load_unchecked(&action_data[cursor..cursor + Action::LEN])? };
                cursor += Action::LEN;

                if action_header.permission()? == SolLimit::TYPE {
                    // Use a new mutable slice to modify the action data
                    let end_cursor = cursor + action_header.length() as usize;
                    let sol_limit = unsafe {
                        SolLimit::load_mut_unchecked(&mut action_data[cursor..end_cursor])?
                    };

                    // Modify the SolLimit amount
                    sol_limit.amount -= 300;
                    break;
                }

                cursor += action_header.length() as usize;
            }
        }

        // Verify the change persisted
        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();
        let role = swig_with_roles.get_role(0)?.unwrap();

        // Navigate the actions data to find the SolLimit action
        let mut cursor = 0;
        let mut found_action = false;

        for _ in 0..role.position.num_actions() {
            let action_header =
                unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN])? };
            cursor += Action::LEN;

            if action_header.permission()? == SolLimit::TYPE {
                // Found the SolLimit action
                let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
                let sol_limit = unsafe { SolLimit::load_unchecked(action_data)? };

                // Verify the amount was reduced
                assert_eq!(sol_limit.amount, 700);
                found_action = true;
                break;
            }

            cursor += action_header.length() as usize;
        }

        assert!(found_action, "SolLimit action not found");
        Ok(())
    }

    #[test]
    fn test_multiple_actions_with_token_limit() -> Result<(), ProgramError> {
        let (mut account_buffer, id, bump) = setup_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        // Create token_limit action
        let token_mint = [3; 32];
        let token_limit = crate::action::token_limit::TokenLimit {
            token_mint,
            current_amount: 5000,
        };
        let token_limit_data = token_limit.into_bytes().unwrap();
        let token_limit_action = Action::new(
            crate::action::token_limit::TokenLimit::TYPE,
            token_limit_data.len() as u16,
            Action::LEN as u32 + token_limit_data.len() as u32,
        );
        let token_limit_action_bytes = token_limit_action.into_bytes().unwrap();

        // Create sol_limit action
        let sol_limit = SolLimit { amount: 1000 };
        let sol_limit_data = sol_limit.into_bytes().unwrap();
        let sol_limit_action = Action::new(
            SolLimit::TYPE,
            sol_limit_data.len() as u16,
            Action::LEN as u32 + sol_limit_data.len() as u32,
        );
        let sol_limit_action_bytes = sol_limit_action.into_bytes().unwrap();

        // Combine actions
        let actions_data = [
            token_limit_action_bytes,
            token_limit_data,
            sol_limit_action_bytes,
            sol_limit_data,
        ]
        .concat();

        // Add role with both actions
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();

        // Get a reference to the roles buffer for later modification
        let buffer_slice = account_buffer.as_mut_slice();
        let roles_buffer = &mut buffer_slice[Swig::LEN..];

        // Get mutable role and modify TokenLimit
        let role_id = 0;
        if let Some(role) = Swig::get_mut_role(role_id, roles_buffer)? {
            let action_data = role.actions;
            let mut cursor = 0;

            // First pass: Just scan and record positions of each action
            let mut token_limit_pos = None;
            let mut sol_limit_pos = None;

            for _i in 0..role.num_actions {
                let action_header =
                    unsafe { Action::load_unchecked(&action_data[cursor..cursor + Action::LEN])? };
                cursor += Action::LEN;

                let action_type = action_header.permission()?;
                let action_len = action_header.length() as usize;

                if action_type == crate::action::token_limit::TokenLimit::TYPE {
                    token_limit_pos = Some((cursor, action_len));
                } else if action_type == SolLimit::TYPE {
                    sol_limit_pos = Some((cursor, action_len));
                }

                cursor += action_len;
            }

            // Now apply changes using the recorded positions
            if let Some((pos, len)) = token_limit_pos {
                let token_limit = unsafe {
                    crate::action::token_limit::TokenLimit::load_mut_unchecked(
                        &mut action_data[pos..pos + len],
                    )?
                };
                token_limit.current_amount -= 1500;
            }

            if let Some((pos, len)) = sol_limit_pos {
                let sol_limit =
                    unsafe { SolLimit::load_mut_unchecked(&mut action_data[pos..pos + len])? };
                sol_limit.amount -= 300;
            }
        }

        // Verify the changes persisted by checking each action
        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();
        let role = swig_with_roles.get_role(0)?.unwrap();

        // Navigate actions data to find both actions and verify changes
        let mut cursor = 0;
        let mut found_token_limit = false;
        let mut found_sol_limit = false;

        for _ in 0..role.position.num_actions() {
            let action_header =
                unsafe { Action::load_unchecked(&role.actions[cursor..cursor + Action::LEN])? };
            cursor += Action::LEN;

            if action_header.permission()? == crate::action::token_limit::TokenLimit::TYPE {
                // Found the TokenLimit action
                let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
                let token_limit =
                    unsafe { crate::action::token_limit::TokenLimit::load_unchecked(action_data)? };

                // Verify token mint is preserved
                assert_eq!(token_limit.token_mint, [3; 32]);
                // Verify the amount was reduced
                assert_eq!(token_limit.current_amount, 3500);
                found_token_limit = true;
            } else if action_header.permission()? == SolLimit::TYPE {
                // Found the SolLimit action
                let action_data = &role.actions[cursor..cursor + action_header.length() as usize];
                let sol_limit = unsafe { SolLimit::load_unchecked(action_data)? };

                // Verify the amount was reduced
                assert_eq!(sol_limit.amount, 700);
                found_sol_limit = true;
            }

            cursor += action_header.length() as usize;
        }

        // Verify that we found and verified both actions
        assert!(found_token_limit, "TokenLimit action not found");
        assert!(found_sol_limit, "SolLimit action not found");

        Ok(())
    }

    #[test]
    fn test_lookup_role_id_comprehensive() -> Result<(), ProgramError> {
        let (mut account_buffer, id, bump) = setup_large_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(account_buffer.as_mut_slice(), swig).unwrap();

        // Create authorities with different public keys
        let authority1 = ED25519Authority {
            public_key: [42; 32],
        };

        let authority2 = ED25519Authority {
            public_key: [43; 32],
        };

        // Create simpler action data for the tests

        // All permission action
        let all_action_data = All {}.into_bytes().unwrap();
        let all_action = Action::new(
            All::TYPE,
            all_action_data.len() as u16,
            Action::LEN as u32 + all_action_data.len() as u32,
        );
        let all_action_bytes = all_action.into_bytes().unwrap();
        let all_actions_data = [all_action_bytes, all_action_data].concat();

        // SolLimit action
        let sol_limit = SolLimit { amount: 5000 };
        let sol_limit_data = sol_limit.into_bytes().unwrap();
        let sol_limit_action = Action::new(
            SolLimit::TYPE,
            sol_limit_data.len() as u16,
            Action::LEN as u32 + sol_limit_data.len() as u32,
        );
        let sol_limit_action_bytes = sol_limit_action.into_bytes().unwrap();
        let sol_limit_actions_data = [sol_limit_action_bytes, sol_limit_data].concat();

        // Add roles with different authorities and actions
        println!("Adding role 1 with All action");
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions_data,
            )
            .unwrap();

        println!("Adding role 2 with SolLimit action");
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority2.into_bytes().unwrap(),
                &sol_limit_actions_data,
            )
            .unwrap();

        // Create SwigWithRoles for testing
        let swig_with_roles = SwigWithRoles::from_bytes(account_buffer.as_mut_slice()).unwrap();

        // Test basic lookup of each authority by public key
        println!("Looking up authority1");
        let role_id1 = swig_with_roles.lookup_role_id(&authority1.public_key)?;
        assert_eq!(role_id1, Some(0), "Should find authority1 at role 0");

        println!("Looking up authority2");
        let role_id2 = swig_with_roles.lookup_role_id(&authority2.public_key)?;
        assert_eq!(role_id2, Some(1), "Should find authority2 at role 1");

        // Test lookup with empty data
        println!("Testing empty data");
        let empty_data: [u8; 0] = [];
        let role_empty = swig_with_roles.lookup_role_id(&empty_data)?;
        assert_eq!(role_empty, None, "Empty data should not match any role");

        // Test with non-existent authority
        println!("Testing non-existent authority");
        let nonexistent_key = [99; 32];
        let role_nonexistent = swig_with_roles.lookup_role_id(&nonexistent_key)?;
        assert_eq!(
            role_nonexistent, None,
            "Non-existent key should not match any role"
        );

        // Test finding a role and then getting it
        println!("Testing get_role with lookup_role_id result");
        if let Some(role_id) = swig_with_roles.lookup_role_id(&authority1.public_key)? {
            let role = swig_with_roles.get_role(role_id)?.unwrap();
            assert_eq!(role.position.num_actions(), 1, "Role should have 1 action");
        } else {
            panic!("Failed to find authority1");
        }

        // Test duplicate authority test
        println!("Testing duplicate authority");
        let (mut new_buffer, id, bump) = setup_large_test_buffer();
        let swig = Swig::new(id, bump, 0);
        let mut new_builder = SwigBuilder::create(new_buffer.as_mut_slice(), swig).unwrap();

        // Add two roles with the same authority but different actions
        new_builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions_data,
            )
            .unwrap();
        new_builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &sol_limit_actions_data,
            )
            .unwrap();

        let new_swig_with_roles = SwigWithRoles::from_bytes(new_buffer.as_mut_slice()).unwrap();
        let duplicate_role_id = new_swig_with_roles.lookup_role_id(&authority1.public_key)?;
        assert_eq!(
            duplicate_role_id,
            Some(0),
            "Should return first role with matching authority"
        );

        Ok(())
    }

    #[test]
    fn test_remove_role() -> Result<(), ProgramError> {
        // Calculate buffer size for 2 roles
        // For the All action, which is very small
        let action_bytes = Action::LEN + 1; // All action is very small

        // Use verbose calculations to ensure adequate space
        let one_role_size = Position::LEN + ED25519Authority::LEN + action_bytes;
        let total_size = Swig::LEN + (2 * one_role_size) + 128; // Add extra padding

        let mut account_buffer = vec![0u8; total_size];
        let id = [1; 32];
        let bump = 255;

        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Create two different authorities
        let authority1 = ED25519Authority {
            public_key: [2; 32],
        };
        let authority2 = ED25519Authority {
            public_key: [3; 32],
        };

        // Create action data
        let all_action = All {}.into_bytes().unwrap();
        let all_header = Action::new(
            All::TYPE,
            all_action.len() as u16,
            Action::LEN as u32 + all_action.len() as u32,
        );
        let all_bytes = all_header.into_bytes().unwrap();
        let all_actions = [all_bytes, all_action].concat();

        // Add two roles
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority2.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();

        // Verify two roles exist
        assert_eq!(builder.swig.roles, 2);
        println!(
            "Role counter after adding 2 roles: {}",
            builder.swig.role_counter
        );

        // Drop the builder to release mutable reference
        drop(builder);

        // Before removal: scan roles to see what IDs are assigned
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!("Before removal - scanning available roles:");
        let mut assigned_ids = Vec::new();

        // Find all assigned role IDs
        for i in 0..4 {
            match swig_with_roles.get_role(i)? {
                Some(role) => {
                    println!("Role ID {} exists with position: {:?}", i, role.position);
                    assigned_ids.push(i);
                },
                None => println!("Role ID {} does not exist", i),
            }
        }

        // Ensure we have 2 roles
        assert_eq!(
            assigned_ids.len(),
            2,
            "Should have exactly 2 roles before removal"
        );

        // Sort IDs in ascending order
        assigned_ids.sort();

        // Now remove the first role
        let first_role_id = assigned_ids[0];
        println!("Removing first role with ID: {}", first_role_id);

        // Drop the immutable reference before creating a mutable one
        drop(swig_with_roles);

        // Recreate builder and remove the first role
        let mut builder = SwigBuilder::new_from_bytes(&mut account_buffer).unwrap();
        builder.remove_role(first_role_id).unwrap();

        // Verify one role was removed
        assert_eq!(builder.swig.roles, 1);

        // Drop the builder to release the mutable reference
        drop(builder);

        // After removal: check the state of all roles
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();

        // Print information about the SwigWithRoles
        println!(
            "After removal - Swig account has {} roles",
            swig_with_roles.state.roles
        );
        println!("Role counter: {}", swig_with_roles.state.role_counter);

        // Check what roles exist after removal
        let mut remaining_ids = Vec::new();
        for i in 0..4 {
            match swig_with_roles.get_role(i)? {
                Some(role) => {
                    println!("Role ID {} exists with position: {:?}", i, role.position);
                    remaining_ids.push(i);
                },
                None => println!("Role ID {} does not exist", i),
            }
        }

        // Ensure we have 1 role left
        assert_eq!(
            remaining_ids.len(),
            1,
            "Should have exactly 1 role after removal"
        );

        // Verify the first role was removed
        assert!(
            !remaining_ids.contains(&first_role_id),
            "First role with ID {} should be removed",
            first_role_id
        );

        // Verify second role still exists
        assert!(
            remaining_ids.contains(&assigned_ids[1]),
            "Second role with ID {} should still exist",
            assigned_ids[1]
        );

        Ok(())
    }

    #[test]
    fn test_remove_non_existent_role() -> Result<(), ProgramError> {
        // Single role with minimal action size
        let (mut account_buffer, id, bump) = setup_precise_test_buffer(1, Action::LEN + 1);
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Add a role
        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        let action_data = All {}.into_bytes().unwrap();
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();

        // Try to remove a non-existent role ID
        let e = builder.remove_role(999);
        assert!(e.is_err());
        // Verify that the role count hasn't changed
        assert_eq!(builder.swig.roles, 1);

        // Drop builder to avoid borrowing conflict
        drop(builder);

        // Verify the role still exists
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        let role = swig_with_roles.get_role(0)?;
        assert!(role.is_some());

        Ok(())
    }

    #[test]
    fn test_remove_from_empty_swig() -> Result<(), ProgramError> {
        // Empty swig, no roles
        let (mut account_buffer, id, bump) = setup_precise_test_buffer(0, 0);
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Verify initial state
        assert_eq!(builder.swig.roles, 0);

        // Try to remove from empty Swig
        let e = builder.remove_role(0);
        assert!(e.is_err());

        // Verify no change
        assert_eq!(builder.swig.roles, 0);

        Ok(())
    }

    #[test]
    fn test_remove_only_role() -> Result<(), ProgramError> {
        // Single role with minimal action size
        let (mut account_buffer, id, bump) = setup_precise_test_buffer(1, Action::LEN + 1);
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Add a single role
        let authority = ED25519Authority {
            public_key: [2; 32],
        };

        let action_data = All {}.into_bytes().unwrap();
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let action_bytes = action.into_bytes().unwrap();
        let actions_data = [action_bytes, action_data].concat();

        builder
            .add_role(
                AuthorityType::Ed25519,
                authority.into_bytes().unwrap(),
                &actions_data,
            )
            .unwrap();
        assert_eq!(builder.swig.roles, 1);

        // Remove the only role
        builder.remove_role(0).unwrap();

        // Verify role was removed
        assert_eq!(builder.swig.roles, 0);

        // Drop builder to avoid borrowing conflict
        drop(builder);

        // Verify no roles exist
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        assert_eq!(swig_with_roles.state.roles, 0);

        Ok(())
    }

    #[test]
    fn test_remove_middle_role() -> Result<(), ProgramError> {
        // Use the same 2-role approach as the working test
        // For the All action, which is very small
        let action_bytes = Action::LEN + 1; // All action is very small

        // Use verbose calculations to ensure adequate space
        let one_role_size = Position::LEN + ED25519Authority::LEN + action_bytes;
        let total_size = Swig::LEN + (2 * one_role_size); // Add extra padding

        let mut account_buffer = vec![0u8; total_size];
        let id = [1; 32];
        let bump = 255;

        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Create two different authorities
        let authority1 = ED25519Authority {
            public_key: [2; 32],
        };
        let authority2 = ED25519Authority {
            public_key: [3; 32],
        };

        // Create action data
        let all_action = All {}.into_bytes().unwrap();
        let all_header = Action::new(
            All::TYPE,
            all_action.len() as u16,
            Action::LEN as u32 + all_action.len() as u32,
        );
        let all_bytes = all_header.into_bytes().unwrap();
        let all_actions = [all_bytes, all_action].concat();

        // Add two roles
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority2.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();

        // Verify two roles exist
        assert_eq!(builder.swig.roles, 2);
        println!(
            "Role counter after adding 2 roles: {}",
            builder.swig.role_counter
        );

        // Drop the builder to release mutable reference
        drop(builder);

        // Before removal: scan roles to see what IDs are assigned
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!("Before removal - scanning available roles:");
        let mut assigned_ids = Vec::new();

        // Find all assigned role IDs
        for i in 0..4 {
            match swig_with_roles.get_role(i)? {
                Some(role) => {
                    println!("Role ID {} exists with position: {:?}", i, role.position);
                    assigned_ids.push(i);
                },
                None => println!("Role ID {} does not exist", i),
            }
        }

        // Ensure we have exactly 2 roles as expected
        assert_eq!(
            assigned_ids.len(),
            2,
            "Should have exactly 2 roles before removal"
        );

        // Since we have exactly 2 roles, we can remove the second one (index 1)
        let second_role_id = assigned_ids[1];
        println!("Removing second role with ID: {}", second_role_id);

        // Drop the immutable reference before creating a mutable one
        drop(swig_with_roles);

        // Recreate builder and remove the role
        let mut builder = SwigBuilder::new_from_bytes(&mut account_buffer).unwrap();
        builder.remove_role(second_role_id).unwrap();

        // Verify one role was removed
        assert_eq!(builder.swig.roles, 1);

        // Drop the builder to release the mutable reference
        drop(builder);

        // After removal: check the state of all roles
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!(
            "After removal - Swig account has {} roles",
            swig_with_roles.state.roles
        );

        // Only first role should still exist
        let first_role = swig_with_roles.get_role(assigned_ids[0])?;
        assert!(
            first_role.is_some(),
            "First role should still exist after removal"
        );

        // Second role should not exist
        let second_role = swig_with_roles.get_role(second_role_id)?;
        assert!(
            second_role.is_none(),
            "Second role should not exist after removal"
        );

        Ok(())
    }

    #[test]
    fn test_remove_multiple_roles() -> Result<(), ProgramError> {
        // This test will add and remove multiple roles
        let action_bytes = Action::LEN + 1; // All action is very small

        // Use verbose calculations to ensure adequate space for 2 roles
        let one_role_size = Position::LEN + ED25519Authority::LEN + action_bytes;
        let two_role_size = Position::LEN + Secp256k1Authority::LEN + action_bytes;
        let total_size = Swig::LEN + one_role_size + two_role_size; // Add extra padding

        let mut account_buffer = vec![0u8; total_size];
        let id = [1; 32];
        let bump = 255;

        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Create two different authorities
        let authority1 = ED25519Authority {
            public_key: [2; 32],
        };
        let authority2 = [3; 64];

        // Create action data
        let all_action = All {}.into_bytes().unwrap();
        let all_header = Action::new(
            All::TYPE,
            all_action.len() as u16,
            Action::LEN as u32 + all_action.len() as u32,
        );
        let all_bytes = all_header.into_bytes().unwrap();
        let all_actions = [all_bytes, all_action].concat();
        let ma_action = ManageAuthority {}.into_bytes().unwrap();
        let ma_header = Action::new(
            ManageAuthority::TYPE,
            ma_action.len() as u16,
            Action::LEN as u32 + ma_action.len() as u32,
        );
        let ma_bytes = ma_header.into_bytes().unwrap();
        let ma_actions = [ma_bytes, ma_action].concat();

        // Add two roles
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();
        builder
            .add_role(AuthorityType::Secp256k1, &authority2, &ma_actions)
            .unwrap();

        // Scan for assigned role IDs
        drop(builder);
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!(
            "Before removals - Swig has {} roles",
            swig_with_roles.state.roles
        );

        let mut assigned_ids = Vec::new();
        for i in 0..4 {
            if let Some(role) = swig_with_roles.get_role(i)? {
                println!("Role ID {} exists with position: {:?}", i, role.position);
                assigned_ids.push(i);
            }
        }

        // Verify we have 2 roles
        assert_eq!(
            assigned_ids.len(),
            2,
            "Should have exactly 2 roles before removal"
        );

        // Remember the IDs
        let first_id = assigned_ids[0];
        let second_id = assigned_ids[1];
        drop(swig_with_roles);

        // Remove first role
        let mut builder = SwigBuilder::new_from_bytes(&mut account_buffer).unwrap();
        builder.remove_role(first_id).unwrap();
        assert_eq!(
            builder.swig.roles, 1,
            "Should have 1 role after first removal"
        );

        // Verify second role still exists
        drop(builder);
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        assert_eq!(
            swig_with_roles.state.roles, 1,
            "Should have 1 role after first removal"
        );

        let second_role = swig_with_roles.get_role(second_id)?;
        assert!(second_role.is_some(), "Second role should still exist");
        drop(swig_with_roles);

        // Remove second role
        let mut builder = SwigBuilder::new_from_bytes(&mut account_buffer).unwrap();
        builder.remove_role(second_id).unwrap();
        assert_eq!(
            builder.swig.roles, 0,
            "Should have 0 roles after second removal"
        );

        // Verify all roles are gone
        drop(builder);
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        assert_eq!(
            swig_with_roles.state.roles, 0,
            "Should have 0 roles after all removals"
        );

        let first_role = swig_with_roles.get_role(first_id)?;
        let second_role = swig_with_roles.get_role(second_id)?;
        assert!(
            first_role.is_none(),
            "First role should not exist after removal"
        );
        assert!(
            second_role.is_none(),
            "Second role should not exist after removal"
        );

        Ok(())
    }

    #[test]
    fn test_remove_secp_middle_role() -> Result<(), ProgramError> {
        // Use the same 2-role approach as the working test
        // For the All action, which is very small
        let action_bytes = Action::LEN + 1; // All action is very small

        // Use verbose calculations to ensure adequate space
        let one_role_size = Position::LEN + ED25519Authority::LEN + action_bytes;
        let two_role_size = Position::LEN + Secp256k1Authority::LEN + action_bytes;
        let total_size = Swig::LEN + one_role_size + two_role_size; // Add extra padding

        let mut account_buffer = vec![0u8; total_size];
        let id = [1; 32];
        let bump = 255;

        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig).unwrap();

        // Create two different authorities
        let authority1 = ED25519Authority {
            public_key: [2; 32],
        };
        let authority2 = [3; 64];

        // Create action data
        let all_action = All {}.into_bytes().unwrap();
        let all_header = Action::new(
            All::TYPE,
            all_action.len() as u16,
            Action::LEN as u32 + all_action.len() as u32,
        );
        let all_bytes = all_header.into_bytes().unwrap();
        let all_actions = [all_bytes, all_action].concat();

        // Add two roles
        builder
            .add_role(
                AuthorityType::Ed25519,
                authority1.into_bytes().unwrap(),
                &all_actions,
            )
            .unwrap();
        builder
            .add_role(AuthorityType::Secp256k1, &authority2, &all_actions)
            .unwrap();

        // Verify two roles exist
        assert_eq!(builder.swig.roles, 2);
        println!(
            "Role counter after adding 2 roles: {}",
            builder.swig.role_counter
        );

        // Drop the builder to release mutable reference
        drop(builder);

        // Before removal: scan roles to see what IDs are assigned
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!("Before removal - scanning available roles:");
        let mut assigned_ids = Vec::new();

        // Find all assigned role IDs
        for i in 0..4 {
            match swig_with_roles.get_role(i)? {
                Some(role) => {
                    println!("Role ID {} exists with position: {:?}", i, role.position);
                    assigned_ids.push(i);
                },
                None => println!("Role ID {} does not exist", i),
            }
        }

        // Ensure we have exactly 2 roles as expected
        assert_eq!(
            assigned_ids.len(),
            2,
            "Should have exactly 2 roles before removal"
        );

        // Since we have exactly 2 roles, we can remove the second one (index 1)
        let second_role_id = assigned_ids[1];
        println!("Removing second role with ID: {}", second_role_id);

        // Drop the immutable reference before creating a mutable one
        drop(swig_with_roles);

        // Recreate builder and remove the role
        let mut builder = SwigBuilder::new_from_bytes(&mut account_buffer).unwrap();
        builder.remove_role(second_role_id).unwrap();

        // Verify one role was removed
        assert_eq!(builder.swig.roles, 1);

        // Drop the builder to release the mutable reference
        drop(builder);

        // After removal: check the state of all roles
        let swig_with_roles = SwigWithRoles::from_bytes(&account_buffer).unwrap();
        println!(
            "After removal - Swig account has {} roles",
            swig_with_roles.state.roles
        );

        // Only first role should still exist
        let first_role = swig_with_roles.get_role(assigned_ids[0])?;
        assert!(
            first_role.is_some(),
            "First role should still exist after removal"
        );

        // Second role should not exist
        let second_role = swig_with_roles.get_role(second_role_id)?;
        assert!(
            second_role.is_none(),
            "Second role should not exist after removal"
        );

        Ok(())
    }

    #[test]
    fn test_add_role_with_tail_preserves_tail_bytes() -> Result<(), ProgramError> {
        let (mut account_buffer, id, bump) = setup_precise_test_buffer(2, Action::LEN + 8);
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig)?;

        let authority1 = ED25519Authority {
            public_key: [8; 32],
        };
        let action_data = All {}.into_bytes()?;
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let actions_data = [action.into_bytes()?, action_data].concat();
        builder.add_role(
            AuthorityType::Ed25519,
            authority1.into_bytes()?,
            &actions_data,
        )?;
        drop(builder);

        let roles_end = Swig::roles_end_offset(&account_buffer)?;
        account_buffer.truncate(roles_end);
        let tail = rent_claimer::entry(&[42u8; 32]);
        account_buffer.extend_from_slice(&tail);
        let expected_tail = tail.to_vec();

        let saved_tail = {
            let (_, tail_slice) = Swig::split_roles_and_tail_mut(&mut account_buffer)?;
            SavedTail::take(tail_slice)?
        };

        let role_size = Position::LEN + ED25519Authority::LEN + actions_data.len();
        let old_len = account_buffer.len();
        let new_len = old_len + role_size;
        account_buffer.resize(new_len, 0);
        saved_tail.restore(&mut account_buffer)?;

        {
            let (swig_header, roles_and_tail) = account_buffer.split_at_mut(Swig::LEN);
            let roles_capacity_len = roles_and_tail.len() - saved_tail.len();
            let (roles_capacity, _) = roles_and_tail.split_at_mut(roles_capacity_len);
            let swig = unsafe { Swig::load_mut_unchecked(swig_header)? };
            let mut builder = SwigBuilder {
                role_buffer: roles_capacity,
                swig,
            };
            let authority2 = ED25519Authority {
                public_key: [9; 32],
            };
            builder.add_role(
                AuthorityType::Ed25519,
                authority2.into_bytes()?,
                &actions_data,
            )?;
        }
        saved_tail.restore(&mut account_buffer)?;

        let (_, tail_after) = Swig::split_roles_and_tail(&account_buffer)?;
        assert_eq!(tail_after, expected_tail.as_slice());
        assert_eq!(SwigWithRoles::from_bytes(&account_buffer)?.state.roles, 2);
        Ok(())
    }

    #[test]
    fn test_strict_parser_rejects_alignment_padding_gap() -> Result<(), ProgramError> {
        // Build a swig account with one role whose boundary is intentionally
        // non-8-aligned, so a realloc that rounds the account size up to 8-byte
        // alignment leaves a zero-padding gap after the tail. Under the strict v1
        // contract that padded tail is an invalid layout and must be rejected.
        let mut account_buffer = vec![0u8; Swig::LEN + 128];
        let mut swig = Swig::new([3u8; 32], 255, 0);
        swig.roles = 1;
        swig.role_counter = 1;
        account_buffer[..Swig::LEN].copy_from_slice(swig.into_bytes()?);

        let role_boundary = Position::LEN + 9;
        {
            let position = unsafe {
                Position::load_mut_unchecked(
                    &mut account_buffer[Swig::LEN..Swig::LEN + Position::LEN],
                )?
            };
            position.authority_type = AuthorityType::Ed25519 as u16;
            position.authority_length = 1;
            position.num_actions = 1;
            position.boundary = role_boundary as u32;
            position.id = 0;
        }

        let roles_end = Swig::roles_end_offset(&account_buffer)?;
        account_buffer.truncate(roles_end);
        let claimer = [66u8; 32];
        let tail = rent_claimer::entry(&claimer);
        account_buffer.extend_from_slice(&tail);

        let saved_tail = {
            let (_, tail_slice) = Swig::split_roles_and_tail_mut(&mut account_buffer)?;
            SavedTail::take(tail_slice)?
        };

        // Simulate a growth realloc that rounds up to alignment and leaves stale bytes.
        let grown_size = account_buffer
            .len()
            .checked_add(3)
            .ok_or(ProgramError::InvalidAccountData)?;
        let padded_size =
            core::alloc::Layout::from_size_align(grown_size, core::mem::size_of::<u64>())
                .map_err(|_| ProgramError::InvalidAccountData)?
                .pad_to_align()
                .size();
        account_buffer.resize(padded_size, 0xAB);

        // New handler flow: zero from roles_end onward, then restore tail flush at roles_end.
        let roles_end = Swig::roles_end_offset(&account_buffer)?;
        account_buffer[roles_end..].fill(0);
        saved_tail.restore_at(&mut account_buffer, roles_end)?;

        let parts = Swig::split_parts(&account_buffer)?;
        // The tail region is one entry plus alignment padding, i.e. longer than a
        // single entry, so the strict parser must fail closed rather than accept it.
        assert!(parts.tail.len() > rent_claimer::ENTRY_LEN);
        match rent_claimer::read_strict(parts.tail) {
            Ok(_) => panic!("strict parser must reject a padded tail"),
            Err(err) => assert_eq!(
                err,
                ProgramError::Custom(SwigStateError::InvalidRentClaimerLayout as u32)
            ),
        }
        Ok(())
    }

    #[test]
    fn test_remove_role_with_tail_preserves_tail_bytes() -> Result<(), ProgramError> {
        let (mut account_buffer, id, bump) = setup_precise_test_buffer(3, Action::LEN + 8);
        let swig = Swig::new(id, bump, 0);
        let mut builder = SwigBuilder::create(&mut account_buffer, swig)?;

        let action_data = All {}.into_bytes()?;
        let action = Action::new(
            All::TYPE,
            action_data.len() as u16,
            Action::LEN as u32 + action_data.len() as u32,
        );
        let actions_data = [action.into_bytes()?, action_data].concat();
        let authority1 = ED25519Authority {
            public_key: [10; 32],
        };
        let authority2 = ED25519Authority {
            public_key: [11; 32],
        };
        builder.add_role(
            AuthorityType::Ed25519,
            authority1.into_bytes()?,
            &actions_data,
        )?;
        builder.add_role(
            AuthorityType::Ed25519,
            authority2.into_bytes()?,
            &actions_data,
        )?;
        drop(builder);

        let roles_end = Swig::roles_end_offset(&account_buffer)?;
        account_buffer.truncate(roles_end);
        let tail = rent_claimer::entry(&[24u8; 32]);
        account_buffer.extend_from_slice(&tail);
        let expected_tail = tail.to_vec();

        let saved_tail = {
            let (_, tail_slice) = Swig::split_roles_and_tail_mut(&mut account_buffer)?;
            SavedTail::take(tail_slice)?
        };

        let removed = {
            let (swig_header, roles_and_tail) = account_buffer.split_at_mut(Swig::LEN);
            let roles_len = roles_and_tail.len() - saved_tail.len();
            let (roles, _) = roles_and_tail.split_at_mut(roles_len);
            let swig = unsafe { Swig::load_mut_unchecked(swig_header)? };
            let mut builder = SwigBuilder {
                role_buffer: roles,
                swig,
            };
            builder.remove_role(1)?
        };

        let old_len = account_buffer.len();
        let new_len = old_len - removed.1;
        account_buffer.resize(new_len, 0);
        saved_tail.restore(&mut account_buffer)?;

        let (_, tail_after) = Swig::split_roles_and_tail(&account_buffer)?;
        assert_eq!(tail_after, expected_tail.as_slice());
        assert_eq!(SwigWithRoles::from_bytes(&account_buffer)?.state.roles, 1);
        Ok(())
    }
}
