//! Bounded validation progress for an uncommitted rent-claimer candidate.
//! The header payload stores the next V2 child ID; the value stores its recipient.
//! Finalization replaces this entry with an equally sized immutable rent claim.

use pinocchio::program_error::ProgramError;

use super::{read_first_of, TailDescriptor, TailHeader, TailKind, TailReadError};

pub const VERSION: u8 = 1;
pub const ENTRY_LEN: usize = super::rent_claimer::ENTRY_LEN;
pub const CHILDREN_PER_BATCH: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RentClaimerValidation {
    pub recipient: [u8; 32],
    pub next_sub_account_id: u32,
}

impl TailDescriptor<'_> for RentClaimerValidation {
    const KIND: TailKind = TailKind::RentClaimerValidation;

    fn from_parts(header: TailHeader, value: &[u8]) -> Result<Self, TailReadError> {
        if header.version != VERSION {
            return Err(TailReadError::InvalidRentClaimerValidation);
        }
        let recipient = value
            .try_into()
            .map_err(|_| TailReadError::InvalidValueLen {
                expected: 32,
                found: value.len(),
            })?;
        Ok(Self {
            recipient,
            next_sub_account_id: u32::from_le_bytes(header.payload),
        })
    }
}

pub fn read(tail: &[u8]) -> Result<Option<RentClaimerValidation>, ProgramError> {
    super::validate_strict(tail)?;
    Ok(read_first_of::<RentClaimerValidation>(tail)?)
}

pub fn entry(progress: &RentClaimerValidation) -> [u8; ENTRY_LEN] {
    let mut bytes = super::rent_claimer::entry(&progress.recipient);
    bytes[0] = TailKind::RentClaimerValidation.as_u8();
    bytes[1] = VERSION;
    bytes[4..8].copy_from_slice(&progress.next_sub_account_id.to_le_bytes());
    bytes
}

/// Reuses the candidate's existing rent allocation for progress or finalization.
pub fn replace(tail: &mut [u8], replacement: &[u8; ENTRY_LEN]) -> Result<bool, ProgramError> {
    super::validate_strict(tail)?;
    super::validate_strict(replacement)?;
    let mut remaining = tail;
    while !remaining.is_empty() {
        let header = TailHeader::parse(remaining)?;
        let length = header.total_len()?;
        if header.kind == TailKind::RentClaimerValidation.as_u8() {
            remaining
                .get_mut(..ENTRY_LEN)
                .ok_or(ProgramError::InvalidAccountData)?
                .copy_from_slice(replacement);
            return Ok(true);
        }
        remaining = remaining
            .get_mut(length..)
            .ok_or(ProgramError::InvalidAccountData)?;
    }
    Ok(false)
}
