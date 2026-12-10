use no_padding::NoPadding;
use pinocchio::program_error::ProgramError;

use super::{Actionable, Permission};
use crate::{IntoBytes, SwigAuthenticateError, Transmutable, TransmutableMut};

/// The amount is in micro-USD.
#[repr(C, align(8))]
#[derive(Debug, NoPadding)]
pub struct OracleLimit {
    pub amount: u64,
}

impl OracleLimit {
    pub fn run(&mut self, usd_micros: u64) -> Result<(), ProgramError> {
        if usd_micros > self.amount {
            return Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into());
        }
        self.amount = self.amount.saturating_sub(usd_micros);
        Ok(())
    }
}

impl Transmutable for OracleLimit {
    const LEN: usize = core::mem::size_of::<OracleLimit>();
}

impl TransmutableMut for OracleLimit {}

impl IntoBytes for OracleLimit {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        Ok(unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) })
    }
}

impl<'a> Actionable<'a> for OracleLimit {
    const TYPE: Permission = Permission::OracleLimit;
    const REPEATABLE: bool = false;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_spends_up_to_the_budget() {
        let mut limit = OracleLimit { amount: 100 };
        limit.run(100).unwrap();
        assert_eq!(limit.amount, 0);
    }

    #[test]
    fn run_rejects_one_over_the_budget() {
        let mut limit = OracleLimit { amount: 100 };
        assert_eq!(
            limit.run(101),
            Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into())
        );
        assert_eq!(limit.amount, 100);
    }

    #[test]
    fn oracle_permissions_take_their_discriminants() {
        assert_eq!(Permission::OracleLimit as u16, 28);
        assert_eq!(Permission::OracleRecurringLimit as u16, 29);
        assert!(Permission::try_from(29u16).is_ok());
        assert!(Permission::try_from(30u16).is_err());
    }

    #[test]
    fn layout_is_one_u64() {
        assert_eq!(OracleLimit::LEN, 8);
        assert!(OracleLimit::valid_layout(&[0u8; 8]).unwrap());
        assert!(!OracleLimit::valid_layout(&[0u8; 7]).unwrap());
        assert!(!OracleLimit::valid_layout(&[0u8; 9]).unwrap());
    }
}
