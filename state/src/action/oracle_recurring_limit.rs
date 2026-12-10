use no_padding::NoPadding;
use pinocchio::program_error::ProgramError;

use super::{Actionable, Permission};
use crate::{IntoBytes, SwigAuthenticateError, Transmutable, TransmutableMut};

/// Amounts are in micro-USD; the window and last reset are slots.
#[repr(C, align(8))]
#[derive(Debug, NoPadding)]
pub struct OracleRecurringLimit {
    pub recurring_amount: u64,
    pub window: u64,
    pub last_reset: u64,
    pub current_amount: u64,
}

impl OracleRecurringLimit {
    pub fn run(&mut self, usd_micros: u64, current_slot: u64) -> Result<(), ProgramError> {
        if self.window == 0 {
            return Err(ProgramError::InvalidArgument);
        }

        if current_slot.saturating_sub(self.last_reset) > self.window
            && usd_micros <= self.recurring_amount
        {
            self.current_amount = self.recurring_amount;
            self.last_reset = (current_slot / self.window) * self.window;
        }
        if usd_micros > self.current_amount {
            return Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into());
        }
        self.current_amount = self.current_amount.saturating_sub(usd_micros);
        Ok(())
    }
}

impl Transmutable for OracleRecurringLimit {
    const LEN: usize = core::mem::size_of::<OracleRecurringLimit>();
}

impl IntoBytes for OracleRecurringLimit {
    fn into_bytes(&self) -> Result<&[u8], ProgramError> {
        Ok(unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, Self::LEN) })
    }
}

impl TransmutableMut for OracleRecurringLimit {}

impl<'a> Actionable<'a> for OracleRecurringLimit {
    const TYPE: Permission = Permission::OracleRecurringLimit;
    const REPEATABLE: bool = false;

    fn valid_layout(data: &'a [u8]) -> Result<bool, ProgramError> {
        if data.len() != Self::LEN {
            return Ok(false);
        }

        let current_amount = &data[24..32];
        let recurring_amount = &data[0..8];
        let window = &data[8..16];
        let last_reset = &data[16..24];
        Ok(current_amount == recurring_amount && window != [0u8; 8] && last_reset == [0u8; 8])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(amount: u64, window: u64) -> OracleRecurringLimit {
        OracleRecurringLimit {
            recurring_amount: amount,
            window,
            last_reset: 0,
            current_amount: amount,
        }
    }

    #[test]
    fn run_spends_up_to_the_budget_and_rejects_one_over() {
        let mut limit = limit(100, 10);
        limit.run(100, 5).unwrap();
        assert_eq!(limit.current_amount, 0);
        assert_eq!(
            limit.run(1, 5),
            Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into())
        );
        assert_eq!(limit.current_amount, 0);
    }

    #[test]
    fn run_resets_after_the_window() {
        let mut limit = limit(100, 10);
        limit.run(100, 5).unwrap();
        assert_eq!(
            limit.run(1, 10),
            Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into())
        );
        limit.run(40, 11).unwrap();
        assert_eq!(limit.current_amount, 60);
        assert_eq!(limit.last_reset, 10);
    }

    #[test]
    fn an_over_amount_spend_after_the_window_does_not_reset() {
        let mut limit = limit(100, 10);
        limit.run(100, 5).unwrap();
        assert_eq!(
            limit.run(101, 11),
            Err(SwigAuthenticateError::PermissionDeniedOracleLimitExceeded.into())
        );
        assert_eq!(limit.current_amount, 0);
        assert_eq!(limit.last_reset, 0);
        limit.run(40, 11).unwrap();
        assert_eq!(limit.current_amount, 60);
        assert_eq!(limit.last_reset, 10);
    }

    #[test]
    fn run_rejects_a_zero_window() {
        let mut limit = limit(100, 0);
        assert_eq!(limit.run(1, 5), Err(ProgramError::InvalidArgument));
    }

    #[test]
    fn layout_requires_a_full_fresh_window() {
        let valid = limit(100, 10);
        assert!(OracleRecurringLimit::valid_layout(valid.into_bytes().unwrap()).unwrap());

        let zero_window = limit(100, 0);
        assert!(!OracleRecurringLimit::valid_layout(zero_window.into_bytes().unwrap()).unwrap());

        let mut spent = limit(100, 10);
        spent.current_amount = 99;
        assert!(!OracleRecurringLimit::valid_layout(spent.into_bytes().unwrap()).unwrap());

        let mut reset = limit(100, 10);
        reset.last_reset = 1;
        assert!(!OracleRecurringLimit::valid_layout(reset.into_bytes().unwrap()).unwrap());

        assert!(!OracleRecurringLimit::valid_layout(&[0u8; 31]).unwrap());
    }
}
