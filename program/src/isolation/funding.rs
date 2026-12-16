//! Bound outer signers' net SOL decreases by new-account rent.

use pinocchio::{
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};

use super::IsolationGuard;
use crate::error::SwigError;

/// Maximum per-CPI data growth of a newly created account whose rent may be
/// funded by an outer signer (10 KiB, matching Solana's
/// `MAX_PERMITTED_DATA_INCREASE`).
const MAX_CREATION_ACCOUNT_DATA_DELTA: usize = 10_240;

impl IsolationGuard<'_> {
    /// Attribute per-CPI creation rent to the specific outer signer whose SOL
    /// decreased in that CPI and advance creation baselines so later CPIs
    /// cannot launder credit. Deferring the net-decrease check to batch end
    /// allows same-batch front-then-refund flows while
    /// `validate_signer_accounts` requires every credited creation to
    /// survive with its rent at batch end.
    #[inline(never)]
    pub fn after_cpi(&mut self) -> ProgramResult {
        let mut any_decrease = false;
        let mut single_payer: Option<(u8, u64)> = None;
        let mut multi_payer = false;
        for (s_idx, before) in self.signers.as_mut_slice().iter_mut().enumerate() {
            let account = &self.accounts[before.index as usize];
            if before.system_account
                && (!account.is_owned_by(&crate::SYSTEM_PROGRAM_ID) || account.data_len() != 0)
            {
                return Err(SwigError::PermissionDeniedAuthorityExternalAssetChange.into());
            }
            let after = account.lamports();
            let p_prev = before.prev_lamports.min(before.lamports);
            let p_after = after.min(before.lamports);
            if p_after < p_prev {
                let dec = p_prev - p_after;
                any_decrease = true;
                if single_payer.is_none() {
                    single_payer = Some((s_idx as u8, dec));
                } else {
                    multi_payer = true;
                }
            } else if p_after > p_prev {
                // Replenishing a signer's personal SOL offsets their previously
                // attributed creation rent so a later CPI cannot reuse that credit.
                let mut credit_offset = p_after - p_prev;
                for c in self.creations.as_mut_slice() {
                    if credit_offset == 0 {
                        break;
                    }
                    if c.payer_signer == s_idx as u8 && c.attributed_rent > 0 {
                        let deduct = c.attributed_rent.min(credit_offset);
                        c.attributed_rent -= deduct;
                        credit_offset -= deduct;
                    }
                }
            }
            before.prev_lamports = after;
        }
        if any_decrease && !self.creation_overflow && !multi_payer {
            if let Some((payer_idx, cpi_decrease)) = single_payer {
                self.attribute_creation_rent(payer_idx, cpi_decrease)?;
            }
        }
        for before in self.creations.as_mut_slice() {
            let account = &self.accounts[before.index as usize];
            // A close or drain destroys the rent this signer funded. A later
            // wallet-funded recreation at the same key cannot revive that credit.
            before.attributed_rent = before
                .attributed_rent
                .min(account.lamports().saturating_sub(before.initial_lamports));
            before.lamports = account.lamports();
            before.data_len = account.data_len();
        }
        Ok(())
    }

    /// Preserve existing signer account control and bound each signer's net SOL
    /// decrease by the surviving rent of creations attributed to that signer.
    #[inline(never)]
    pub(super) fn validate_signer_accounts(&self) -> ProgramResult {
        let mut rent_cache: Option<Rent> = None;
        for (s_idx, before) in self.signers.as_slice().iter().enumerate() {
            let account = &self.accounts[before.index as usize];
            if before.system_account
                && (!account.is_owned_by(&crate::SYSTEM_PROGRAM_ID) || account.data_len() != 0)
            {
                return Err(SwigError::PermissionDeniedAuthorityExternalAssetChange.into());
            }
            let after = account.lamports();
            if after >= before.lamports {
                continue;
            }
            if self.creation_overflow {
                return Err(SwigError::InvalidAccountsLength.into());
            }
            let net_decrease = before.lamports - after;
            if rent_cache.is_none() {
                rent_cache = Some(Rent::get()?);
            }
            let surviving =
                self.surviving_attributed_rent(s_idx as u8, rent_cache.as_ref().unwrap())?;
            if net_decrease > surviving {
                return Err(SwigError::PermissionDeniedAuthorityExternalAssetChange.into());
            }
        }
        Ok(())
    }

    // Rent attribution is needed only when an outer signer's SOL decreased.
    #[inline(never)]
    fn attribute_creation_rent(&mut self, payer_idx: u8, mut remaining: u64) -> ProgramResult {
        let rent = Rent::get()?;
        for before in self.creations.as_mut_slice() {
            if remaining == 0 {
                break;
            }
            if before.attributed_rent > 0 && before.payer_signer != payer_idx {
                continue;
            }
            let account = &self.accounts[before.index as usize];
            if account.executable() {
                continue;
            }
            // A split Transfer -> Allocate/Assign first funds a System account.
            // Credit that increase to this payer provisionally; the batch-end
            // check only accepts it if the account becomes rent-exempt and assigned.
            let delta = if account.is_owned_by(&crate::SYSTEM_PROGRAM_ID) {
                if account.data_len() != 0 {
                    continue;
                }
                account.lamports().saturating_sub(before.lamports)
            } else {
                if account.data_len().saturating_sub(before.data_len)
                    > MAX_CREATION_ACCOUNT_DATA_DELTA
                {
                    continue;
                }
                let required_rent = crate::util::rent::minimum_balance(&rent, account.data_len());
                if account.lamports() < required_rent {
                    continue;
                }
                required_rent.saturating_sub(before.lamports)
            };
            if delta == 0 {
                continue;
            }
            let credit = delta.min(remaining);
            before.attributed_rent = before
                .attributed_rent
                .checked_add(credit)
                .ok_or(SwigError::PermissionDeniedAuthorityExternalAssetChange)?;
            before.payer_signer = payer_idx;
            remaining -= credit;
        }
        Ok(())
    }

    // Only creations that still exist and hold their rent at batch end count
    // toward their payer signer's net SOL decrease allowance.
    #[inline(never)]
    fn surviving_attributed_rent(
        &self,
        payer_idx: u8,
        rent: &Rent,
    ) -> Result<u64, pinocchio::program_error::ProgramError> {
        let mut allowed = 0u64;
        for before in self.creations.as_slice() {
            if before.attributed_rent == 0 || before.payer_signer != payer_idx {
                continue;
            }
            let account = &self.accounts[before.index as usize];
            if account.is_owned_by(&crate::SYSTEM_PROGRAM_ID) || account.executable() {
                continue;
            }
            let required_rent = crate::util::rent::minimum_balance(rent, account.data_len());
            if account.lamports() < required_rent {
                continue;
            }
            let max_deficit = required_rent.saturating_sub(before.initial_lamports);
            let surviving = before.attributed_rent.min(max_deficit);
            allowed = allowed
                .checked_add(surviving)
                .ok_or(SwigError::PermissionDeniedAuthorityExternalAssetChange)?;
        }
        Ok(allowed)
    }
}
