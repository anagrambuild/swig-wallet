use pinocchio::{
    account_info::AccountInfo,
    pubkey::{create_program_address, Pubkey},
};
use pinocchio_pubkey::pubkey;

use crate::error::SwigError;

pub const DEVELOPER_ACCOUNT_REGISTRY_ID: Pubkey =
    pubkey!("RegNQERXxoEnTZtUHvvBURsKzJpBMDD4aQBfs9ppqba");

pub const DEVELOPER_ACCOUNT_SEED: &[u8] = b"developer-account";

const DEVELOPER_ACCOUNT_DISCRIMINATOR: u8 = 1;

const DEVELOPER_ACCOUNT_VERSION: u8 = 1;

/// Copied from the private developer-account-registry-state crate; keep in step.
#[repr(C, align(8))]
#[derive(Debug)]
pub struct DeveloperAccount {
    pub discriminator: u8,
    pub version: u8,
    pub bump: u8,
    pub tier: u8,
    pub _padding: [u8; 4],
    pub developer_account_id: [u8; 32],
    pub signer: [u8; 32],
    pub valid_until: i64,
}

const _: () = {
    assert!(core::mem::size_of::<DeveloperAccount>() == DeveloperAccount::LEN);
    assert!(core::mem::align_of::<DeveloperAccount>() == 8);
    assert!(core::mem::offset_of!(DeveloperAccount, developer_account_id) == 8);
    assert!(core::mem::offset_of!(DeveloperAccount, signer) == 40);
    assert!(core::mem::offset_of!(DeveloperAccount, valid_until) == 72);
};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeveloperTier {
    Free = 0,
    Pro = 1,
    Ultra = 2,
    Enterprise = 3,
}

impl TryFrom<u8> for DeveloperTier {
    type Error = SwigError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Free),
            1 => Ok(Self::Pro),
            2 => Ok(Self::Ultra),
            3 => Ok(Self::Enterprise),
            _ => Err(SwigError::InvalidDeveloperAccount),
        }
    }
}

impl DeveloperTier {
    pub fn allows(self, required: DeveloperTier) -> bool {
        self >= required
    }
}

impl DeveloperAccount {
    pub const LEN: usize = 80;

    /// The caller checks the account owner before borrowing its data.
    pub fn load(data: &[u8]) -> Result<&Self, SwigError> {
        if data.len() != Self::LEN {
            return Err(SwigError::InvalidDeveloperAccount);
        }
        if data.as_ptr().align_offset(core::mem::align_of::<Self>()) != 0 {
            return Err(SwigError::InvalidDeveloperAccount);
        }
        // Length and alignment are checked; every field accepts any bit pattern.
        let account = unsafe { &*(data.as_ptr() as *const Self) };
        if account.discriminator != DEVELOPER_ACCOUNT_DISCRIMINATOR
            || account.version != DEVELOPER_ACCOUNT_VERSION
            || account._padding != [0; 4]
        {
            return Err(SwigError::InvalidDeveloperAccount);
        }
        account.tier()?;
        if account.developer_account_id == [0; 32] {
            return Err(SwigError::InvalidDeveloperAccount);
        }

        Ok(account)
    }

    pub fn verify_pda(&self, key: &Pubkey) -> Result<(), SwigError> {
        let address = create_program_address(
            &[
                DEVELOPER_ACCOUNT_SEED,
                self.developer_account_id.as_ref(),
                &[self.bump],
            ],
            &DEVELOPER_ACCOUNT_REGISTRY_ID,
        )
        .map_err(|_| SwigError::InvalidDeveloperAccount)?;
        if &address != key {
            return Err(SwigError::InvalidDeveloperAccount);
        }

        Ok(())
    }

    pub fn tier(&self) -> Result<DeveloperTier, SwigError> {
        DeveloperTier::try_from(self.tier)
    }
}

pub fn validate_developer_account(
    developer_account: &AccountInfo,
    developer_signer: &AccountInfo,
    required_tier: DeveloperTier,
    now: i64,
) -> Result<(), SwigError> {
    if developer_account.is_writable() {
        return Err(SwigError::WritableDeveloperProofAccount);
    }
    if !developer_account.is_owned_by(&DEVELOPER_ACCOUNT_REGISTRY_ID) {
        return Err(SwigError::InvalidDeveloperAccount);
    }
    let data = developer_account
        .try_borrow_data()
        .map_err(|_| SwigError::AccountBorrowFailed)?;
    let account = DeveloperAccount::load(&data)?;
    account.verify_pda(developer_account.key())?;

    check_developer_sponsorship(
        account,
        developer_signer.key(),
        developer_signer.is_signer(),
        required_tier,
        now,
    )
}

pub fn check_developer_sponsorship(
    account: &DeveloperAccount,
    signer_key: &Pubkey,
    signer_is_signer: bool,
    required_tier: DeveloperTier,
    now: i64,
) -> Result<(), SwigError> {
    if now >= account.valid_until {
        return Err(SwigError::DeveloperAccountExpired);
    }
    if !account.tier()?.allows(required_tier) {
        return Err(SwigError::InsufficientDeveloperTier);
    }
    if account.signer == [0; 32] {
        return Err(SwigError::DeveloperSignerNotSet);
    }
    if &account.signer != signer_key {
        return Err(SwigError::DeveloperSignerMismatch);
    }
    if !signer_is_signer {
        return Err(SwigError::MissingDeveloperSignature);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    include!("../tests/unit/developer_account.rs");
}
