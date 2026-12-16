use anyhow::{Context, Result};
use ed25519_dalek::{Signer as _, SigningKey};
use rand::{rngs::OsRng, RngCore};
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Signature, Signer},
    signer::SignerError,
};
use zeroize::Zeroizing;

/// Keep release secrets on patched Dalek while preserving Squads' SDK 2.x wire types.
pub struct ReleaseSigner(SigningKey);

impl ReleaseSigner {
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(secret.as_mut())
            .context("Could not obtain randomness for the release signer")?;
        Ok(Self(SigningKey::from_bytes(&secret)))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let keypair = bytes
            .try_into()
            .context("Expected a 64-byte Solana keypair")?;
        Ok(Self(
            SigningKey::from_keypair_bytes(keypair).context("Invalid Solana keypair")?,
        ))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.0.to_keypair_bytes())
    }
}

impl Signer for ReleaseSigner {
    fn try_pubkey(&self) -> Result<Pubkey, SignerError> {
        Ok(Pubkey::new_from_array(self.0.verifying_key().to_bytes()))
    }

    fn try_sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        Ok(Signature::from(self.0.sign(message).to_bytes()))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}
