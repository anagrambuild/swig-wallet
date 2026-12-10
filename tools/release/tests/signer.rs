use anyhow::Result;
use solana_sdk::{hash::Hash, message::Message, signature::Signer, transaction::Transaction};
use swig_release::signer::ReleaseSigner;

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn release_signer_matches_rfc8032_and_rejects_an_unrelated_public_key() -> Result<()> {
    let mut keypair = decode(concat!(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ));
    let signer = ReleaseSigner::from_bytes(&keypair)?;
    let signature = signer.try_sign_message(b"")?;
    assert_eq!(
        signature.as_ref(),
        decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f",
            "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ))
    );
    assert!(signature.verify(signer.pubkey().as_ref(), b""));
    assert_eq!(signer.to_bytes().as_slice(), keypair);
    let unrelated = ReleaseSigner::generate()?;
    keypair[32..].copy_from_slice(unrelated.pubkey().as_ref());
    assert!(ReleaseSigner::from_bytes(&keypair).is_err());
    assert!(ReleaseSigner::from_bytes(&keypair[..63]).is_err());
    keypair.push(0);
    assert!(ReleaseSigner::from_bytes(&keypair).is_err());
    Ok(())
}

#[test]
fn release_signer_signs_existing_sdk2_transactions() -> Result<()> {
    let signer = ReleaseSigner::generate()?;
    let blockhash = Hash::new_unique();
    let message = Message::new_with_blockhash(&[], Some(&signer.pubkey()), &blockhash);
    let mut transaction = Transaction::new_unsigned(message);
    transaction.try_sign(&[&signer], blockhash)?;
    transaction.verify()?;
    transaction.message.recent_blockhash = Hash::new_unique();
    assert!(transaction.verify().is_err());
    Ok(())
}
