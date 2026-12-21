use crate::*;
#[test]
fn both_parsers_expand_compressed_keys_without_losing_parity() -> Result<()> {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1)?;
    let key = openssl::ec::EcKey::generate(&group)?;
    let mut ctx = openssl::bn::BigNumContext::new()?;
    let compressed = key.public_key().to_bytes(
        &group,
        openssl::ec::PointConversionForm::COMPRESSED,
        &mut ctx,
    )?;
    let expanded = key.public_key().to_bytes(
        &group,
        openssl::ec::PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    for kind in [AuthorityType::Secp256k1, AuthorityType::Secp256k1Session] {
        for encoded in [&compressed[..], &expanded[..], &expanded[1..]] {
            assert_eq!(
                format_authority(&hex::encode(encoded), &kind)?,
                expanded[1..]
            );
            assert_eq!(
                interactive::format_authority(&hex::encode(encoded), &kind)?,
                expanded[1..]
            );
        }
        assert!(format_authority("02ffff", &kind).is_err());
    }
    let mut opposite = compressed;
    opposite[0] ^= 1;
    assert_ne!(
        format_authority(&hex::encode(opposite), &AuthorityType::Secp256k1)?,
        expanded[1..]
    );
    Ok(())
}
