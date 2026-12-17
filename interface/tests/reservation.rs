use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcPoint, PointConversionForm},
    nid::Nid,
};
use serde::Deserialize;
use solana_sdk::{hash::hashv, pubkey, pubkey::Pubkey};
use swig_interface::reservation::{ReservationAddressOptions, ReservationError, ReservationV1};
use swig_state::{
    authority::{programexec::ProgramExecAuthority, AuthorityType},
    swig::{swig_account_seeds, swig_wallet_address_seeds},
};

const PROGRAM: Pubkey = pubkey!("swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB");
const ED_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

// Independently derived with Node's SHA-256 and @solana/web3.js using `rsv`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReferenceVector {
    authority_type: u16,
    public_key_hex: String,
    package_hex: String,
    commitment_hex: String,
    config: String,
    config_bump: u8,
    deposit: String,
    deposit_bump: u8,
}

#[test]
fn reference_vectors_match_bytes_commitments_and_canonical_addresses(
) -> Result<(), Box<dyn std::error::Error>> {
    let vectors: Vec<ReferenceVector> =
        serde_json::from_str(include_str!("data/reservation-v1.json"))?;
    assert_eq!(vectors.len(), 3);
    for vector in vectors {
        let authority = AuthorityType::try_from(vector.authority_type)
            .map_err(|error| format!("invalid fixture authority: {error:?}"))?;
        let key = hex::decode(vector.public_key_hex)?;
        let package = ReservationV1::new(PROGRAM, authority, &key, Default::default())?;
        let addresses = package.addresses()?;
        assert_eq!(
            hex::encode(package.package_bytes.as_slice()),
            vector.package_hex
        );
        assert_eq!(hex::encode(addresses.commitment), vector.commitment_hex);
        assert_eq!(addresses.swig_address.to_string(), vector.config);
        assert_eq!(addresses.swig_bump, vector.config_bump);
        assert_eq!(addresses.wallet_address.to_string(), vector.deposit);
        assert_eq!(addresses.wallet_bump, vector.deposit_bump);
        assert_eq!(
            ReservationV1::from_bytes(package.package_bytes.as_slice(), PROGRAM)?,
            package
        );
        assert_eq!(
            package.package_bytes.as_slice().len(),
            if vector.authority_type == 1 { 99 } else { 100 }
        );
        let legacy =
            Pubkey::find_program_address(&swig_account_seeds(&addresses.commitment), &PROGRAM);
        assert_ne!(addresses.swig_address, legacy.0);
    }
    Ok(())
}

#[test]
fn account_indices_and_custom_salts_have_the_exact_mapping(
) -> Result<(), Box<dyn std::error::Error>> {
    let default = ReservationV1::new(PROGRAM, AuthorityType::Ed25519, &ED_KEY, Default::default())?;
    for index in [0, 1, 255, 256, u32::MAX] {
        let package = ReservationV1::new(
            PROGRAM,
            AuthorityType::Ed25519,
            &ED_KEY,
            ReservationAddressOptions::AccountIndex(index),
        )?;
        let mut salt = [0; 32];
        salt[28..].copy_from_slice(&index.to_le_bytes());
        assert_eq!(&package.package_bytes.as_slice()[33..65], &salt);
        assert_eq!(
            package,
            ReservationV1::new(
                PROGRAM,
                AuthorityType::Ed25519,
                &ED_KEY,
                ReservationAddressOptions::Salt(salt),
            )?
        );
        if index == 0 {
            assert_eq!(package, default);
        } else {
            assert_ne!(
                package.addresses()?.wallet_address,
                default.addresses()?.wallet_address
            );
        }
    }
    let mut salt = [0xa5; 32];
    salt[28..].copy_from_slice(&7u32.to_le_bytes());
    let package = ReservationV1::new(
        PROGRAM,
        AuthorityType::Ed25519,
        &ED_KEY,
        ReservationAddressOptions::Salt(salt),
    )?;
    assert_eq!(&package.package_bytes.as_slice()[33..65], &salt);
    assert_eq!(
        ReservationV1::from_bytes(package.package_bytes.as_slice(), PROGRAM)?,
        package
    );
    Ok(())
}

#[test]
fn sec1_encodings_normalize_to_the_same_package() -> Result<(), Box<dyn std::error::Error>> {
    let vectors: Vec<ReferenceVector> =
        serde_json::from_str(include_str!("data/reservation-v1.json"))?;
    for vector in vectors.into_iter().filter(|v| v.authority_type != 1) {
        let authority = AuthorityType::try_from(vector.authority_type)
            .map_err(|error| format!("invalid fixture authority: {error:?}"))?;
        let compressed = hex::decode(vector.public_key_hex)?;
        let group = EcGroup::from_curve_name(if authority == AuthorityType::Secp256k1 {
            Nid::SECP256K1
        } else {
            Nid::X9_62_PRIME256V1
        })?;
        let mut context = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, &compressed, &mut context)?;
        let uncompressed =
            point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
        let expected = ReservationV1::new(PROGRAM, authority, &compressed, Default::default())?;
        assert_eq!(
            ReservationV1::new(PROGRAM, authority, &uncompressed, Default::default())?,
            expected
        );
        if authority == AuthorityType::Secp256k1 {
            assert_eq!(
                ReservationV1::new(PROGRAM, authority, &uncompressed[1..], Default::default())?,
                expected
            );
        }
        // Imports must already be canonical, even when constructors accept SEC1.
        let expanded = [&expected.package_bytes.as_slice()[..67], &uncompressed].concat();
        assert!(matches!(
            ReservationV1::from_bytes(&expanded, PROGRAM),
            Err(ReservationError::InvalidPackage)
        ));
    }
    Ok(())
}

#[test]
fn malformed_packages_are_rejected_at_the_encoding_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    let vectors: Vec<ReferenceVector> =
        serde_json::from_str(include_str!("data/reservation-v1.json"))?;
    for vector in vectors {
        let bytes = hex::decode(vector.package_hex)?;
        for length in 0..bytes.len() {
            assert!(
                matches!(
                    ReservationV1::from_bytes(&bytes[..length], PROGRAM),
                    Err(ReservationError::InvalidPackage)
                ),
                "accepted length {length}"
            );
        }
        for extra in [1, 2, 8, 100] {
            let padded = [bytes.clone(), vec![0; extra]].concat();
            assert!(matches!(
                ReservationV1::from_bytes(&padded, PROGRAM),
                Err(ReservationError::InvalidPackage)
            ));
        }
        for version in [0, 2, 255] {
            let mut bad = bytes.clone();
            bad[0] = version;
            assert!(matches!(
                ReservationV1::from_bytes(&bad, PROGRAM),
                Err(ReservationError::InvalidPackage)
            ));
        }
        for tag in [0u16, 2, 4, 6, 7, 8, 0x101, 0x300, u16::MAX] {
            let mut bad = bytes.clone();
            bad[65..67].copy_from_slice(&tag.to_le_bytes());
            assert!(matches!(
                ReservationV1::from_bytes(&bad, PROGRAM),
                Err(ReservationError::InvalidPackage)
            ));
        }
        assert!(matches!(
            ReservationV1::from_bytes(&bytes, Pubkey::new_from_array([9; 32])),
            Err(ReservationError::WrongProgram)
        ));
        // Parsing operates on bytes, without an alignment requirement.
        let unaligned = [&[0], bytes.as_slice()].concat();
        assert_eq!(
            ReservationV1::from_bytes(&unaligned[1..], PROGRAM)?
                .package_bytes
                .as_slice(),
            bytes
        );
    }
    Ok(())
}

#[test]
fn unsupported_owners_and_invalid_keys_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    for authority in [
        AuthorityType::Ed25519Session,
        AuthorityType::Secp256k1Session,
        AuthorityType::Secp256r1Session,
        AuthorityType::ProgramExecSession,
    ] {
        assert!(matches!(
            ReservationV1::new(PROGRAM, authority, &ED_KEY, Default::default()),
            Err(ReservationError::UnsupportedAuthority)
        ));
    }
    for authority in [
        AuthorityType::Ed25519,
        AuthorityType::Secp256k1,
        AuthorityType::Secp256r1,
    ] {
        for key in [vec![], vec![0; 20], vec![0; 31], vec![0; 34], vec![0; 66]] {
            assert!(matches!(
                ReservationV1::new(PROGRAM, authority, &key, Default::default()),
                Err(ReservationError::InvalidPublicKey)
            ));
        }
    }
    // The derived PDA is off curve, so it cannot be a direct Ed25519 owner.
    let off_curve = Pubkey::find_program_address(&[b"owner"], &PROGRAM).0;
    assert!(matches!(
        ReservationV1::new(
            PROGRAM,
            AuthorityType::Ed25519,
            off_curve.as_ref(),
            Default::default()
        ),
        Err(ReservationError::InvalidPublicKey)
    ));
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut noncanonical_identity = [255; 32];
    noncanonical_identity[0] = 0xee;
    noncanonical_identity[31] = 0x7f;
    for key in [[0; 32], identity, noncanonical_identity] {
        assert!(matches!(
            ReservationV1::new(PROGRAM, AuthorityType::Ed25519, &key, Default::default()),
            Err(ReservationError::InvalidPublicKey)
        ));
    }
    for authority in [AuthorityType::Secp256k1, AuthorityType::Secp256r1] {
        for prefix in [0, 1, 2, 3, 4, 6, 7, 255] {
            let mut key = [255; 33];
            key[0] = prefix;
            assert!(matches!(
                ReservationV1::new(PROGRAM, authority, &key, Default::default()),
                Err(ReservationError::InvalidPublicKey)
            ));
            let mut bytes = vec![1];
            bytes.extend_from_slice(PROGRAM.as_ref());
            bytes.extend_from_slice(&[0; 32]);
            bytes.extend_from_slice(&(authority as u16).to_le_bytes());
            bytes.extend_from_slice(&key);
            assert!(matches!(
                ReservationV1::from_bytes(&bytes, PROGRAM),
                Err(ReservationError::InvalidPackage)
            ));
        }
    }
    Ok(())
}

#[test]
fn commitment_binds_program_salt_owner_and_type() -> Result<(), Box<dyn std::error::Error>> {
    let base = ReservationV1::new(PROGRAM, AuthorityType::Ed25519, &ED_KEY, Default::default())?;
    let other_program = ReservationV1::new(
        Pubkey::new_from_array([9; 32]),
        AuthorityType::Ed25519,
        &ED_KEY,
        Default::default(),
    )?;
    let other_salt = ReservationV1::new(
        PROGRAM,
        AuthorityType::Ed25519,
        &ED_KEY,
        ReservationAddressOptions::AccountIndex(1),
    )?;
    let mut negated_owner = ED_KEY;
    negated_owner[31] ^= 0x80;
    let other_owner = ReservationV1::new(
        PROGRAM,
        AuthorityType::Ed25519,
        &negated_owner,
        Default::default(),
    )?;
    for changed in [other_program, other_salt, other_owner] {
        assert_ne!(
            base.addresses()?.commitment,
            changed.addresses()?.commitment
        );
        assert_ne!(
            base.addresses()?.wallet_address,
            changed.addresses()?.wallet_address
        );
    }
    // x=6 with even y is valid on both curves: changing only the authority tag
    // must still commit to a different owner type and address.
    let mut key = [0; 33];
    key[0] = 2;
    key[32] = 6;
    let k1 = ReservationV1::new(PROGRAM, AuthorityType::Secp256k1, &key, Default::default())?;
    let r1 = ReservationV1::new(PROGRAM, AuthorityType::Secp256r1, &key, Default::default())?;
    assert_ne!(k1.addresses()?.commitment, r1.addresses()?.commitment);
    assert_ne!(
        k1.addresses()?.wallet_address,
        r1.addresses()?.wallet_address
    );
    Ok(())
}

#[test]
fn activation_builder_matches_idl_account_contract_and_validates_public_bytes(
) -> Result<(), Box<dyn std::error::Error>> {
    let reservation =
        ReservationV1::new(PROGRAM, AuthorityType::Ed25519, &ED_KEY, Default::default())?;
    let payer = Pubkey::new_unique();
    let (ix, a) = reservation.create_instruction(payer)?;
    assert_eq!(a, reservation.addresses()?);
    assert_eq!(ix.data[..2], 24u16.to_le_bytes());
    assert_eq!(ix.data[2..], reservation.package_bytes);
    assert_eq!(
        ix.accounts.iter().map(|m| m.pubkey).collect::<Vec<_>>(),
        vec![
            a.swig_address,
            payer,
            a.wallet_address,
            solana_system_interface::program::ID
        ]
    );
    let idl: serde_json::Value = serde_json::from_str(include_str!("../../program/idl.json"))?;
    let entry = idl["instructions"]
        .as_array()
        .ok_or("instructions missing")?
        .iter()
        .find(|i| i["name"] == "CreateReservedV1")
        .ok_or("activation missing from IDL")?;
    assert_eq!(entry["discriminant"]["value"], 24);
    let accounts = entry["accounts"].as_array().ok_or("accounts missing")?;
    assert_eq!(accounts.len(), ix.accounts.len());
    for (idl, meta) in accounts.iter().zip(&ix.accounts) {
        assert_eq!(idl["isMut"], meta.is_writable);
        assert_eq!(idl["isSigner"], meta.is_signer);
    }
    let mut malformed = reservation;
    malformed.package_bytes.push(0);
    assert!(matches!(
        malformed.create_instruction(payer),
        Err(ReservationError::InvalidPackage)
    ));
    assert!(matches!(
        malformed.addresses(),
        Err(ReservationError::InvalidPackage)
    ));
    Ok(())
}

#[test]
fn program_exec_owners_have_exact_bytes_addresses_and_canonical_encoding(
) -> Result<(), Box<dyn std::error::Error>> {
    let owner_program = pubkey!("BXAu5ZWHnGun2XZjUZ9nqwiZ5dNVmofPGYdMC4rx4qLV");
    let prefix = [1, 2, 3, 4, 5, 6, 7, 8];
    let identity = ProgramExecAuthority::create_authority_data(&owner_program.to_bytes(), &prefix);
    assert_eq!(identity.len(), 80);
    let salt = [5; 32];
    let reservation = ReservationV1::new(
        PROGRAM,
        AuthorityType::ProgramExec,
        &identity,
        ReservationAddressOptions::Salt(salt),
    )?;
    let mut expected = vec![1];
    expected.extend_from_slice(PROGRAM.as_ref());
    expected.extend_from_slice(&salt);
    expected.extend_from_slice(&7u16.to_le_bytes());
    expected.extend_from_slice(&identity);
    assert_eq!(reservation.package_bytes, expected);
    assert_eq!(reservation.package_bytes.len(), 147);
    assert_eq!(ReservationV1::from_bytes(&expected, PROGRAM)?, reservation);

    let addresses = reservation.addresses()?;
    let commitment = hashv(&[b"rsv", &expected]).to_bytes();
    let (config, config_bump) = Pubkey::find_program_address(&[b"rsv", &commitment], &PROGRAM);
    let (wallet, wallet_bump) =
        Pubkey::find_program_address(&swig_wallet_address_seeds(config.as_ref()), &PROGRAM);
    assert_eq!(addresses.commitment, commitment);
    assert_eq!(
        (addresses.swig_address, addresses.swig_bump),
        (config, config_bump)
    );
    assert_eq!(
        (addresses.wallet_address, addresses.wallet_bump),
        (wallet, wallet_bump)
    );

    // Each part of the program owner moves the address.
    for other in [
        ProgramExecAuthority::create_authority_data(&[9; 32], &prefix),
        ProgramExecAuthority::create_authority_data(&owner_program.to_bytes(), &prefix[..7]),
        ProgramExecAuthority::create_authority_data(&owner_program.to_bytes(), &[]),
        ProgramExecAuthority::create_authority_data(&owner_program.to_bytes(), &[0xab; 40]),
    ] {
        let other = ReservationV1::new(
            PROGRAM,
            AuthorityType::ProgramExec,
            &other,
            ReservationAddressOptions::Salt(salt),
        )?;
        assert_ne!(other.addresses()?.wallet_address, addresses.wallet_address);
    }

    // Non-canonical encodings are refused by the constructor and on import.
    let mut invalid = Vec::new();
    for program in [PROGRAM, Pubkey::default()] {
        let mut identity = identity.clone();
        identity[..32].copy_from_slice(program.as_ref());
        invalid.push(identity);
    }
    for prefix_len in [41, 80, 255] {
        let mut identity = identity.clone();
        identity[32] = prefix_len;
        invalid.push(identity);
    }
    for offset in (33..40).chain(48..80) {
        let mut identity = identity.clone();
        identity[offset] = 1;
        invalid.push(identity);
    }
    invalid.extend([vec![], vec![0; 32], identity[..79].to_vec(), {
        let mut long = identity.clone();
        long.push(0);
        long
    }]);
    for identity in invalid {
        assert!(matches!(
            ReservationV1::new(
                PROGRAM,
                AuthorityType::ProgramExec,
                &identity,
                Default::default()
            ),
            Err(ReservationError::InvalidPublicKey)
        ));
        let mut bytes = expected[..67].to_vec();
        bytes.extend_from_slice(&identity);
        assert!(matches!(
            ReservationV1::from_bytes(&bytes, PROGRAM),
            Err(ReservationError::InvalidPackage)
        ));
    }
    Ok(())
}
