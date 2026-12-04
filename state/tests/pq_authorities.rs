//! Cryptographic end-to-end tests for post-quantum authorities:
//! Falcon-512, Winternitz (rotate-on-sign), XMSS (256-leaf bitmap), and ML-DSA-44.

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use swig_state::{
    authority::{
        falcon512::{
            CreateFalcon512SessionAuthority, Falcon512Authority, Falcon512SessionAuthority,
            FALCON512_DOMAIN,
        },
        mldsa44::{
            CreateMlDsa44SessionAuthority, MlDsa44Authority, MlDsa44SessionAuthority,
            MLDSA44_DOMAIN,
        },
        pq::hash_pq_payload,
        winternitz::{
            CreateWinternitzSessionAuthority, WinternitzAuthority, WinternitzSessionAuthority,
            WINTERNITZ_DOMAIN,
        },
        xmss::{CreateXmssSessionAuthority, XmssAuthority, XmssSessionAuthority, XMSS_DOMAIN},
        Authority, AuthorityInfo, AuthorityType,
    },
    IntoBytes, Transmutable, TransmutableMut,
};

#[test]
fn test_falcon512_authority_auth_and_replay_protection() {
    let (pk, sk) = falcon512::keypair();
    let pk_bytes = pk.as_bytes();
    assert_eq!(pk_bytes.len(), 897);

    let mut buf = vec![0u8; Falcon512Authority::LEN];
    Falcon512Authority::set_into_bytes(pk_bytes, &mut buf).expect("prepare falcon512 pubkey");
    let auth = unsafe { Falcon512Authority::load_mut_unchecked(&mut buf).unwrap() };

    assert_eq!(auth.authority_type(), AuthorityType::Falcon512);
    assert!(auth.match_data(pk_bytes));
    assert_eq!(auth.signature_odometer(), Some(0));

    let role_id = 7u32;
    let slot = 1_000u64;
    let counter = 1u32;
    let data_payload = b"test-falcon-payload";
    let digest = hash_pq_payload(
        FALCON512_DOMAIN,
        role_id,
        data_payload,
        &[],
        slot,
        &counter.to_le_bytes(),
    )
    .unwrap();

    let sig = falcon512::detached_sign(&digest, &sk);
    let mut padded_sig = [0u8; 666];
    padded_sig[..sig.as_bytes().len()].copy_from_slice(sig.as_bytes());
    let mut authority_payload = Vec::new();
    authority_payload.extend_from_slice(&slot.to_le_bytes());
    authority_payload.extend_from_slice(&counter.to_le_bytes());
    authority_payload.extend_from_slice(&padded_sig);

    // Wrong role_id must fail.
    assert!(auth
        .authenticate_with_role_id(
            role_id + 1,
            &[],
            &authority_payload,
            data_payload,
            slot + 10
        )
        .is_err());

    // Valid authentication succeeds and increments odometer.
    auth.authenticate_with_role_id(role_id, &[], &authority_payload, data_payload, slot + 10)
        .expect("valid falcon512 signature should succeed");
    assert_eq!(auth.signature_odometer(), Some(1));

    // Replaying the same payload fails.
    assert!(auth
        .authenticate_with_role_id(role_id, &[], &authority_payload, data_payload, slot + 10)
        .is_err());

    // Expired slot fails.
    let counter2 = 2u32;
    let digest2 = hash_pq_payload(
        FALCON512_DOMAIN,
        role_id,
        data_payload,
        &[],
        slot,
        &counter2.to_le_bytes(),
    )
    .unwrap();
    let sig2 = falcon512::detached_sign(&digest2, &sk);
    let mut padded_sig2 = [0u8; 666];
    padded_sig2[..sig2.as_bytes().len()].copy_from_slice(sig2.as_bytes());
    let mut payload2 = Vec::new();
    payload2.extend_from_slice(&slot.to_le_bytes());
    payload2.extend_from_slice(&counter2.to_le_bytes());
    payload2.extend_from_slice(&padded_sig2);
    assert!(auth
        .authenticate_with_role_id(role_id, &[], &payload2, data_payload, slot + 5_000)
        .is_err());
}

#[test]
fn test_falcon512_session_authority_lifecycle() {
    let (pk, _sk) = falcon512::keypair();
    let create =
        CreateFalcon512SessionAuthority::new(pk.as_bytes().try_into().unwrap(), [1u8; 32], 500);
    let mut buf = vec![0u8; Falcon512SessionAuthority::LEN];
    Falcon512SessionAuthority::set_into_bytes(create.into_bytes().unwrap(), &mut buf).unwrap();
    let auth = unsafe { Falcon512SessionAuthority::load_mut_unchecked(&mut buf).unwrap() };

    assert!(auth.session_based());
    auth.start_session([2u8; 32], 100, 200).unwrap();
    assert_eq!(auth.current_session_expiration, 300);
    // Reusing the same session key is rejected.
    assert!(auth.start_session([2u8; 32], 100, 200).is_err());
}

#[test]
fn test_winternitz_authority_rotate_on_sign() {
    let dir = tempfile::tempdir().unwrap();
    let mut signer1 = solana_winternitz::SigningKey::create(dir.path().join("k1.key")).unwrap();
    let mut signer2 = solana_winternitz::SigningKey::create(dir.path().join("k2.key")).unwrap();
    let signer3 = solana_winternitz::SigningKey::create(dir.path().join("k3.key")).unwrap();

    let pk1 = signer1.verifying_key().to_bytes();
    let pk2 = signer2.verifying_key().to_bytes();
    let pk3 = signer3.verifying_key().to_bytes();

    let mut buf = vec![0u8; WinternitzAuthority::LEN];
    WinternitzAuthority::set_into_bytes(&pk1, &mut buf).unwrap();
    let auth = unsafe { WinternitzAuthority::load_mut_unchecked(&mut buf).unwrap() };
    assert_eq!(auth.authority_type(), AuthorityType::Winternitz);
    assert!(auth.match_data(&pk1));

    // Auth #1: sign with k1, rotate on-chain pubkey to k2.
    let role_id = 3u32;
    let slot = 500u64;
    let data_payload = b"winternitz-tx-1";
    let digest1 =
        hash_pq_payload(WINTERNITZ_DOMAIN, role_id, data_payload, &[], slot, &pk2).unwrap();
    let sig1 = signer1.sign(&digest1).unwrap();

    let mut payload1 = Vec::new();
    payload1.extend_from_slice(&slot.to_le_bytes());
    payload1.extend_from_slice(&pk2);
    payload1.extend_from_slice(&sig1.to_bytes());

    assert!(auth
        .authenticate_with_role_id(role_id + 1, &[], &payload1, data_payload, slot + 5)
        .is_err());
    auth.authenticate_with_role_id(role_id, &[], &payload1, data_payload, slot + 5)
        .expect("winternitz auth #1 should succeed and rotate");
    assert!(auth.match_data(&pk2));

    // Replaying payload1 now fails because on-chain key rotated to pk2.
    assert!(auth
        .authenticate_with_role_id(role_id, &[], &payload1, data_payload, slot + 5)
        .is_err());

    // Auth #2: sign with k2, rotate on-chain pubkey to k3.
    let data_payload2 = b"winternitz-tx-2";
    let digest2 = hash_pq_payload(
        WINTERNITZ_DOMAIN,
        role_id,
        data_payload2,
        &[],
        slot + 10,
        &pk3,
    )
    .unwrap();
    let sig2 = signer2.sign(&digest2).unwrap();

    let mut payload2 = Vec::new();
    payload2.extend_from_slice(&(slot + 10).to_le_bytes());
    payload2.extend_from_slice(&pk3);
    payload2.extend_from_slice(&sig2.to_bytes());

    auth.authenticate_with_role_id(role_id, &[], &payload2, data_payload2, slot + 15)
        .expect("winternitz auth #2 should succeed and rotate to k3");
    assert!(auth.match_data(&pk3));
}

#[test]
fn test_xmss_authority_leaf_bitmap_and_replay_protection() {
    let dir = tempfile::tempdir().unwrap();
    let mut signer = solana_xmss::SigningKey::create(dir.path().join("tree.key")).unwrap();
    let pk = signer.verifying_key().to_bytes();

    let mut buf = vec![0u8; XmssAuthority::LEN];
    XmssAuthority::set_into_bytes(&pk, &mut buf).unwrap();
    let auth = unsafe { XmssAuthority::load_mut_unchecked(&mut buf).unwrap() };
    assert_eq!(auth.authority_type(), AuthorityType::Xmss);
    assert!(auth.match_data(&pk));

    // Leaf 0
    let role_id = 4u32;
    let slot = 100u64;
    let msg1 = b"xmss-msg-1";
    let digest1 = hash_pq_payload(XMSS_DOMAIN, role_id, msg1, &[], slot, &[]).unwrap();
    let sig1 = signer.sign(&digest1).unwrap();

    let mut payload1 = Vec::new();
    payload1.extend_from_slice(&slot.to_le_bytes());
    payload1.extend_from_slice(&sig1.to_bytes());

    assert!(auth
        .authenticate_with_role_id(role_id + 1, &[], &payload1, msg1, slot + 1)
        .is_err());
    auth.authenticate_with_role_id(role_id, &[], &payload1, msg1, slot + 1)
        .expect("xmss leaf 0 should succeed");

    // Replaying leaf 0 must fail.
    assert!(auth
        .authenticate_with_role_id(role_id, &[], &payload1, msg1, slot + 1)
        .is_err());

    // Leaf 1 succeeds.
    let msg2 = b"xmss-msg-2";
    let digest2 = hash_pq_payload(XMSS_DOMAIN, role_id, msg2, &[], slot + 2, &[]).unwrap();
    let sig2 = signer.sign(&digest2).unwrap();

    let mut payload2 = Vec::new();
    payload2.extend_from_slice(&(slot + 2).to_le_bytes());
    payload2.extend_from_slice(&sig2.to_bytes());

    auth.authenticate_with_role_id(role_id, &[], &payload2, msg2, slot + 3)
        .expect("xmss leaf 1 should succeed");
}

#[test]
fn test_mldsa44_authority_auth_and_replay_protection() {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    let pk_bytes = pk.into_bytes();
    assert_eq!(pk_bytes.len(), 1312);

    let mut buf = vec![0u8; MlDsa44Authority::LEN];
    MlDsa44Authority::set_into_bytes(&pk_bytes, &mut buf).unwrap();
    let auth = unsafe { MlDsa44Authority::load_mut_unchecked(&mut buf).unwrap() };
    assert_eq!(auth.authority_type(), AuthorityType::MlDsa44);
    assert!(auth.match_data(&pk_bytes));
    assert_eq!(auth.signature_odometer(), Some(0));

    let role_id = 9u32;
    let slot = 2_000u64;
    let counter = 1u32;
    let data_payload = b"mldsa44-payload";
    let digest = hash_pq_payload(
        MLDSA44_DOMAIN,
        role_id,
        data_payload,
        &[],
        slot,
        &counter.to_le_bytes(),
    )
    .unwrap();

    let sig = sk.try_sign(&digest, &[]).unwrap();
    assert_eq!(sig.len(), 2420);

    let mut authority_payload = Vec::new();
    authority_payload.extend_from_slice(&slot.to_le_bytes());
    authority_payload.extend_from_slice(&counter.to_le_bytes());
    authority_payload.extend_from_slice(&sig);

    assert!(auth
        .authenticate_with_role_id(
            role_id + 1,
            &[],
            &authority_payload,
            data_payload,
            slot + 10
        )
        .is_err());
    auth.authenticate_with_role_id(role_id, &[], &authority_payload, data_payload, slot + 10)
        .expect("valid ml-dsa-44 signature should succeed");
    assert_eq!(auth.signature_odometer(), Some(1));

    // Replaying the same payload fails.
    assert!(auth
        .authenticate_with_role_id(role_id, &[], &authority_payload, data_payload, slot + 10)
        .is_err());

    // Session authority creation sanity check.
    let create = CreateMlDsa44SessionAuthority::new(pk_bytes, [9u8; 32], 1000);
    let mut sbuf = vec![0u8; MlDsa44SessionAuthority::LEN];
    MlDsa44SessionAuthority::set_into_bytes(create.into_bytes().unwrap(), &mut sbuf).unwrap();
    let sauth = unsafe { MlDsa44SessionAuthority::load_mut_unchecked(&mut sbuf).unwrap() };
    assert!(sauth.session_based());

    let create_w = CreateWinternitzSessionAuthority::new([0u8; 41], [9u8; 32], 1000);
    assert_eq!(
        create_w.into_bytes().unwrap().len(),
        CreateWinternitzSessionAuthority::LEN
    );
    let create_x = CreateXmssSessionAuthority::new([0u8; 41], [9u8; 32], 1000);
    assert_eq!(
        create_x.into_bytes().unwrap().len(),
        CreateXmssSessionAuthority::LEN
    );
}
