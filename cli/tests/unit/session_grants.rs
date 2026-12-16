use crate::*;
use swig_sdk::authority::{
    ed25519::CreateEd25519SessionAuthority, secp256k1::CreateSecp256k1SessionAuthority,
    secp256r1::CreateSecp256r1SessionAuthority,
};
use swig_sdk::IntoBytes;
#[test]
fn grants_keep_identity_and_duration_in_the_creation_record() -> Result<()> {
    for (kind, root, expected) in [
        (
            AuthorityType::Ed25519Session,
            vec![5; 32],
            CreateEd25519SessionAuthority::new([5; 32], [0; 32], 4321)
                .into_bytes()
                .unwrap()
                .to_vec(),
        ),
        (
            AuthorityType::Secp256k1Session,
            vec![6; 64],
            CreateSecp256k1SessionAuthority::new([6; 64], [0; 32], 4321)
                .into_bytes()
                .unwrap()
                .to_vec(),
        ),
        (
            AuthorityType::Secp256r1Session,
            vec![7; 33],
            CreateSecp256r1SessionAuthority::new([7; 33], [0; 32], 4321)
                .into_bytes()
                .unwrap()
                .to_vec(),
        ),
    ] {
        assert_eq!(
            encode_authority_grant(kind, root.clone(), Some(4321))?,
            expected
        );
        assert!(encode_authority_grant(kind, root.clone(), None).is_err());
        assert!(encode_authority_grant(kind, root, Some(0)).is_err());
    }
    assert_eq!(
        encode_authority_grant(AuthorityType::Ed25519, vec![1; 32], None)?,
        vec![1; 32]
    );
    assert!(encode_authority_grant(AuthorityType::Ed25519, vec![1; 32], Some(1)).is_err());
    Ok(())
}
#[test]
fn invalid_grant_is_rejected_before_wallet_construction() {
    let mut ctx = SwigCliContext {
        payer: Keypair::new(),
        session_signer: None,
        session_max_slots: 100,
        config_dir: PathBuf::new(),
        rpc_url: "http://127.0.0.1:1".into(),
        authority: None,
        wallet: None,
        swig_id: None,
        config: SwigConfig::default(),
    };
    let command = Command::AddAuthority {
        authority_type: Some("Ed25519".into()),
        authority: Some("invalid-root".into()),
        authority_kp: Some("invalid-key".into()),
        fee_payer: None,
        id: "test".into(),
        new_authority: Some(Pubkey::new_unique().to_string()),
        new_authority_type: Some("Ed25519Session".into()),
        max_session_slots: None,
        permissions: vec![r#"{"type":"all"}"#.into()],
    };
    let error = commands::run_command_mode(&mut ctx, command).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("positive maximum session duration"),
        "{error}"
    );
    assert!(ctx.wallet.is_none());
}
