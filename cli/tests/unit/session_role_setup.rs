use crate::*;
#[test]
fn every_advertised_family_uses_the_selected_root_and_session_signer() -> Result<()> {
    let root = Keypair::new();
    let payer = Keypair::new();
    let session = Keypair::new();
    let mut ctx = SwigCliContext {
        payer,
        session_signer: Some(session),
        session_max_slots: 456,
        config_dir: PathBuf::new(),
        rpc_url: "http://127.0.0.1:1".into(),
        authority: None,
        wallet: None,
        swig_id: None,
        config: SwigConfig::default(),
    };
    let k1 = LocalSigner::random();
    let k1key = hex::encode(k1.credential().to_bytes());
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let r1 = openssl::ec::EcKey::generate(&group)?;
    let r1key = hex::encode(r1.private_key_to_der()?);
    for (kind, key) in [
        (AuthorityType::Ed25519, root.to_base58_string()),
        (AuthorityType::Ed25519Session, root.to_base58_string()),
        (AuthorityType::Secp256k1, k1key.clone()),
        (AuthorityType::Secp256k1Session, k1key),
        (AuthorityType::Secp256r1, r1key.clone()),
        (AuthorityType::Secp256r1Session, r1key),
    ] {
        let (role, signer) = commands::build_cli_role(&ctx, kind, &key, None)?;
        assert_eq!(role.authority_type(), kind);
        match kind {
            AuthorityType::Ed25519 => assert_eq!(signer.as_ref().unwrap().pubkey(), root.pubkey()),
            AuthorityType::Ed25519Session
            | AuthorityType::Secp256k1Session
            | AuthorityType::Secp256r1Session => {
                let signer = signer.as_ref().unwrap();
                assert_eq!(
                    signer.pubkey(),
                    ctx.session_signer.as_ref().unwrap().pubkey()
                );
                commands::require_session_signer(&ctx, kind)?;
                let target = Pubkey::new_unique();
                let instructions = role.add_authority_instruction(
                    Pubkey::new_unique(),
                    ctx.payer.pubkey(),
                    7,
                    AuthorityType::Ed25519,
                    target.as_ref(),
                    Permission::to_client_actions(vec![Permission::All])?,
                    None,
                )?;
                let message =
                    solana_sdk::message::Message::new(&instructions, Some(&ctx.payer.pubkey()));
                let required =
                    &message.account_keys[..usize::from(message.header.num_required_signatures)];
                assert_eq!(required.len(), 2);
                assert!(required.contains(&ctx.payer.pubkey()));
                assert!(required.contains(&signer.pubkey()));
                assert!(!required.contains(&root.pubkey()));
                let mut transaction = solana_sdk::transaction::Transaction::new_unsigned(message);
                transaction
                    .try_sign(&[&ctx.payer, signer], solana_sdk::hash::Hash::new_unique())?;
                transaction.verify()?;
            },
            _ => assert!(signer.is_none()),
        }
    }
    assert!(commands::build_cli_role(
        &ctx,
        AuthorityType::Ed25519,
        &root.to_base58_string(),
        Some(Pubkey::new_unique())
    )
    .is_err());
    ctx.session_signer = None;
    let (inactive, _) = commands::build_cli_role(
        &ctx,
        AuthorityType::Ed25519Session,
        &root.to_base58_string(),
        None,
    )?;
    assert_eq!(inactive.authority_type(), AuthorityType::Ed25519Session);
    Ok(())
}

#[test]
fn session_mutations_require_a_signer_before_wallet_setup() -> Result<()> {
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
    for kind in ["Ed25519Session", "Secp256k1Session", "Secp256r1Session"] {
        let command = Command::AddAuthority {
            authority_type: Some(kind.into()),
            authority: Some("invalid-root".into()),
            authority_kp: Some("invalid-key".into()),
            fee_payer: None,
            id: "test".into(),
            new_authority: Some(Pubkey::new_unique().to_string()),
            new_authority_type: Some("Ed25519".into()),
            max_session_slots: None,
            permissions: vec![r#"{"type":"all"}"#.into()],
        };
        let error = commands::run_command_mode(&mut ctx, command).unwrap_err();
        assert!(
            error.to_string().contains("require --session-keypair"),
            "{error}"
        );
        assert!(ctx.wallet.is_none());
        assert!(ctx.authority.is_none());
    }
    ctx.config.default_authority.authority_type = "Ed25519Session".into();
    let command = Command::CreateSubAccount {
        authority_type: None,
        authority: None,
        authority_kp: None,
        id: "test".into(),
    };
    let error = commands::run_command_mode(&mut ctx, command).unwrap_err();
    assert!(
        error.to_string().contains("require --session-keypair"),
        "{error}"
    );
    assert!(ctx.wallet.is_none());
    commands::require_session_signer(&ctx, AuthorityType::Ed25519)?;
    Ok(())
}
