use crate::*;
#[test]
fn mismatched_ed25519_identity_is_rejected_before_network_work() {
    let root = Keypair::new();
    let selected = Keypair::new();
    let payer = Keypair::new();
    let mut ctx = SwigCliContext {
        payer: payer.insecure_clone(),
        session_signer: None,
        session_max_slots: 100,
        config_dir: PathBuf::new(),
        rpc_url: "http://127.0.0.1:1".into(),
        authority: None,
        wallet: None,
        swig_id: None,
        config: SwigConfig::default(),
    };
    let error = commands::create_swig_instance(
        &mut ctx,
        [1; 32],
        AuthorityType::Ed25519,
        selected.pubkey().to_string(),
        root.to_base58_string(),
        Some(payer.to_base58_string()),
    )
    .unwrap_err();
    assert!(error.to_string().contains("does not match"));
    assert!(ctx.wallet.is_none());
    assert!(ctx.authority.is_none());
    assert_eq!(ctx.payer.pubkey(), payer.pubkey());
}
