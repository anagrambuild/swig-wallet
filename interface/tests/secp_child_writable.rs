use solana_sdk::pubkey::Pubkey;
use swig_interface::SubAccountSignInstruction;
#[test]
fn both_secp_child_builders_request_writable_replay_state() -> anyhow::Result<()> {
    let config = Pubkey::new_unique();
    let child = Pubkey::new_unique();
    let k1 = SubAccountSignInstruction::new_with_secp256k1_authority(
        config,
        child,
        |_| [0; 65],
        1,
        1,
        0,
        vec![],
    )?;
    let r1 = SubAccountSignInstruction::new_with_secp256r1_authority(
        config,
        child,
        |_| [0; 64],
        1,
        1,
        0,
        vec![],
        &[2; 33],
    )?;
    for ix in [&k1, &r1[1]] {
        assert_eq!(ix.accounts[0].pubkey, config);
        assert!(ix.accounts[0].is_writable);
        assert!(!ix.accounts[0].is_signer);
    }
    Ok(())
}
