use solana_sdk::{instruction::Instruction, pubkey::Pubkey};
use swig_interface::WithdrawFromSubAccountInstruction as W;
#[test]
fn every_program_exec_withdrawal_preserves_the_v1_context() -> anyhow::Result<()> {
    let c = Pubkey::new_unique();
    let p = Pubkey::new_unique();
    let child = Pubkey::new_unique();
    let wallet = Pubkey::new_unique();
    let source = Pubkey::new_unique();
    let dest = Pubkey::new_unique();
    let token = Pubkey::new_unique();
    let approval = Instruction {
        program_id: Pubkey::new_unique(),
        accounts: vec![],
        data: vec![],
    };
    let variants = [
        W::new_with_program_exec(c, p, approval.clone(), child, wallet, 1, 19)?,
        W::new_with_program_exec_ix_index(c, p, approval.clone(), child, wallet, 1, 19, 4)?,
        W::new_token_with_program_exec(
            c,
            p,
            approval.clone(),
            child,
            wallet,
            source,
            dest,
            token,
            1,
            19,
        )?,
        W::new_token_with_program_exec_ix_index(
            c, p, approval, child, wallet, source, dest, token, 1, 19, 4,
        )?,
    ];
    for (index, ixs) in variants.iter().enumerate() {
        let ix = &ixs[1];
        let mut expected = vec![
            c,
            p,
            child,
            solana_sdk::sysvar::instructions::ID,
            wallet,
            solana_system_interface::program::ID,
        ];
        if index >= 2 {
            expected.extend([source, dest, token]);
        }
        assert_eq!(
            ix.accounts.iter().map(|a| a.pubkey).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(ix.data[16], 3);
        assert_eq!(u64::from_le_bytes(ix.data[8..16].try_into()?), 19);
        if index % 2 == 1 {
            assert!(ix.data[17..].contains(&4));
        }
    }
    Ok(())
}
