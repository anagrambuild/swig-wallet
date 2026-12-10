use solana_sdk::{instruction::Instruction, pubkey::Pubkey};
use swig_interface::SubAccountSignInstruction;
#[test]
fn both_program_exec_variants_keep_child_and_sysvar_positions() -> anyhow::Result<()> {
    let config = Pubkey::new_unique();
    let child = Pubkey::new_unique();
    let payer = Pubkey::new_unique();
    let approval = Instruction {
        program_id: Pubkey::new_unique(),
        accounts: vec![],
        data: vec![],
    };
    let variants = [
        SubAccountSignInstruction::new_with_program_exec(
            config,
            child,
            payer,
            approval.clone(),
            3,
            vec![],
        )?,
        SubAccountSignInstruction::new_with_program_exec_ix_index(
            config,
            child,
            payer,
            approval,
            3,
            vec![],
            0,
        )?,
    ];
    for ixs in variants {
        let ix = &ixs[1];
        assert_eq!(
            ix.accounts.iter().map(|a| a.pubkey).collect::<Vec<_>>(),
            vec![
                config,
                child,
                solana_system_interface::program::ID,
                solana_sdk::sysvar::instructions::ID
            ]
        );
        let payload = 16 + usize::from(u16::from_le_bytes(ix.data[2..4].try_into()?));
        assert_eq!(ix.data[payload], 3);
        assert!(ix.accounts[1].is_writable);
    }
    Ok(())
}
