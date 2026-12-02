use solana_sdk::{hash::Hash, message::v0, pubkey::Pubkey};
use swig_interface::{program_id, ToggleSubAccountInstruction, WithdrawFromSubAccountInstruction};

#[test]
fn v1_secp_builders_preserve_fee_payer_privileges_when_compiled() -> anyhow::Result<()> {
    let config = Pubkey::new_unique();
    let payer = Pubkey::new_unique();
    let child = Pubkey::new_unique();
    let wallet = Pubkey::new_unique();
    let child_token = Pubkey::new_unique();
    let wallet_token = Pubkey::new_unique();
    let token_program = Pubkey::new_unique();
    let public_key = [2; 33];
    let calls = [
        vec![
            WithdrawFromSubAccountInstruction::new_with_secp256k1_authority(
                config,
                payer,
                |_| [0; 65],
                10,
                1,
                child,
                wallet,
                0,
                9,
            )?,
        ],
        vec![
            WithdrawFromSubAccountInstruction::new_token_with_secp256k1_authority(
                config,
                payer,
                |_| [0; 65],
                10,
                1,
                child,
                wallet,
                child_token,
                wallet_token,
                token_program,
                0,
                9,
            )?,
        ],
        WithdrawFromSubAccountInstruction::new_with_secp256r1_authority(
            config,
            payer,
            |_| [0; 64],
            10,
            1,
            child,
            wallet,
            0,
            9,
            &public_key,
        )?,
        WithdrawFromSubAccountInstruction::new_token_with_secp256r1_authority(
            config,
            payer,
            |_| [0; 64],
            10,
            1,
            child,
            wallet,
            child_token,
            wallet_token,
            token_program,
            0,
            9,
            &public_key,
        )?,
        vec![ToggleSubAccountInstruction::new_with_secp256k1_authority(
            config,
            payer,
            |_| [0; 65],
            10,
            1,
            child,
            0,
            1,
            true,
        )?],
        ToggleSubAccountInstruction::new_with_secp256r1_authority(
            config,
            payer,
            |_| [0; 64],
            10,
            1,
            child,
            0,
            1,
            true,
            &public_key,
        )?,
    ];
    for instructions in calls {
        let instruction = instructions
            .iter()
            .find(|ix| ix.program_id == program_id())
            .unwrap();
        let payer_meta = instruction
            .accounts
            .iter()
            .find(|meta| meta.pubkey == payer)
            .unwrap();
        assert!(payer_meta.is_signer);
        assert!(payer_meta.is_writable);
        let message = v0::Message::try_compile(&payer, &instructions, &[], Hash::default())?;
        assert_eq!(message.account_keys.first(), Some(&payer));
        assert_eq!(message.header.num_required_signatures, 1);
        assert_eq!(message.header.num_readonly_signed_accounts, 0);
    }
    Ok(())
}
