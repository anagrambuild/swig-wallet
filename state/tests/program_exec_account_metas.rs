use core::mem::MaybeUninit;
use pinocchio::{account_info::AccountInfo, sysvars::instructions::INSTRUCTIONS_ID};
use swig_state::{authority::programexec::program_exec_authenticate, SwigAuthenticateError};

#[test]
fn preceding_instruction_uses_its_meta_count_instead_of_its_data_prefix() {
    let config = [3; 32];
    let wallet = [4; 32];
    let program = [5; 32];
    for count in 0u16..=2 {
        for prefix_len in 0..=1 {
            // Canonical instructions sysvar: two instruction offsets, then
            // count/flags+keys/program/data for each instruction and current index.
            let mut sysvar = vec![2, 0, 6, 0, 0, 0];
            sysvar.extend_from_slice(&count.to_le_bytes());
            for key in [config, wallet].iter().take(usize::from(count)) {
                sysvar.push(0);
                sysvar.extend_from_slice(key);
            }
            sysvar.extend_from_slice(&program);
            sysvar.extend_from_slice(&u16::try_from(prefix_len).unwrap().to_le_bytes());
            sysvar.extend_from_slice(&[7][..prefix_len]);
            let second_offset = u16::try_from(sysvar.len()).unwrap();
            sysvar[4..6].copy_from_slice(&second_offset.to_le_bytes());
            sysvar.extend_from_slice(&[0; 36]);
            sysvar.extend_from_slice(&1u16.to_le_bytes());
            let mut storage = vec![0u64; 5000];
            let bytes = unsafe {
                core::slice::from_raw_parts_mut(
                    storage.as_mut_ptr().cast::<u8>(),
                    storage.len() * 8,
                )
            };
            bytes[..8].copy_from_slice(&3u64.to_le_bytes());
            let mut offset = 8;
            for (key, data) in [
                (INSTRUCTIONS_ID, sysvar.as_slice()),
                (config, &[]),
                (wallet, &[]),
            ] {
                bytes[offset] = u8::MAX;
                bytes[offset + 8..offset + 40].copy_from_slice(&key);
                bytes[offset + 80..offset + 88]
                    .copy_from_slice(&u64::try_from(data.len()).unwrap().to_le_bytes());
                bytes[offset + 88..offset + 88 + data.len()].copy_from_slice(data);
                offset = (offset + 88 + data.len() + 10_240).next_multiple_of(8) + 8;
            }
            let mut uninit = [const { MaybeUninit::uninit() }; 3];
            let (_, loaded, _) =
                unsafe { pinocchio::entrypoint::deserialize(bytes.as_mut_ptr(), &mut uninit) };
            assert_eq!(loaded, 3);
            let accounts = unsafe {
                core::slice::from_raw_parts(uninit.as_ptr().cast::<AccountInfo>(), loaded)
            };
            let result =
                program_exec_authenticate(accounts, 0, 1, 2, &program, &[7; 40], prefix_len, None);
            assert_eq!(
                result,
                if count == 2 {
                    Ok(())
                } else {
                    Err(
                        SwigAuthenticateError::PermissionDeniedProgramExecInvalidInstructionData
                            .into(),
                    )
                }
            );
        }
    }
}
