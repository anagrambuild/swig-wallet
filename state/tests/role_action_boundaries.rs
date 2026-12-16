use pinocchio::program_error::ProgramError;
use swig_state::{
    action::{sol_limit::SolLimit, Action, Permission},
    authority::{ed25519::ED25519Authority, AuthorityType},
    role::{Position, Role, RoleMut},
    IntoBytes,
};

#[repr(align(8))]
struct Aligned([u8; 24]);

#[test]
fn every_role_reader_checks_contiguous_headers_and_typed_lengths() {
    let position = Position::new(AuthorityType::Ed25519, 0, 32, 2, 0);
    let mut authority = ED25519Authority {
        public_key: [7; 32],
    };
    for (first_boundary, second_length, second_boundary, length) in [
        (8, 8, 24, 24),
        (0, 8, 24, 24),
        (4, 8, 24, 24),
        (16, 8, 24, 24),
        (8, 8, 23, 24),
        (8, 8, 32, 24),
        (8, 0, 16, 24),
        (8, 16, 32, 24),
        (8, 8, 24, 12),
        (8, 8, 24, 20),
    ] {
        let mut bytes = Aligned([0; 24]);
        bytes.0[..8].copy_from_slice(
            Action::new(Permission::All, 0, first_boundary)
                .into_bytes()
                .unwrap(),
        );
        bytes.0[8..16].copy_from_slice(
            Action::new(Permission::SolLimit, second_length, second_boundary)
                .into_bytes()
                .unwrap(),
        );
        bytes.0[16..24].copy_from_slice(&42u64.to_le_bytes());
        let valid = (first_boundary, second_length, second_boundary, length) == (8, 8, 24, 24);
        let role = Role {
            position: &position,
            authority: &authority,
            actions: &bytes.0[..length],
        };
        if valid {
            assert_eq!(
                role.get_action::<SolLimit>(&[]).unwrap().unwrap().amount,
                42
            );
            assert_eq!(role.get_all_actions_of_type::<SolLimit>().unwrap().len(), 1);
            assert_eq!(role.get_all_actions().unwrap().len(), 2);
        } else {
            assert!(matches!(
                role.get_action::<SolLimit>(&[]),
                Err(ProgramError::InvalidAccountData)
            ));
            assert!(matches!(
                role.get_all_actions_of_type::<SolLimit>(),
                Err(ProgramError::InvalidAccountData)
            ));
        }
        let role = RoleMut {
            position: &position,
            authority: &mut authority,
            num_actions: 2,
            actions: &mut bytes.0[..length],
        };
        if valid {
            assert_eq!(
                role.get_action::<SolLimit>(&[]).unwrap().unwrap().amount,
                42
            );
        } else {
            assert!(matches!(
                role.get_action::<SolLimit>(&[]),
                Err(ProgramError::InvalidAccountData)
            ));
        }
        let result = RoleMut::get_action_mut::<SolLimit>(&mut bytes.0[..length], &[]);
        if valid {
            result.unwrap().unwrap().amount = 41;
            assert_eq!(&bytes.0[16..], &41u64.to_le_bytes());
            assert_eq!(
                &bytes.0[..8],
                Action::new(Permission::All, 0, 8).into_bytes().unwrap()
            );
        } else {
            assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
        }
    }
}
