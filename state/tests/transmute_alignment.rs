use pinocchio::program_error::ProgramError;
use swig_state::{
    action::{program_scope::ProgramScope, Action, ActionLoader, Permission},
    IntoBytes, Transmutable, TransmutableMut,
};

#[repr(align(16))]
struct Aligned([u8; 160]);
#[repr(transparent)]
struct Word(u64);
impl Transmutable for Word {
    const LEN: usize = 8;
}
impl TransmutableMut for Word {}
#[repr(transparent)]
struct WrongLength(u64);
impl Transmutable for WrongLength {
    const LEN: usize = 4;
}

#[test]
fn zero_copy_views_reject_misalignment_and_mismatched_sizes() {
    let mut storage = Aligned([0; 160]);
    for length in [0, 7, 9] {
        assert!(matches!(
            unsafe { Word::load_unchecked(&storage.0[..length]) },
            Err(ProgramError::InvalidAccountData)
        ));
    }
    assert!(matches!(
        unsafe { Word::load_unchecked(&storage.0[1..9]) },
        Err(ProgramError::InvalidAccountData)
    ));
    assert!(matches!(
        unsafe { Word::load_mut_unchecked(&mut storage.0[1..9]) },
        Err(ProgramError::InvalidAccountData)
    ));
    assert!(matches!(
        unsafe { WrongLength::load_unchecked(&storage.0[..4]) },
        Err(ProgramError::InvalidAccountData)
    ));
    assert_eq!(
        unsafe { Word::load_unchecked(&storage.0[..8]) }.unwrap().0,
        0
    );
}

#[test]
fn stored_program_scope_decodes_at_the_wire_alignment_and_preserves_neighbors() {
    let mut storage = Aligned([0; 160]);
    storage.0[..8].copy_from_slice(
        Action::new(Permission::ProgramScope, 144, 152)
            .into_bytes()
            .unwrap(),
    );
    let counter = 0x0102030405060708090a0b0c0d0e0f10u128;
    storage.0[8..24].copy_from_slice(&counter.to_le_bytes());
    storage.0[24..40].copy_from_slice(&u128::MAX.to_le_bytes());
    storage.0[56..88].fill(7);
    storage.0[88..120].fill(9);
    storage.0[120..128].copy_from_slice(&1u64.to_le_bytes());
    storage.0[128..136].copy_from_slice(&2u64.to_le_bytes());
    storage.0[152..].fill(0xab);
    let scope = ActionLoader::find_action::<ProgramScope>(&storage.0[..152])
        .unwrap()
        .unwrap();
    let current_amount = scope.current_amount;
    assert_eq!(current_amount, counter);
    assert_eq!(scope.program_id, [7; 32]);
    assert_eq!(scope.target_account, [9; 32]);
    let before = storage.0;
    unsafe { ProgramScope::load_mut_unchecked(&mut storage.0[8..152]) }
        .unwrap()
        .run(1, None)
        .unwrap();
    assert_eq!(&storage.0[8..24], &(counter + 1).to_le_bytes());
    assert_eq!(&storage.0[..8], &before[..8]);
    assert_eq!(&storage.0[24..], &before[24..]);
    assert_eq!(core::mem::size_of::<ProgramScope>(), 144);
    assert_eq!(core::mem::align_of::<ProgramScope>(), 8);
    assert_eq!(core::mem::offset_of!(ProgramScope, limit), 16);
    assert_eq!(core::mem::offset_of!(ProgramScope, balance_field_end), 136);
}
