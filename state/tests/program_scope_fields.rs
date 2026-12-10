use pinocchio::program_error::ProgramError;
use swig_state::{
    action::{
        program_scope::{NumericType, ProgramScope},
        Actionable,
    },
    IntoBytes,
};

#[test]
fn numeric_fields_require_exact_in_bounds_widths() {
    let bytes = 0x0102030405060708090a0b0c0d0e0f10u128.to_le_bytes();
    for (numeric_type, width, expected) in [
        (NumericType::U8, 1, 0x10),
        (NumericType::U32, 4, 0x0d0e0f10),
        (NumericType::U64, 8, 0x090a0b0c0d0e0f10),
        (NumericType::U128, 16, 0x0102030405060708090a0b0c0d0e0f10),
    ] {
        let mut scope = ProgramScope::new_limit([1; 32], [2; 32], 100u128, numeric_type);
        scope.balance_field_end = width;
        assert_eq!(scope.read_account_balance(&bytes), Ok(expected));
        assert_eq!(
            ProgramScope::valid_layout(scope.into_bytes().unwrap()),
            Ok(true)
        );
        for (start, end) in [(1, 0), (0, width + 1), (17, 17 + width)] {
            scope.balance_field_start = start;
            scope.balance_field_end = end;
            assert_eq!(
                scope.read_account_balance(&bytes),
                Err(ProgramError::InvalidAccountData)
            );
        }
        scope.balance_field_start = 0;
        scope.balance_field_end = width;
        scope.numeric_type += 0x100;
        assert_eq!(
            scope.read_account_balance(&bytes),
            Err(ProgramError::InvalidArgument)
        );
        assert_eq!(
            ProgramScope::valid_layout(scope.into_bytes().unwrap()),
            Ok(false)
        );
    }
}
