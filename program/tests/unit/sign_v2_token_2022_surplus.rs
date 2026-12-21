use super::*;

#[test]
fn live_debits_and_closing_surplus_use_sol_permissions() {
    let rent = 2_000;
    assert_eq!(token_2022_sol_debit(2_050, 2_017, rent), 33);
    assert_eq!(token_2022_sol_debit(2_017, 0, rent), 17);
    assert_eq!(token_2022_sol_debit(2_000, 0, rent), 0);
    assert_eq!(token_2022_sol_debit(1_000, 0, rent), 0);
    assert_eq!(token_2022_sol_debit(2_000, 2_050, rent), 0);
    assert_eq!(
        consume_general_sol_limit(&mut [], 17, 0, false),
        Err(SwigAuthenticateError::PermissionDeniedMissingPermission.into())
    );
}
