use super::*;
#[test]
fn maximum_limit_rejects_unrepresentable_total() {
    let mut scope = ProgramScope::new_basic([0; 32], [1; 32]);
    scope.limit = u128::MAX;
    scope.current_amount = u128::MAX;
    scope.window = 10;
    for kind in [ProgramScopeType::Limit, ProgramScopeType::RecurringLimit] {
        scope.scope_type = kind as u64;
        assert_eq!(scope.run(1, Some(1)), Err(ProgramError::ArithmeticOverflow));
        assert_eq!({ scope.current_amount }, u128::MAX);
    }
}
