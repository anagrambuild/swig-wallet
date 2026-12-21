use super::*;
#[test]
fn earlier_slot_keeps_remaining_allowance() {
    let mut limit = TokenRecurringDestinationLimit {
        token_mint: [1; 32],
        destination: [2; 32],
        recurring_amount: 10,
        current_amount: 2,
        last_reset: 50,
        window: 5,
    };
    assert!(limit.run(3, 49).is_err());
    assert_eq!(limit.current_amount, 2);
    assert_eq!(limit.last_reset, 50);
    limit.run(3, 56).unwrap();
    assert_eq!(limit.current_amount, 7);
}
