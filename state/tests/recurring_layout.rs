use swig_state::{
    action::{
        sol_recurring_limit::SolRecurringLimit, stake_recurring_limit::StakeRecurringLimit,
        token_recurring_limit::TokenRecurringLimit, ActionLoader, Permission,
    },
    IntoBytes,
};

fn recurring_grants(window: u64, remaining: u64, last_reset: u64) -> [(Permission, Vec<u8>); 3] {
    [
        (
            Permission::SolRecurringLimit,
            SolRecurringLimit {
                recurring_amount: 100,
                window,
                last_reset,
                current_amount: remaining,
            }
            .into_bytes()
            .unwrap()
            .to_vec(),
        ),
        (
            Permission::StakeRecurringLimit,
            StakeRecurringLimit {
                recurring_amount: 100,
                window,
                last_reset,
                current_amount: remaining,
            }
            .into_bytes()
            .unwrap()
            .to_vec(),
        ),
        (
            Permission::TokenRecurringLimit,
            TokenRecurringLimit {
                token_mint: [37; 32],
                window,
                limit: 100,
                current: remaining,
                last_reset,
            }
            .into_bytes()
            .unwrap()
            .to_vec(),
        ),
    ]
}

#[test]
fn recurring_validation_distinguishes_new_grants_from_stored_state() {
    for (window, remaining, last_reset, valid_stored, valid_new) in [
        (10, 100, 0, true, true),
        (10, 70, 20, true, false),
        (10, 0, 20, true, false),
        (10, 100, 20, true, false),
        (0, 50, 20, false, false),
        (10, 101, 20, false, false),
    ] {
        for (permission, data) in recurring_grants(window, remaining, last_reset) {
            assert_eq!(
                ActionLoader::validate_stored_layout(permission, &data),
                Ok(valid_stored),
                "stored {permission:?}, window={window}, remaining={remaining}, last_reset={last_reset}",
            );
            assert_eq!(
                ActionLoader::validate_layout(permission, &data),
                Ok(valid_new),
                "new {permission:?}, window={window}, remaining={remaining}, last_reset={last_reset}",
            );
        }
    }
}

#[test]
fn stored_recurring_validation_requires_exact_lengths_but_not_alignment() {
    for (permission, data) in recurring_grants(10, 70, 20) {
        for length in [0, data.len() - 1, data.len() + 1] {
            let mut malformed = data.clone();
            malformed.resize(length, 0);
            assert_eq!(
                ActionLoader::validate_stored_layout(permission, &malformed),
                Ok(false),
                "{permission:?}, length={length}",
            );
        }

        let mut buffer = vec![0; data.len() + 8];
        let offset = (0..8)
            .find(|offset| !(buffer.as_ptr() as usize + offset).is_multiple_of(8))
            .unwrap();
        let unaligned = &mut buffer[offset..offset + data.len()];
        unaligned.copy_from_slice(&data);
        assert_eq!(
            ActionLoader::validate_stored_layout(permission, unaligned),
            Ok(true)
        );
    }
}
