use crate::commands::parse_permission_from_json;
use solana_sdk::pubkey::Pubkey;
use swig_sdk::Permission;

#[test]
fn accepts_only_unbound_sub_account_permissions() {
    for input in [
        serde_json::json!({"type": "subAccount"}),
        serde_json::json!({"type": "subAccount", "subAccount": Pubkey::default().to_string()}),
    ] {
        assert!(
            matches!(parse_permission_from_json(&input), Ok(Permission::SubAccount { sub_account }) if sub_account == [0; 32])
        );
    }
    for address in ["invalid".to_string(), Pubkey::new_unique().to_string()] {
        let input = serde_json::json!({"type": "subAccount", "subAccount": address});
        assert!(parse_permission_from_json(&input).is_err());
    }
}
