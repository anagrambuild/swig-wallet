use crate::*;
#[test]
fn json_preserves_full_width_scope_limits() -> Result<()> {
    let amount = u128::from(u64::MAX) + 99;
    let permission = commands::parse_permission_from_json(
        &serde_json::json!({"type":"programScope","programId":Pubkey::new_unique().to_string(),"targetAccount":Pubkey::new_unique().to_string(),"numericType":3,"limit":amount.to_string()}),
    )?;
    assert!(matches!(permission,Permission::ProgramScope{limit:Some(value),..} if value==amount));
    Ok(())
}

#[test]
fn json_preserves_optional_and_numeric_scope_limits() -> Result<()> {
    for limit in [
        serde_json::Value::Null,
        serde_json::json!(0),
        serde_json::json!(u64::MAX),
    ] {
        let mut input = serde_json::json!({
            "type": "programScope",
            "programId": Pubkey::new_unique().to_string(),
            "targetAccount": Pubkey::new_unique().to_string(),
            "numericType": 3,
            "limit": limit,
        });
        let expected = limit.as_u64().map(u128::from);
        let permission = commands::parse_permission_from_json(&input)?;
        assert!(matches!(permission, Permission::ProgramScope { limit, .. } if limit == expected));
        input
            .as_object_mut()
            .ok_or_else(|| anyhow!("expected object"))?
            .remove("limit");
        let permission = commands::parse_permission_from_json(&input)?;
        assert!(matches!(
            permission,
            Permission::ProgramScope { limit: None, .. }
        ));
    }
    Ok(())
}

#[test]
fn json_rejects_invalid_scope_limits_instead_of_removing_the_limit() {
    for limit in [
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!(true),
        serde_json::json!({}),
        serde_json::json!("invalid"),
        serde_json::json!("340282366920938463463374607431768211456"),
    ] {
        let input = serde_json::json!({
            "type": "programScope",
            "programId": Pubkey::new_unique().to_string(),
            "targetAccount": Pubkey::new_unique().to_string(),
            "numericType": 3,
            "limit": limit,
        });
        assert!(
            commands::parse_permission_from_json(&input).is_err(),
            "{limit}"
        );
    }
}
