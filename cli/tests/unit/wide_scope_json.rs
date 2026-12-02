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
