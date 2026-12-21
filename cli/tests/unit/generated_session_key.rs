use crate::*;
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    nid::Nid,
};
use std::process::Command as ProcessCommand;

#[test]
#[ignore = "subprocess fixture used by generated key round-trip test"]
fn emit_key_for_round_trip() -> Result<()> {
    let mut ctx = SwigCliContext {
        payer: Keypair::new(),
        session_signer: None,
        session_max_slots: 100,
        config_dir: PathBuf::new(),
        rpc_url: "http://127.0.0.1:1".into(),
        authority: None,
        wallet: None,
        swig_id: None,
        config: SwigConfig::default(),
    };
    let parsed = SwigCli::try_parse_from([
        "swig",
        "generate",
        "--authority-type",
        "Secp256r1Session",
        "--output-format",
        "json",
    ])?;
    commands::run_command_mode(&mut ctx, parsed.command.unwrap())
}

#[test]
fn generated_r1_session_key_round_trips_through_der_import() -> Result<()> {
    let output = ProcessCommand::new(std::env::current_exe()?)
        .args([
            "--exact",
            "generated_session_key::emit_key_for_round_trip",
            "--ignored",
            "--nocapture",
        ])
        .output()?;
    assert!(output.status.success());
    let stdout = std::str::from_utf8(&output.stdout)?;
    let json = stdout
        .lines()
        .find(|line| line.starts_with('{'))
        .ok_or_else(|| anyhow::anyhow!("missing generated key output"))?;
    let value: serde_json::Value = serde_json::from_str(json)?;
    let key = EcKey::private_key_from_der(&hex::decode(value["private_key"].as_str().unwrap())?)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut context = BigNumContext::new()?;
    let public =
        key.public_key()
            .to_bytes(&group, PointConversionForm::COMPRESSED, &mut context)?;
    assert_eq!(hex::encode(public), value["public_key"].as_str().unwrap());
    assert_eq!(key.group().curve_name(), Some(Nid::X9_62_PRIME256V1));
    Ok(())
}
