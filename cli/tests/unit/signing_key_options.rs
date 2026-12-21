use clap::CommandFactory;

use super::*;

#[test]
fn standard_keypair_file_and_failures_do_not_expose_contents() {
    let path = std::env::temp_dir().join(format!("swig-keyfile-{:016x}", rand::random::<u64>()));
    let key = Keypair::new();
    fs::write(
        &path,
        serde_json::to_vec(&key.to_bytes().as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        read_signing_key(path.to_str().unwrap()).unwrap(),
        key.to_base58_string()
    );
    for contents in ["", "[123, synthetic-secret-marker]"] {
        fs::write(&path, contents).unwrap();
        let error = SwigCli::try_parse_from([
            "swig",
            "create",
            "--authority-key-file",
            path.to_str().unwrap(),
        ])
        .unwrap_err()
        .to_string();
        assert!(!error.contains("synthetic-secret-marker"));
        assert!(!error.contains(&key.to_base58_string()));
    }
    fs::remove_file(&path).unwrap();
    assert_eq!(
        read_signing_key(path.to_str().unwrap()),
        Err("cannot read signing key file".into())
    );
}

#[test]
fn key_file_option_reads_contents_and_rejects_old_flag() {
    let path = std::env::temp_dir().join(format!("swig-cli-{:016x}", rand::random::<u64>()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    use std::io::Write;
    writeln!(file, "fixture-value").unwrap();
    let parsed = SwigCli::try_parse_from([
        "swig",
        "create",
        "--authority-key-file",
        path.to_str().unwrap(),
    ]);
    fs::remove_file(path).unwrap();
    let Some(Command::Create { authority_kp, .. }) = parsed.unwrap().command else {
        panic!("expected create");
    };
    assert_eq!(authority_kp.as_deref(), Some("fixture-value"));
    assert!(
        SwigCli::try_parse_from(["swig", "create", "--authority-kp", "fixture-value"]).is_err()
    );
    assert!(SwigCli::try_parse_from(["swig", "create", "--fee-payer", "fixture-value"]).is_err());
}

#[test]
fn commands_accept_key_file_options_only() {
    let cli = SwigCli::command();
    cli.clone().debug_assert();
    for cmd in cli.get_subcommands() {
        for arg in cmd.get_arguments() {
            match arg.get_id().as_str() {
                "authority_kp" => assert_eq!(arg.get_long(), Some("authority-key-file")),
                "fee_payer" => assert_eq!(arg.get_long(), Some("fee-payer-key-file")),
                _ => {},
            }
        }
    }
}
