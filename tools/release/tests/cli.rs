use std::process::Command;
use swig_release::signer::ReleaseSigner;

use anyhow::Result;

#[test]
fn close_buffer_selects_only_the_network_signer_and_preserves_existing_output() -> Result<()> {
    let keypair = serde_json::to_string(&ReleaseSigner::generate()?.to_bytes().to_vec())?;
    let directory = tempfile::tempdir()?;
    for (cluster, secret) in [
        ("mainnet", "PROPOSER_KEYPAIR"),
        ("devnet", "PROGRAM_AUTHORITY_KEYPAIR"),
    ] {
        for supplied in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_swig-release"));
            command
                .env_clear()
                .env("SOLANA_RPC_URL", "https://rpc.invalid")
                .args([
                    "close-buffer",
                    "--cluster",
                    cluster,
                    "--buffer",
                    "3ggpgBmfx1Xbp4XUcGA2MBhrBCBnCLJmmuG98uev3J5V",
                    "--output-dir",
                ])
                .arg(directory.path());
            if supplied {
                command.env(secret, &keypair);
            }
            let output = command.output()?;
            assert!(!output.status.success());
            let error = String::from_utf8(output.stderr)?;
            let expected = if supplied {
                "Output directory must be new".into()
            } else {
                format!("{secret} is required")
            };
            assert!(error.contains(&expected), "{error}");
            assert!(output.stdout.is_empty());
        }
    }
    Ok(())
}

#[test]
fn close_buffer_rejects_invalid_address_and_network_before_configuration() -> Result<()> {
    for (cluster, buffer) in [
        ("mainnet", "not-a-public-key"),
        ("testnet", "11111111111111111111111111111111"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_swig-release"))
            .env_clear()
            .args([
                "close-buffer",
                "--cluster",
                cluster,
                "--buffer",
                buffer,
                "--output-dir",
                "/unused",
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8(output.stderr)?.contains("invalid value"));
    }
    Ok(())
}

#[test]
fn missing_configuration_fails_before_reading_binary_or_sending_requests() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_swig-release"))
        .env_clear()
        .args([
            "check",
            "--binary",
            "/does-not-exist/swig.so",
            "--verification",
            "/does-not-exist/verification.json",
        ])
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)?.contains("SOLANA_RPC_URL is required"));
    Ok(())
}

#[test]
fn invalid_rpc_error_does_not_expose_credentials() -> Result<()> {
    let sentinel = "private-rpc-credential";
    let output = Command::new(env!("CARGO_BIN_EXE_swig-release"))
        .env_clear()
        .env("SOLANA_RPC_URL", sentinel)
        .args([
            "check",
            "--binary",
            "/does-not-exist/swig.so",
            "--verification",
            "/does-not-exist/verification.json",
        ])
        .output()?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("SOLANA_RPC_URL must be an HTTP(S) URL"));
    assert!(!error.contains(sentinel));
    Ok(())
}

#[test]
fn devnet_commands_require_only_devnet_configuration() -> Result<()> {
    let keypair = serde_json::to_string(&ReleaseSigner::generate()?.to_bytes().to_vec())?;
    for command in ["check-devnet", "deploy-devnet"] {
        let mut invocation = Command::new(env!("CARGO_BIN_EXE_swig-release"));
        invocation
            .env_clear()
            .env("SOLANA_RPC_URL", "https://rpc.invalid")
            .env(
                "SWIG_PROGRAM_ID",
                "swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB",
            )
            .env("PROGRAM_AUTHORITY_KEYPAIR", &keypair)
            .args([command, "--binary", "/does-not-exist/swig.so"]);
        if command == "deploy-devnet" {
            invocation.args([
                "--preflight",
                "/does-not-exist/preflight.json",
                "--source-commit",
                &"a".repeat(40),
                "--tag",
                "devnet-upgrade-1-aaaaaaaaaaaa",
                "--output-dir",
                "/does-not-exist/deployment",
            ]);
        }
        let output = invocation.output()?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains("Could not read program binary"), "{error}");
        assert!(!error.contains("SQUADS") && !error.contains("PROPOSER"));
    }
    Ok(())
}

#[test]
fn devnet_rejects_missing_invalid_keys_and_wrong_program_before_rpc() -> Result<()> {
    for (key, program, expected) in [
        (
            None,
            "swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB",
            "PROGRAM_AUTHORITY_KEYPAIR is required",
        ),
        (
            Some("private-key-sentinel"),
            "swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB",
            "must be a Solana keypair JSON array",
        ),
        (
            Some("[1,2,3]"),
            "swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB",
            "must contain a valid 64-byte Solana keypair",
        ),
        (
            None,
            "11111111111111111111111111111111",
            "must match the program ID declared by the Swig binary",
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_swig-release"));
        command
            .env_clear()
            .env("SOLANA_RPC_URL", "https://rpc.invalid")
            .env("SWIG_PROGRAM_ID", program)
            .args(["check-devnet", "--binary", "/does-not-exist/swig.so"]);
        if let Some(key) = key {
            command.env("PROGRAM_AUTHORITY_KEYPAIR", key);
        }
        let output = command.output()?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("private-key-sentinel"));
        assert!(output.stdout.is_empty());
    }
    Ok(())
}
