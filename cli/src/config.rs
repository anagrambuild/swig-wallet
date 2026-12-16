use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
pub(super) fn private_path(path: &Path, directory: bool) -> std::io::Result<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no pointers and has no preconditions.
    if metadata.uid() != unsafe { libc::geteuid() }
        || (!directory && (!metadata.is_file() || metadata.nlink() != 1))
    {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "expected a private, user-owned config path",
        ));
    }
    let mode = if directory { 0o700 } else { 0o600 };
    if metadata.mode() & 0o7777 != mode {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(file)
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SigningAuthority {
    pub authority_type: String,
    pub authority: String,
    pub authority_kp: String,
    pub fee_payer: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SwigConfig {
    pub default_authority: SigningAuthority,
    pub rpc_url: Option<String>,
}

impl Default for SwigConfig {
    fn default() -> Self {
        Self {
            default_authority: SigningAuthority {
                authority_type: "Ed25519".to_string(),
                authority: String::new(),
                authority_kp: String::new(),
                fee_payer: String::new(),
            },
            rpc_url: Some("http://localhost:8899".to_string()),
        }
    }
}

impl SwigConfig {
    pub fn load(config_dir: &Path) -> Result<Self> {
        let path = config_dir.join("config.json");
        #[cfg(unix)]
        let opened = private_path(&path, false);
        #[cfg(not(unix))]
        let opened = fs::File::open(&path);
        let file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        let config: Self =
            serde_json::from_reader(file).map_err(|e| anyhow!("Failed to parse config: {}", e))?;
        #[cfg(not(unix))]
        config.require_public_settings()?;
        Ok(config)
    }

    pub fn save(&self, config_dir: &Path) -> Result<()> {
        #[cfg(not(unix))]
        self.require_public_settings()?;
        let mut file = tempfile::NamedTempFile::new_in(config_dir)?;
        serde_json::to_writer_pretty(file.as_file_mut(), self)?;
        file.flush()?;
        file.persist(config_dir.join("config.json"))?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn require_public_settings(&self) -> Result<()> {
        anyhow::ensure!(
            self.default_authority.authority_kp.is_empty()
                && self.default_authority.fee_payer.is_empty(),
            "Private signing keys in config.json require Unix owner-only permissions. Remove \
             stored keys and supply them for the current invocation."
        );
        Ok(())
    }

    pub fn update_from_cli_args(
        &mut self,
        authority_type: Option<String>,
        authority: Option<String>,
        authority_kp: Option<String>,
        fee_payer: Option<String>,
        rpc_url: Option<String>,
    ) {
        if let Some(authority_type) = authority_type {
            self.default_authority.authority_type = authority_type;
        }
        if let Some(authority) = authority {
            self.default_authority.authority = authority;
        }
        if let Some(authority_kp) = authority_kp {
            self.default_authority.authority_kp = authority_kp;
        }
        if let Some(fee_payer) = fee_payer {
            self.default_authority.fee_payer = fee_payer;
        }
        if let Some(rpc_url) = rpc_url {
            self.rpc_url = Some(rpc_url);
        }
    }
}

#[cfg(all(test, unix))]
#[path = "../tests/unit/config_permissions.rs"]
mod tests;
