use std::os::unix::fs::{symlink, PermissionsExt};

use super::*;

#[test]
fn linked_configs_are_rejected_and_directory_permissions_are_repaired() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    private_path(dir.path(), true).unwrap();
    assert_eq!(
        fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let config = dir.path().join("config.json");
    fs::write(&config, "unchanged").unwrap();
    fs::hard_link(&config, dir.path().join("linked")).unwrap();
    assert!(SwigConfig::load(dir.path()).is_err());
    assert_eq!(fs::read_to_string(config).unwrap(), "unchanged");
}

#[test]
fn new_and_legacy_configs_are_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut cfg = SwigConfig::default();
    cfg.default_authority.authority_kp = "test-only".into();
    cfg.save(dir.path()).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        SwigConfig::load(dir.path())
            .unwrap()
            .default_authority
            .authority_kp,
        "test-only"
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn config_symlinks_are_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let other = dir.path().join("other");
    fs::write(&other, "original").unwrap();
    symlink(&other, dir.path().join("config.json")).unwrap();
    assert!(SwigConfig::load(dir.path()).is_err());
    SwigConfig::default().save(dir.path()).unwrap();
    assert_eq!(fs::read_to_string(other).unwrap(), "original");
}
