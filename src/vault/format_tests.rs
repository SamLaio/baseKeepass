use super::*;

#[test]
fn reject_newer_versions_without_emitting_a_file() {
    let mut db = Database::new();
    let key = DatabaseKey::new().with_password("fixture");
    db.config.version = DatabaseVersion::KDB4(2);
    let mut bytes = Vec::new();
    assert!(db.save(&mut bytes, key).is_err());
    assert!(bytes.is_empty());
}

// 使用原版 KeePass 建立及讀回合成資料，不載入使用者資料庫或外掛。
#[cfg(windows)]
#[test]
#[ignore = "需指定 BASEKEEPASS_TEST_KEEPASS_EXE，使用 Windows PowerShell 和 KeePass 2.49"]
fn keepass_interoperability() {
    let dir = tempfile::tempdir().unwrap();
    let exe = std::env::var_os("BASEKEEPASS_TEST_KEEPASS_EXE").unwrap();
    let run = |mode: &str| {
        let status = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("format_tests.ps1"),
            ])
            .env("TEST_PHASE", mode)
            .env("TEST_DIR", dir.path())
            .env("TEST_EXE", &exe)
            .status()
            .unwrap();
        assert!(status.success());
    };
    run("create");
    for minor in [0, 1] {
        let file = dir.path().join(format!("4.{minor}.kdbx"));
        let mut vault = Vault::open(&file, "fixture").unwrap();
        assert!(!vault.read_only(), "4.{minor}");
        let id = vault.db.iter_all_entries().next().unwrap().id();
        let mut row = Record::from_entry(&vault.db.entry(id).unwrap());
        assert_eq!(row.password, "synthetic");
        row.title = "edited".into();
        assert_eq!(vault.save(Some(id), &row), Ok(Commit::Saved(Some(id))));
        assert_eq!(Vault::version(&file), Some(DatabaseVersion::KDB4(minor)));
    }
    run("verify");
}
