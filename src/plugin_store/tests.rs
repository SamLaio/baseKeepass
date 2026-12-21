use super::*;

const NAME: &str = "使用者的額外工具";
const BYTES: &[u8] = b"fake test module";

fn source(root: &Path, name: &str) -> PathBuf {
    fs::create_dir_all(root).unwrap();
    fs::write(root.join(LIBRARY), BYTES).unwrap();
    let manifest = root.join(MANIFEST);
    let json = serde_json::json!({
        "name":name, "version":"1.0", "description":"測試", "usage":"啟用",
        "permissions":"完整權限", "host_version":HOST, "sha256":hex::encode(Sha256::digest(BYTES))
    });
    fs::write(&manifest, json.to_string()).unwrap();
    manifest
}

#[test]
fn install_deduplicate_restart_remove() {
    let temp = tempfile::tempdir().unwrap();
    let available = temp.path().join("PluginPackages");
    let store = temp.path().join("installed");
    let path = source(&available.join("one"), NAME);
    source(&available.join("two"), NAME);
    let open = || Catalog::open_at(available.clone(), store.clone()).unwrap();
    let mut catalog = open();
    assert_eq!(catalog.packages.len(), 1);
    let package = Catalog::inspect(&path).unwrap();
    assert_eq!(catalog.packages[0], package);
    assert!(!store.exists());
    assert!(catalog.load(NAME).is_err());
    catalog.install(&package).unwrap();
    assert!(catalog.install(&package).is_err());
    assert!(!store.join("runtime").exists());
    let mut catalog = open();
    assert_eq!(catalog.packages.len(), 1);
    assert!(catalog.packages[0].installed);
    let dir = store.join(package.folder());
    let unrelated = dir.join("保留");
    fs::write(&unrelated, b"other").unwrap();
    assert!(catalog.remove(NAME).is_err());
    assert_eq!(fs::read(&unrelated).unwrap(), b"other");
    fs::remove_file(unrelated).unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = File::options()
            .read(true)
            .share_mode(1)
            .open(dir.join(MANIFEST))
            .unwrap();
        assert!(catalog.remove(NAME).is_err());
        assert!(dir.join(LIBRARY).exists());
    }
    catalog.remove(NAME).unwrap();
    assert!(catalog.remove(NAME).is_err());
    assert!(!dir.exists());
    assert_eq!(open().packages, [package]);
    assert_eq!(fs::read(path.with_file_name(LIBRARY)).unwrap(), BYTES);
}

#[test]
fn reject_invalid_or_changed_packages_and_keep_existing_files() {
    let temp = tempfile::tempdir().unwrap();
    let from = temp.path().join("other");
    let store = temp.path().join("store");
    let mut catalog = Catalog::open_at(temp.path().join("none"), store.clone()).unwrap();
    assert!(Catalog::inspect(&source(&from, "../outside")).is_err());
    let path = source(&from, NAME);
    let package = Catalog::inspect(&path).unwrap();
    let mut invalid = package.clone();
    invalid.host_version = "0.0.1".into();
    fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(Catalog::inspect(&path).is_err());
    assert!(catalog.install(&package).is_err());
    invalid.host_version = HOST.into();
    invalid.permissions.clear();
    fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(Catalog::inspect(&path).is_err());
    source(&from, NAME);
    fs::write(from.join(LIBRARY), b"changed").unwrap();
    assert!(Catalog::inspect(&path).is_err());
    assert!(catalog.install(&package).is_err());
    assert!(!store.join(package.folder()).exists());
    source(&from, NAME);
    catalog.install(&package).unwrap();
    let installed = catalog.packages[0].source().to_owned();
    fs::write(installed.with_file_name(LIBRARY), b"changed").unwrap();
    assert!(catalog.load(NAME).err().unwrap().contains("SHA-256"));
    assert!(catalog.install(&package).is_err());
    fs::write(&installed, b"{}").unwrap();
    assert!(catalog.remove(NAME).is_err());
    assert_eq!(fs::read(installed).unwrap(), b"{}");
}

#[cfg(windows)]
#[test]
fn invalid_library_fails_only_on_enable_and_cleanup_checks_digest() {
    let temp = tempfile::tempdir().unwrap();
    let path = source(&temp.path().join("external"), NAME);
    let store = temp.path().join("store");
    let open = || Catalog::open_at(temp.path().join("none"), store.clone()).unwrap();
    let package = Catalog::inspect(&path).unwrap();
    let mut catalog = open();
    catalog.install(&package).unwrap();
    assert!(catalog.load(NAME).err().unwrap().contains("無法載入外掛"));
    let runtime = store.join("runtime");
    let copy = runtime.join(format!("{}.dll", package.sha256));
    let unrelated = runtime.join(format!("{}.dll", "a".repeat(64)));
    fs::write(&unrelated, BYTES).unwrap();
    assert!(copy.exists());
    catalog.remove(NAME).unwrap();
    assert!(open().packages.is_empty());
    assert!(!copy.exists());
    assert_eq!(fs::read(unrelated).unwrap(), BYTES);
}

#[test]
fn incompatible_abi_never_exposes_a_rust_descriptor() {
    const DESC: PluginDescriptor = PluginDescriptor {
        name: NAME,
        start: || panic!("不得自動啟動"),
    };
    export_plugin!(DESC);
    assert!(basekeepass_plugin_v1(abi() ^ 1).is_null());
    assert!(!basekeepass_plugin_v1(abi()).is_null());
}
