fn main() -> std::io::Result<()> {
    let compiler = std::process::Command::new(std::env::var_os("RUSTC").unwrap())
        .arg("-vV")
        .output()?;
    assert!(compiler.status.success(), "無法取得 Rust 編譯器版本");
    let mut abi = String::from_utf8_lossy(&compiler.stdout).replace(['\r', '\n'], " ");
    for key in [
        "TARGET",
        "PROFILE",
        "OPT_LEVEL",
        "DEBUG",
        "CARGO_CFG_PANIC",
        "CARGO_ENCODED_RUSTFLAGS",
    ] {
        abi.push_str(&format!("|{key}={:?}", std::env::var_os(key)));
    }
    // 編譯參數可能含有本機絕對路徑，執行檔只需比對建置指紋。
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut fingerprint = DefaultHasher::new();
    abi.hash(&mut fingerprint);
    println!("cargo:rustc-env=BASEKEEPASS_BUILD={}", fingerprint.finish());
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        // 發行建置會重新映射 file!()，實際資源路徑須從各自的 Cargo 清單取得。
        let mut root = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
        if env!("CARGO_PKG_NAME") == "basekeepass-plugins" {
            root.push("../../baseKeepass");
        }
        let icon = root.join("assets/basekeepass.ico");
        println!("cargo:rerun-if-changed={}", icon.display());
        winresource::WindowsResource::new()
            .set_icon(icon.to_str().expect("圖示路徑必須是 UTF-8"))
            .compile_for(env!("CARGO_PKG_NAME"))?;
    }
    Ok(())
}
