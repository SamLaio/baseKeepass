use crate::PluginDescriptor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// 將常數描述元匯出為 Windows 原生外掛。只適用於相同版本與建置設定。
#[macro_export]
macro_rules! export_plugin {
    ($descriptor:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn basekeepass_plugin_v1(abi: u64) -> *const () {
            static DESCRIPTOR_REF: &$crate::PluginDescriptor = &$descriptor;
            if abi == $crate::plugin_store::abi() {
                std::ptr::from_ref(DESCRIPTOR_REF).cast()
            } else {
                std::ptr::null()
            }
        }
    };
}

// 僅用來偵測建置不相容。載入原生 DLL 就能執行程式碼，必須先獲得使用者信任。
#[doc(hidden)]
pub fn abi() -> u64 {
    use std::{
        any::TypeId,
        hash::{DefaultHasher, Hash, Hasher},
        mem::offset_of,
    };
    let mut hash = DefaultHasher::new();
    env!("CARGO_PKG_VERSION").hash(&mut hash);
    env!("BASEKEEPASS_BUILD").hash(&mut hash);
    cfg!(debug_assertions).hash(&mut hash);
    TypeId::of::<crate::egui::Ui>().hash(&mut hash);
    [
        size_of::<crate::egui::Ui>(),
        align_of::<crate::egui::Ui>(),
        size_of::<PluginDescriptor>(),
        offset_of!(PluginDescriptor, start),
        size_of::<crate::Record>(),
        size_of::<crate::SelectedEntry>(),
        size_of::<crate::EntryTimes>(),
        size_of::<crate::EntryDetails>(),
        size_of::<crate::BatchEdit>(),
    ]
    .hash(&mut hash);
    hash.finish()
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Menu {
    pub location: String,
    pub label: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub menus: Vec<Menu>,
    pub version: String,
    pub description: String,
    pub usage: String,
    pub permissions: String,
    pub host_version: String,
    pub sha256: String,
    #[serde(skip)]
    pub installed: bool,
    #[serde(skip)]
    manifest: PathBuf,
}

pub struct Catalog {
    pub packages: Vec<Package>,
    store: PathBuf,
    bundled: PathBuf,
}

pub const HOST: &str = env!("CARGO_PKG_VERSION");
const MANIFEST: &str = "plugin.json";
const LIBRARY: &str = "plugin.dll";

fn io_error(error: io::Error) -> String {
    format!("外掛檔案操作失敗（{error}）")
}

// Windows 的目錄接合點也會重新導向路徑，不能只判斷 is_symlink。
fn ordinary(path: &Path, directory: bool) -> Result<(), String> {
    let metadata = path.symlink_metadata().map_err(io_error)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("外掛路徑不可使用連結或接合點。".into());
        }
    }
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err("外掛路徑類型錯誤或使用連結。".into());
    }
    Ok(())
}

fn directory(path: &Path, create: bool) -> Result<(), String> {
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err("請先將外掛複製到本機磁碟。".into());
    }
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("請使用完整的本機外掛路徑。".into());
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if !current.is_absolute() {
            continue;
        }
        if create && !current.try_exists().map_err(io_error)? {
            fs::create_dir(&current).map_err(io_error)?;
        }
        ordinary(&current, true)?;
    }
    Ok(())
}

impl Package {
    pub(crate) fn command(&self, location: &str) -> Option<&str> {
        self.menus
            .iter()
            .find(|menu| menu.location == location)
            .map(|menu| menu.label.as_str())
            .or_else(|| (location == "tools").then_some(self.name.as_str()))
    }

    pub fn source(&self) -> &Path {
        &self.manifest
    }

    fn folder(&self) -> String {
        hex::encode(Sha256::digest(self.name.to_lowercase().as_bytes()))
    }

    fn read(path: &Path, installed: bool) -> Result<Self, String> {
        if path.file_name().is_none_or(|name| name != MANIFEST) {
            return Err("請選取外掛的 plugin.json。".into());
        }
        directory(path.parent().unwrap(), false)?;
        ordinary(path, false)?;
        let mut json = Vec::new();
        File::open(path)
            .map_err(io_error)?
            .take(65537)
            .read_to_end(&mut json)
            .map_err(io_error)?;
        if json.len() > 65536 {
            return Err("外掛說明檔超過 64 KiB。".into());
        }
        let mut package: Self =
            serde_json::from_slice(&json).map_err(|_| "外掛說明檔格式或欄位錯誤。")?;
        if [
            &package.name,
            &package.version,
            &package.description,
            &package.usage,
            &package.permissions,
        ]
        .iter()
        .any(|value| value.trim().is_empty())
            || package.name.trim() != package.name
            || package.name.contains(['/', '\\', ':'])
            || matches!(package.name.as_str(), "." | "..")
            || package.name.chars().any(char::is_control)
        {
            return Err("外掛名稱或說明無效。".into());
        }
        for (index, menu) in package.menus.iter().enumerate() {
            if !matches!(
                menu.location.as_str(),
                "tools" | "file" | "export" | "entry" | "group"
            ) || package.menus[..index]
                .iter()
                .any(|m| m.location == menu.location)
                || menu.label.is_empty()
                || menu.label.trim() != menu.label
                || menu.label.chars().count() > 48
                || menu.label.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
            {
                return Err("外掛選單位置重複、不支援或名稱無效。".into());
            }
        }
        if package.host_version != HOST {
            return Err(format!(
                "外掛與主程式版本不符，請使用適用於 {HOST} 的套件。"
            ));
        }
        if package.sha256.len() != 64 || !package.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("外掛 SHA-256 格式錯誤。".into());
        }
        package.sha256.make_ascii_lowercase();
        package.installed = installed;
        package.manifest = path.to_owned();
        ordinary(&path.with_file_name(LIBRARY), false)?;
        Ok(package)
    }

    fn verify(file: &mut File, sha256: &str) -> Result<(), String> {
        let mut hash = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = file.read(&mut buffer).map_err(io_error)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        if file.metadata().map_err(io_error)?.len() == 0 || hex::encode(hash.finalize()) != sha256 {
            return Err("外掛 DLL 空白或 SHA-256 不符，請重新取得可信任的套件。".into());
        }
        Ok(())
    }

    fn checked_dll(&self) -> Result<File, String> {
        if &Self::read(&self.manifest, self.installed)? != self {
            return Err("外掛說明已變更，請重新檢查套件。".into());
        }
        Self::open_dll(&self.manifest.with_file_name(LIBRARY))
    }

    fn open_dll(path: &Path) -> Result<File, String> {
        ordinary(path, false)?;
        let mut options = File::options();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        options.open(path).map_err(io_error)
    }
}

impl Catalog {
    pub fn open() -> Result<Self, String> {
        let available = std::env::current_exe()
            .map_err(io_error)?
            .with_file_name("PluginPackages");
        let local = std::env::var_os("LOCALAPPDATA").ok_or("找不到本機應用程式資料夾。")?;
        Self::open_at(
            available,
            PathBuf::from(local)
                .join("baseKeepass")
                .join("Plugins")
                .join(HOST),
        )
    }

    pub fn open_at(available: PathBuf, installed: PathBuf) -> Result<Self, String> {
        let mut catalog = Self {
            packages: vec![],
            store: installed,
            bundled: available,
        };
        catalog.refresh()?;
        #[cfg(windows)]
        native::cleanup(&catalog.store, &catalog.packages);
        Ok(catalog)
    }

    pub fn refresh(&mut self) -> Result<(), String> {
        let mut packages = std::collections::BTreeMap::new();
        for (root, installed) in [(&self.store, true), (&self.bundled, false)] {
            if !root.try_exists().map_err(io_error)? {
                continue;
            }
            directory(root, false)?;
            let mut paths = fs::read_dir(root)
                .map_err(io_error)?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()
                .map_err(io_error)?;
            paths.sort();
            for path in paths {
                if ordinary(&path, true).is_err() {
                    continue;
                }
                let Ok(package) = Package::read(&path.join(MANIFEST), installed) else {
                    continue;
                };
                if installed && path != root.join(package.folder()) {
                    continue;
                }
                packages
                    .entry(package.name.to_lowercase())
                    .or_insert(package);
            }
        }
        self.packages = packages.into_values().collect();
        Ok(())
    }

    pub fn inspect(path: &Path) -> Result<Package, String> {
        let package = Package::read(path, false)?;
        Package::verify(&mut package.checked_dll()?, &package.sha256)?;
        Ok(package)
    }

    /// 呼叫前須由使用者確認套件來源與原生程式碼的完整權限。
    pub fn install(&mut self, package: &Package) -> Result<(), String> {
        if package.installed {
            return Err("已安裝此外掛。".into());
        }
        let mut source = package.checked_dll()?;
        directory(&self.store, true)?;
        let folder = self.store.join(package.folder());
        fs::create_dir(&folder).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                "已有同名外掛或資料夾，無法覆寫。".into()
            } else {
                io_error(error)
            }
        })?;
        let dll = folder.join(LIBRARY);
        let manifest = folder.join(MANIFEST);
        let mut output = File::create_new(&dll).map_err(|error| {
            let _ = fs::remove_dir(&folder);
            io_error(error)
        })?;
        let result = (|| {
            io::copy(&mut source, &mut output).map_err(io_error)?;
            drop(output);
            Package::verify(&mut Package::open_dll(&dll)?, &package.sha256)?;
            let json = serde_json::to_vec(package).map_err(|_| "無法儲存外掛說明。")?;
            let mut file = File::create_new(&manifest).map_err(io_error)?;
            file.write_all(&json).map_err(|e| {
                drop(file);
                let _ = fs::remove_file(&manifest);
                io_error(e)
            })
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&dll);
            let _ = fs::remove_dir(&folder);
            return Err(error);
        }
        self.refresh()
    }

    fn installed(&self, name: &str) -> Result<&Package, String> {
        self.packages
            .iter()
            .find(|p| {
                p.installed
                    && p.name == name
                    && p.manifest == self.store.join(p.folder()).join(MANIFEST)
            })
            .ok_or_else(|| "找不到已安裝的外掛。".into())
    }

    pub fn remove(&mut self, name: &str) -> Result<(), String> {
        let package = self.installed(name)?;
        let folder = self.store.join(package.folder());
        drop(package.checked_dll()?);
        for entry in fs::read_dir(&folder).map_err(io_error)? {
            let path = entry.map_err(io_error)?.path();
            if path != folder.join(LIBRARY) && path != folder.join(MANIFEST) {
                return Err("安裝資料夾內含其他檔案，已取消移除。".into());
            }
            #[cfg(windows)]
            native::check_removable(&path)?;
        }
        fs::remove_file(folder.join(LIBRARY)).map_err(io_error)?;
        fs::remove_file(folder.join(MANIFEST)).map_err(io_error)?;
        fs::remove_dir(folder).map_err(io_error)?;
        self.refresh()
    }

    /// 僅在使用者要求啟用已信任的原生外掛時呼叫。
    pub fn load(&self, name: &str) -> Result<&'static PluginDescriptor, String> {
        let package = self.installed(name)?;
        #[cfg(windows)]
        return native::load(package, &self.store);
        #[cfg(not(windows))]
        Err(format!("僅支援 Windows 原生外掛（{}）。", package.name))
    }
}

#[cfg(windows)]
mod native;

#[cfg(test)]
mod tests;
