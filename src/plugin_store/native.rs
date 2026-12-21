use super::{Package, Path, PluginDescriptor, abi, directory, io_error};
use std::{
    collections::HashMap,
    fs, io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    ptr,
    sync::{LazyLock, Mutex},
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

type Loaded = Result<&'static PluginDescriptor, String>;
static LOADED: LazyLock<Mutex<HashMap<String, Loaded>>> = LazyLock::new(Mutex::default);

// 先檢查兩個檔案的唯讀屬性和共用鎖，避免只刪除其中一個。
pub(super) fn check_removable(path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };
    let file = fs::File::options()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(io_error)?;
    if file.metadata().map_err(io_error)?.permissions().readonly() {
        return Err("外掛包含唯讀檔案，已取消移除。".into());
    }
    Ok(())
}

pub(super) fn cleanup(store: &Path, packages: &[Package]) {
    let runtime = store.join("runtime");
    if directory(&runtime, false).is_err() {
        return;
    }
    let Ok(files) = fs::read_dir(&runtime) else {
        return;
    };
    for file in files.flatten() {
        let path = file.path();
        let Some(hash) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_suffix(".dll"))
        else {
            continue;
        };
        if hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && !packages.iter().any(|p| p.installed && p.sha256 == hash)
            && Package::open_dll(&path)
                .and_then(|mut f| Package::verify(&mut f, hash))
                .is_ok()
        {
            let _ = fs::remove_file(path);
        }
    }
}

pub(super) fn load(package: &Package, store: &Path) -> Loaded {
    let mut source = package.checked_dll()?;
    let mut loaded = LOADED.lock().map_err(|_| "外掛載入失敗。")?;
    let descriptor = if let Some(result) = loaded.get(&package.sha256) {
        Package::verify(&mut source, &package.sha256)?;
        result.clone()?
    } else {
        // DLL 在程式結束前可能被鎖定，僅載入私有副本，保留移除安裝檔的能力。
        let runtime = store.join("runtime");
        directory(&runtime, true)?;
        let path = runtime.join(format!("{}.dll", package.sha256));
        if path.try_exists().map_err(io_error)? {
            Package::verify(&mut source, &package.sha256)?;
        } else {
            let mut copy = tempfile::NamedTempFile::new_in(&runtime).map_err(io_error)?;
            io::copy(&mut source, &mut copy).map_err(io_error)?;
            let tmp = copy.into_temp_path();
            Package::verify(&mut Package::open_dll(&tmp)?, &package.sha256)?;
            tmp.persist_noclobber(&path)
                .map_err(|e| io_error(e.error))?;
        }
        let mut locked = Package::open_dll(&path)?;
        Package::verify(&mut locked, &package.sha256)?;
        let result = resolve(&path);
        loaded.insert(package.sha256.clone(), result.clone());
        result?
    };
    if descriptor.name != package.name {
        return Err("外掛名稱與說明檔不符。".into());
    }
    Ok(descriptor)
}

fn resolve(path: &Path) -> Loaded {
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // 僅載入已驗證、鎖定的絕對路徑。相依 DLL 限系統目錄。
    let handle =
        unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if handle.is_null() {
        return Err(format!(
            "無法載入外掛，請檢查 DLL 和處理器架構（{}）。",
            io::Error::last_os_error()
        ));
    }
    // 外掛可以保留函式、靜態字串及背景作業，因此不呼叫 FreeLibrary。
    let symbol = unsafe { GetProcAddress(handle, c"basekeepass_plugin_v1".as_ptr().cast()) }
        .ok_or("找不到外掛匯出函式。")?;
    // 可信任的 export_plugin! 使用相同的 C 函式簽章，建置相符才回傳靜態描述元。
    let entry: unsafe extern "C" fn(u64) -> *const () = unsafe { std::mem::transmute(symbol) };
    unsafe { entry(abi()).cast::<PluginDescriptor>().as_ref() }
        .ok_or_else(|| "外掛與主程式的編譯器或建置設定不符，請使用相同設定重新建置。".into())
}
