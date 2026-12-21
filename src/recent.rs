//! 僅記住開啟位置和伺服器登入資料。解鎖憑證不經過此模組。
use crate::{RED, RemoteForm, egui::*, remote};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const LIMIT: usize = 10;
const MAX_SIZE: usize = 1024 * 1024;

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Server {
    url: String,
    username: String,
    password: String,
}

impl Server {
    pub(super) fn take(form: &mut RemoteForm) -> Self {
        Self {
            url: std::mem::take(&mut form.url),
            username: std::mem::take(&mut form.username),
            password: std::mem::take(&mut form.password),
        }
    }

    pub(super) fn into_form(mut self) -> RemoteForm {
        RemoteForm {
            url: Zeroizing::new(std::mem::take(&mut self.url)),
            username: Zeroizing::new(std::mem::take(&mut self.username)),
            password: Zeroizing::new(std::mem::take(&mut self.password)),
            ..Default::default()
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Item {
    Local(PathBuf),
    WebDav(Server),
}

impl Item {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(a), Self::Local(b)) => a == b,
            (Self::WebDav(a), Self::WebDav(b)) => {
                a.username == b.username && remote::identity(&a.url) == remote::identity(&b.url)
            }
            _ => false,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Local(path) => path.display().to_string(),
            Self::WebDav(server) => {
                let url = server.url.split('?').next().unwrap_or_default();
                if server.username.is_empty() {
                    url.to_owned()
                } else {
                    format!("{}　·　{url}", server.username)
                }
            }
        }
    }
}

#[cfg(windows)]
fn protect(data: &mut [u8], seal: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    let blob = |s: &mut [u8]| CRYPT_INTEGER_BLOB {
        cbData: s.len() as u32,
        pbData: s.as_mut_ptr(),
    };
    let input = blob(data);
    let mut scope = *b"baseKeepass/recent/v1";
    let entropy = blob(&mut scope);
    let mut output = CRYPT_INTEGER_BLOB::default();
    // 僅限目前 Windows 使用者。DPAPI 輸出須清除後交回 LocalFree。
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return Err(io::Error::last_os_error());
        }
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes);
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

#[cfg(not(windows))]
fn protect(_: &mut [u8], _: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    Err(io::ErrorKind::Unsupported.into())
}

fn load(path: &Path) -> io::Result<Vec<Item>> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Ok(meta) if meta.is_file() && meta.len() <= MAX_SIZE as u64 => {}
        _ => return Err(io::ErrorKind::InvalidData.into()),
    }
    let mut sealed = Vec::new();
    fs::File::open(path)?
        .take(MAX_SIZE as u64 + 1)
        .read_to_end(&mut sealed)?;
    if sealed.len() > MAX_SIZE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let items: Vec<Item> = serde_json::from_slice(&protect(&mut sealed, false)?)?;
    if items.len() > LIMIT
        || items.iter().any(|item| match item {
            Item::Local(path) => !path.is_absolute(),
            Item::WebDav(server) => remote::identity(&server.url).is_err(),
        })
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(items)
}

fn save(path: &Path, items: &[Item]) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut plain = Zeroizing::new(serde_json::to_vec(items)?);
    if plain.len() > MAX_SIZE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let sealed = protect(&mut plain, true)?;
    if sealed.len() > MAX_SIZE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&sealed)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

pub(super) struct Store {
    path: Option<PathBuf>,
    // 僅在展開下拉選單時解密，收合後釋放。
    menu: Option<io::Result<Vec<Item>>>,
}

impl Default for Store {
    fn default() -> Self {
        #[cfg(all(windows, not(test)))]
        let path = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("baseKeepass/recent-v1.dpapi"));
        #[cfg(any(not(windows), test))]
        let path = None;
        Self { path, menu: None }
    }
}

impl Store {
    pub(super) fn close(&mut self) {
        self.menu = None;
    }

    #[cfg(test)]
    pub(super) fn at(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            menu: None,
        }
    }

    pub(super) fn update(&mut self, item: Item, remove: bool) -> io::Result<()> {
        self.menu = None;
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let mut items = load(path)?;
        items.retain(|v| !v.same(&item));
        if !remove {
            items.insert(0, item);
            items.truncate(LIMIT);
        }
        save(path, &items)
    }

    pub(super) fn picker(
        &mut self,
        ui: &mut Ui,
        remote_only: bool,
        error: &mut Option<&'static str>,
    ) -> Option<Item> {
        let Some(path) = self.path.as_ref() else {
            ui.colored_label(RED, "無法使用 Windows 加密儲存，本次不記錄最近清單。");
            return None;
        };
        let mut choice = None;
        let response = ComboBox::from_id_salt(("recent", remote_only))
            .selected_text(if remote_only {
                "最近開啟的遠端資料庫"
            } else {
                "最近開啟的資料庫"
            })
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                let Ok(items) = self.menu.get_or_insert_with(|| load(path)) else {
                    ui.colored_label(RED, "無法讀取最近清單，請手動開啟。");
                    return;
                };
                let mut empty = true;
                for (i, item) in items.iter().enumerate() {
                    if remote_only && matches!(item, Item::Local(_)) {
                        continue;
                    }
                    empty = false;
                    ui.horizontal(|ui| {
                        let width = (ui.available_width() - 80.).max(40.);
                        if ui
                            .add_sized(
                                [width, 32.],
                                Button::selectable(false, item.label()).truncate(),
                            )
                            .clicked()
                        {
                            choice = Some((i, false));
                        }
                        if ui
                            .button("移除")
                            .on_hover_text("僅從最近清單移除，不刪除資料庫。")
                            .clicked()
                        {
                            choice = Some((i, true));
                        }
                    });
                }
                if empty {
                    ui.label("尚無成功開啟的資料庫。");
                }
            });
        if response.inner.is_none() {
            self.menu = None;
        }
        let (i, remove) = choice?;
        let item = self.menu.take()?.ok()?.remove(i);
        if remove {
            *error = self.update(item, true).err().map(|_| "無法更新最近清單。");
            None
        } else {
            *error = None;
            Some(item)
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::{
        Remote, Vault,
        keys::Credentials,
        tests::{download, wait},
    };

    fn web(url: &str, user: &str, password: &str) -> Item {
        Item::WebDav(Server {
            url: url.into(),
            username: user.into(),
            password: password.into(),
        })
    }

    #[test]
    fn windows_store_updates_per_user_limits_and_removes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.dpapi");
        let mut store = Store {
            path: Some(path.clone()),
            menu: None,
        };
        for i in 0..LIMIT {
            store
                .update(Item::Local(dir.path().join(format!("{i}.kdbx"))), false)
                .unwrap();
        }
        let url = "https://example.org/file.kdbx?key=test-only";
        store.update(web(url, "a", "old"), false).unwrap();
        store.update(web(url, "b", "other"), false).unwrap();
        store
            .update(
                web(
                    "webdavs://EXAMPLE.ORG:443/file.kdbx?key=test-only",
                    "a",
                    "new",
                ),
                false,
            )
            .unwrap();
        let items = load(&path).unwrap();
        assert_eq!(items.len(), LIMIT);
        assert!(matches!(&items[0], Item::WebDav(s) if s.password == "new"));
        assert!(matches!(&items[1], Item::WebDav(s) if s.username == "b"));
        assert!(matches!(&items[2], Item::Local(_)));
        assert!(!items[0].label().contains('?'));
        store.update(web(url, "a", ""), true).unwrap();
        let items = load(&path).unwrap();
        assert_eq!(items.len(), LIMIT - 1);
        assert!(matches!(&items[0], Item::WebDav(s) if s.username == "b"));
    }

    #[test]
    fn pick_server_then_editing_url_clears_cached_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.dpapi");
        let mut store = Store {
            path: Some(path.clone()),
            menu: None,
        };
        store
            .update(
                web(
                    "https://example.org/db?token=hidden",
                    "demo",
                    "server-secret",
                ),
                false,
            )
            .unwrap();
        store
            .update(Item::Local(dir.path().join("local.kdbx")), false)
            .unwrap();
        let mut form = RemoteForm {
            show_password: true,
            allow_http: true,
            ..Default::default()
        };
        let ctx = Context::default();
        ctx.global_style_mut(|s| s.animation_time = 0.);
        let mut frame = |events: Vec<Event>, form: &mut RemoteForm| {
            let mut output = ctx.run_ui(
                RawInput {
                    events,
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800., 640.))),
                    ..Default::default()
                },
                |ui| {
                    assert!(!form.render(ui, &mut None, "下載並比較", &mut store));
                },
            );
            output.textures_delta.clear();
            output
                .shapes
                .into_iter()
                .filter_map(|shape| match shape.shape {
                    Shape::Text(t) => Some((
                        t.galley.text().to_owned(),
                        t.visual_bounding_rect().center(),
                    )),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let click = |pos, pressed| Event::PointerButton {
            pos,
            pressed,
            button: PointerButton::Primary,
            modifiers: Modifiers::NONE,
        };
        let point = |labels: &[(String, Pos2)], name: &str| {
            labels
                .iter()
                .find(|(label, _)| label.contains(name))
                .unwrap()
                .1
        };
        for target in ["demo", "移除"] {
            let pos = point(&frame(vec![], &mut form), "最近開啟的遠端資料庫");
            frame(vec![Event::PointerMoved(pos), click(pos, true)], &mut form);
            frame(vec![click(pos, false)], &mut form);
            let labels = frame(vec![], &mut form);
            assert!(
                !labels
                    .iter()
                    .any(|(label, _)| label.contains("local.kdbx")
                        || label.contains("server-secret"))
            );
            let row = labels
                .iter()
                .find(|(label, _)| label.contains("demo") && label.contains("example.org"))
                .unwrap();
            assert!(!row.0.contains("token"));
            let pos = point(&labels, target);
            frame(vec![Event::PointerMoved(pos), click(pos, true)], &mut form);
            frame(vec![click(pos, false)], &mut form);
            if target == "demo" {
                assert_eq!(form.username.as_str(), "demo");
                assert_eq!(form.password.as_str(), "server-secret");
                assert!(!form.allow_http && !form.show_password);
                let pos = point(&frame(vec![], &mut form), "貼上");
                frame(vec![Event::PointerMoved(pos), click(pos, true)], &mut form);
                frame(vec![click(pos, false)], &mut form);
                frame(vec![Event::Paste("x".into())], &mut form);
                assert!(form.username.is_empty() && form.password.is_empty());
            }
        }
        assert!(matches!(&load(&path).unwrap()[..], [Item::Local(_)]));
    }

    #[test]
    fn unlock_only_records_location_and_server_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.kdbx");
        let key = dir.path().join("test-key-file.key");
        let file = dir.path().join("recent.dpapi");
        let ctx = Context::default();
        let master = "test-kdbx-主密碼";
        let key_data = "a".repeat(64);
        fs::write(&key, &key_data).unwrap();
        Vault::create(
            &db,
            Credentials {
                file: Some(&key),
                password: Some(master),
            },
            master,
        )
        .unwrap();
        let (mut app, _server) = download(&ctx, fs::read(&db).unwrap(), None);
        let url = app.opening_remote.as_ref().unwrap().1.url.clone();
        app.recent.path = Some(file.clone());
        app.password.push_str("舊主密碼");
        app.key_file = Some(key.clone());
        app.key_only = true;
        app.select_recent(&ctx, web(&url, "dav-login", "dav-password"));
        assert!(app.key_file.is_none() && !app.key_only && app.password.is_empty());
        app.start_download(&ctx);
        assert!(app.error.is_some());
        let Some(Remote::Form(form)) = &mut app.remote else {
            panic!()
        };
        form.allow_http = true;
        app.start_download(&ctx);
        wait(|| {
            app.poll_download(&ctx);
            !matches!(app.remote, Some(Remote::Downloading(_)))
        });
        assert!(matches!(
            app.remote,
            Some(Remote::Ready { session: None, .. })
        ));
        assert!(!file.exists());
        app.password.push_str(master);
        app.unlock(&ctx);
        assert!(!file.exists() && app.workspace.is_none());
        app.password.push_str(master);
        app.key_file = Some(key.clone());
        app.unlock(&ctx);
        assert!(app.workspace.is_some() && app.opening_remote.is_none());
        app.lock(&ctx);
        let mut sealed = fs::read(&file).unwrap();
        let plain = protect(&mut sealed, false).unwrap();
        for text in [&url[..], "dav-login", "dav-password"] {
            assert!(!sealed.windows(text.len()).any(|p| p == text.as_bytes()));
            assert!(plain.windows(text.len()).any(|p| p == text.as_bytes()));
        }
        for text in [master, "test-key-file.key", &key_data] {
            assert!(!plain.windows(text.len()).any(|p| p == text.as_bytes()));
        }
        app.select_recent(&ctx, load(&file).unwrap().remove(0));
        assert!(app.key_file.is_none() && app.password.is_empty() && !app.key_only);
        let Some(Remote::Form(form)) = &app.remote else {
            panic!()
        };
        assert_eq!(form.url.as_str(), url);
        assert_eq!(form.username.as_str(), "dav-login");
        assert_eq!(form.password.as_str(), "dav-password");
        assert!(!form.show_password && !form.allow_http);

        app.recent.path = Some(file.clone());
        app.select_recent(&ctx, Item::Local(db.clone()));
        app.password.push_str(master);
        app.key_file = Some(key.clone());
        app.unlock(&ctx);
        assert!(matches!(&load(&file).unwrap()[0], Item::Local(path) if path==&db));
        app.lock(&ctx);
        assert!(app.key_file.is_none() && app.password.is_empty());

        fs::write(&file, b"invalid").unwrap();
        app.recent.path = Some(file.clone());
        app.password.push_str(master);
        app.key_file = Some(key);
        app.unlock(&ctx);
        assert!(app.workspace.unwrap().error.is_some());
        assert_eq!(fs::read(file).unwrap(), b"invalid");
    }
}
