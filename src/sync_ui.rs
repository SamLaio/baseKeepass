use crate::{
    GRAY, NAVY, RED, RemoteForm, TEAL, Vault, WHITE, Workspace, action, clear_edits,
    egui::*,
    remote, text,
    vault::transaction::{PARTIAL, Preview, Transfer},
};
use std::{path::PathBuf, time::Duration};

enum Phase {
    Connect(RemoteForm),
    Download(remote::Download),
    Preview(Box<Preview>),
    Upload(Box<Transfer>),
    Done {
        message: &'static str,
        success: bool,
    },
}

pub(crate) struct Screen {
    phase: Phase,
    recent: crate::recent::Store,
    error: Option<&'static str>,
    backups: Option<PathBuf>,
    reviewed: bool,
}

impl Screen {
    fn new() -> Self {
        Self {
            phase: Phase::Connect(RemoteForm::default()),
            recent: Default::default(),
            error: None,
            backups: None,
            reviewed: false,
        }
    }

    fn done(&mut self, message: &'static str, success: bool) {
        self.phase = Phase::Done { message, success };
    }

    fn preview(&mut self, vault: &mut Vault, bytes: Vec<u8>, session: remote::Session) {
        match vault.preview_sync(bytes, session) {
            Ok(Some(preview)) => self.phase = Phase::Preview(Box::new(preview)),
            Ok(None) => self.done("兩份資料庫內容已相同，未寫入檔案。", true),
            Err(err) => {
                if !vault.local_is_current() {
                    vault.invalidate();
                }
                self.done(err, false);
            }
        }
    }

    fn poll(&mut self, vault: &mut Vault) {
        match &mut self.phase {
            Phase::Download(download) => match download.poll() {
                Some(Ok((bytes, Some(session)))) => self.preview(vault, bytes, session),
                Some(Ok((_, None))) => self.done("伺服器未提供強 ETag，無法安全同步。", false),
                Some(Err(err)) => self.done(err, false),
                None => {}
            },
            Phase::Upload(transfer) => {
                if let Some(result) = vault.poll_sync(transfer) {
                    match result {
                        Ok(()) => self.done("同步完成。本機與遠端皆已寫入合併結果。", true),
                        Err(err) => self.done(err, false),
                    }
                }
            }
            _ => {}
        }
    }

    fn confirm(&mut self, vault: &mut Vault) {
        let previous = std::mem::replace(&mut self.phase, Phase::Connect(RemoteForm::default()));
        match previous {
            Phase::Preview(preview) => match vault.begin_sync(*preview) {
                Ok(transfer) => {
                    self.backups = Some(transfer.backups.clone());
                    self.phase = Phase::Upload(Box::new(transfer));
                }
                Err(err) => {
                    if !vault.local_is_current() {
                        vault.invalidate();
                    }
                    self.done(err, false);
                }
            },
            other => self.phase = other,
        }
    }

    fn render(&mut self, ui: &mut Ui, vault: &mut Vault, tabs: &crate::tabs::Tabs) -> bool {
        ui.label(text("與網址同步", 28., NAVY).strong());
        ui.add(Label::new(text(vault.path.display().to_string(), 14., GRAY)).wrap());
        let width = ui.available_width();
        let mut back = "取消同步";
        match &mut self.phase {
            Phase::Connect(form) => {
                ui.label(
                    "請選同一資料庫的 HTTPS 或 WebDAV 副本。僅在本機用相同的主密碼或金鑰檔解鎖，確認前不寫入。同步不新增最近紀錄。",
                );
                if form.render(ui, &mut self.error, "下載並比較", &mut self.recent) {
                    match tabs.check_remote(&form.url).and_then(|_| form.start()) {
                        Ok(download) => {
                            self.recent.close();
                            self.phase = Phase::Download(download);
                            self.error = None;
                        }
                        Err(err) => self.error = Some(err),
                    }
                    clear_edits(ui.ctx());
                    ui.ctx().request_repaint();
                }
            }
            Phase::Download(_) => {
                ui.spinner();
                ui.label("正在下載遠端副本…");
                ui.ctx().request_repaint_after(Duration::from_millis(75));
            }
            Phase::Preview(preview) => {
                ui.label(text("合併預覽", 21., TEAL).strong());
                ui.label(&preview.summary);
                ui.label(
                    "確認後會在本機資料庫旁建立獨立的加密備份資料夾，先更新遠端，再更新本機。兩端各自保留原本的 KDBX 版本。",
                );
                ui.colored_label(
                    RED,
                    "請確認雙方差異。其他裝置若同時編輯，可能需要重新同步。",
                );
                ui.checkbox(&mut self.reviewed, "我已核對合併摘要與備份位置");
                if ui
                    .add_enabled(self.reviewed, action("確認合併並寫回兩端", width, true))
                    .clicked()
                {
                    self.confirm(vault);
                    ui.ctx().request_repaint();
                }
            }
            Phase::Upload(_) => {
                ui.spinner();
                ui.label("正在更新遠端，確認成功後才會寫入本機。");
                ui.colored_label(
                    RED,
                    "鎖定或關閉會中止等待。遠端可能已更新，本機不會寫入，請重新確認。",
                );
                ui.ctx().request_repaint_after(Duration::from_millis(75));
                back = "停止等待並鎖定";
            }
            Phase::Done { message, success } => {
                ui.label(text(*message, 19., if *success { TEAL } else { RED }).strong());
                if !*success && *message != PARTIAL {
                    ui.label(if self.backups.is_some() {
                        "本機未寫入。請先確認伺服器檔案再重試。"
                    } else {
                        "本次同步未寫入本機或遠端。"
                    });
                }
                back = if vault.read_only() {
                    "鎖定並重新開啟"
                } else {
                    "返回資料庫"
                };
            }
        }
        if let Some(path) = &self.backups {
            ui.label("同步前加密備份（local.kdbx 和 remote.kdbx）");
            ui.add(Label::new(text(path.display().to_string(), 15., NAVY)).wrap());
        }
        ui.add(action(back, width, false)).clicked()
    }

    pub fn uploading(&self) -> bool {
        matches!(self.phase, Phase::Upload(_))
    }
}

impl Workspace {
    pub(crate) fn begin_sync_ui(&mut self, ctx: &Context) {
        if self.vault.is_remote() || self.vault.read_only() || self.sync.is_some() {
            return;
        }
        if self.dirty || self.deleting {
            self.error = Some("請先儲存或取消目前的變更，再與網址同步。");
            return;
        }
        self.plugins = Default::default();
        self.visible = false;
        self.times = None;
        self.error = None;
        self.notice = None;
        self.sync = Some(Screen::new());
        clear_edits(ctx);
    }

    pub(crate) fn show_sync(&mut self, ui: &mut Ui, tabs: &crate::tabs::Tabs) -> bool {
        let Some(screen) = &mut self.sync else {
            return false;
        };
        screen.poll(&mut self.vault);
        let mut close = false;
        let compact = ui.available_height() < 560.;
        let margin = Margin::symmetric(22, if compact { 8 } else { 24 });
        CentralPanel::default()
            .frame(Frame::NONE.fill(WHITE).inner_margin(margin))
            .show(ui, |ui| {
                ScrollArea::vertical().id_salt("sync").show(ui, |ui| {
                    if compact {
                        ui.spacing_mut().item_spacing.y = 4.;
                    }
                    close = screen.render(ui, &mut self.vault, tabs);
                });
            });
        if close {
            if self.vault.read_only() || screen.uploading() {
                return true;
            }
            self.sync = None;
            let id = self
                .selected
                .filter(|&id| self.vault.entry(id).is_some())
                .or_else(|| self.vault.search("").first().map(|entry| entry.0));
            self.query.clear();
            self.select(id, ui.ctx());
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        App, Remote,
        tests::{TestFile, download, wait},
    };
    use keepass::{Database, DatabaseKey, config::DatabaseVersion, db::fields::*};
    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    fn key() -> DatabaseKey {
        DatabaseKey::new().with_password("test")
    }

    fn bytes(db: &Database, key: DatabaseKey) -> Vec<u8> {
        let mut data = Vec::new();
        db.save(&mut data, key).unwrap();
        data
    }

    fn copies() -> (tempfile::TempDir, Workspace, Database) {
        copies_with_versions(1, 1)
    }

    fn copies_with_versions(
        local_minor: u16,
        remote_minor: u16,
    ) -> (tempfile::TempDir, Workspace, Database) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.kdbx");
        let mut local = Database::new();
        local.meta.generator = Some("KeePass".into());
        let mut remote = local.clone();
        local.config.version = DatabaseVersion::KDB4(local_minor);
        remote.config.version = DatabaseVersion::KDB4(remote_minor);
        remote.meta.generator = Some("other".into());
        local.root_mut().add_entry().set_unprotected(TITLE, "本機");
        remote.root_mut().add_group().add_entry().edit(|entry| {
            entry.set_unprotected(TITLE, "遠端");
            entry.set_unprotected(URL, "https://example.org/account");
            entry.set_protected(PASSWORD, "test-login");
        });
        fs::write(&path, bytes(&local, key())).unwrap();
        let ws = Workspace::new(Vault::open(&path, "test").unwrap());
        (dir, ws, remote)
    }

    fn prepare(ws: &mut Workspace, data: Vec<u8>) -> Arc<Mutex<TestFile>> {
        let ctx = Context::default();
        ws.begin_sync_ui(&ctx);
        let (mut app, file) = download(&ctx, data, Some(1));
        let Some(Remote::Ready {
            bytes,
            session: Some(session),
            ..
        }) = app.remote.take()
        else {
            panic!()
        };
        ws.sync
            .as_mut()
            .unwrap()
            .preview(&mut ws.vault, bytes.to_vec(), session);
        file
    }

    fn finish(ws: &mut Workspace) -> (&'static str, bool) {
        let screen = ws.sync.as_mut().unwrap();
        wait(|| {
            screen.poll(&mut ws.vault);
            !screen.uploading()
        });
        let Phase::Done { message, success } = screen.phase else {
            panic!()
        };
        (message, success)
    }

    #[test]
    fn sync_form_uses_available_width_and_keeps_buttons_visible() {
        let (dir, mut ws, _) = copies();
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        ws.vault.path = "local.kdbx".into();
        ws.begin_sync_ui(&ctx);
        ws.sync.as_mut().unwrap().recent =
            crate::recent::Store::at(dir.path().join("recent.dpapi"));
        let Phase::Connect(form) = &mut ws.sync.as_mut().unwrap().phase else {
            panic!()
        };
        form.url.push_str("https://example.org/vault.kdbx");
        let mut app = App {
            workspace: Some(ws),
            ..Default::default()
        };
        for (size, scale) in [
            (vec2(1680., 1000.) / 1.75, 1.75),
            (vec2(800., 560.), 1.),
            (vec2(1500., 880.), 1.),
        ] {
            let mut input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(scale);
            let mut render = || {
                ctx.run_ui(input.clone(), |ui| {
                    app.tab_bar(ui);
                    app.workspace
                        .as_mut()
                        .unwrap()
                        .show(ui, &[], &app.tabs, &mut app.idle);
                })
            };
            render().textures_delta.clear();
            let mut output = render();
            output.textures_delta.clear();
            let mut actions = Vec::new();
            let mut paste = Vec::new();
            for shape in output.shapes {
                if let Shape::Rect(r) = shape.shape {
                    if r.rect.width() > 400. && matches!(r.fill, TEAL | crate::PALE) {
                        actions.push(r.rect);
                        assert!(
                            shape.clip_rect.contains_rect(r.rect),
                            "尺寸 {size:?}，區域 {:?}，按鈕 {:?}",
                            shape.clip_rect,
                            r.rect
                        );
                    } else if r.fill == crate::PAPER {
                        paste.push(r.rect.right());
                    }
                }
            }
            assert_eq!(actions.len(), 2);
            assert_eq!(actions[0].x_range(), actions[1].x_range());
            assert!(actions[0].width() >= size.x - 64.);
            assert_eq!(paste, [actions[0].right(); 3]);
        }
    }

    #[test]
    fn sync_preserves_each_copy_version() {
        for (here, there) in [(0, 1), (1, 0), (0, 0)] {
            let (_dir, mut ws, remote) = copies_with_versions(here, there);
            let file = prepare(&mut ws, bytes(&remote, key()));
            let screen = ws.sync.as_mut().unwrap();
            assert!(matches!(screen.phase, Phase::Preview(_)));
            screen.confirm(&mut ws.vault);
            let (message, ok) = finish(&mut ws);
            assert!(ok, "{message}");
            for (data, version) in [
                (fs::read(&ws.vault.path).unwrap(), here),
                (file.lock().unwrap().bytes.clone(), there),
            ] {
                let db = Database::parse(&data, key()).unwrap();
                assert_eq!(db.config.version, DatabaseVersion::KDB4(version));
                assert_eq!(db.iter_all_entries().count(), 2);
            }
        }
    }

    #[test]
    fn sync_blocks_41_features_before_writing_either_copy() {
        let (_dir, mut ws, mut remote) = copies_with_versions(0, 1);
        remote.root_mut().add_group().tags.push("群組標籤".into());
        let before = fs::read(&ws.vault.path).unwrap();
        let data = bytes(&remote, key());
        let file = prepare(&mut ws, data.clone());
        let (message, ok) = finish(&mut ws);
        assert!(!ok && message.contains("4.1"), "{message}");
        assert_eq!(fs::read(&ws.vault.path).unwrap(), before);
        let remote = file.lock().unwrap();
        assert_eq!(remote.version, Some(1));
        assert_eq!(remote.bytes, data);
    }

    #[test]
    fn sync_requires_confirmation_preserves_original_backups_and_supports_browser() {
        let (_dir, mut ws, remote) = copies();
        let local_before = fs::read(&ws.vault.path).unwrap();
        let remote_before = bytes(&remote, key());
        let file = prepare(&mut ws, remote_before.clone());
        let screen = ws.sync.as_mut().unwrap();
        let Phase::Preview(preview) = &screen.phase else {
            panic!()
        };
        assert!(!preview.summary.contains("test-login"));
        assert!(screen.backups.is_none());
        assert_eq!(fs::read(&ws.vault.path).unwrap(), local_before);
        assert_eq!(file.lock().unwrap().version, Some(1));
        screen.confirm(&mut ws.vault);
        assert!(screen.uploading() && !ws.vault.allows_plugins());
        let backups = screen.backups.clone().unwrap();
        let (message, ok) = finish(&mut ws);
        assert!(ok, "{message}");
        assert_eq!(fs::read(backups.join("local.kdbx")).unwrap(), local_before);
        assert_eq!(
            fs::read(backups.join("remote.kdbx")).unwrap(),
            remote_before
        );
        assert_eq!(file.lock().unwrap().version, Some(2));
        let data = file.lock().unwrap().bytes.clone();
        let local_bytes = fs::read(&ws.vault.path).unwrap();
        assert_ne!(data, local_bytes);
        let other = Database::parse(&data, key()).unwrap();
        let local = Database::parse(&local_bytes, key()).unwrap();
        assert_eq!(local.meta.generator.as_deref(), Some("KeePass"));
        assert_eq!(other.meta.generator.as_deref(), Some("other"));
        assert_eq!(other.iter_all_entries().count(), 2);
        assert_eq!(local.iter_all_entries().count(), 2);
        let site = "https://example.org";
        let ids = ws.vault.login_ids(site);
        assert_eq!(ids.len(), 1);
        assert_eq!(ws.vault.login(ids[0], site).unwrap().password, "test-login");
        assert!(!ws.vault.path.with_added_extension("lock").exists());
        ws.sync = None;
        let _file = prepare(&mut ws, data);
        assert!(matches!(
            ws.sync.as_ref().unwrap().phase,
            Phase::Done { success: true, .. }
        ));
        assert!(ws.sync.as_ref().unwrap().backups.is_none());
    }

    #[test]
    fn sync_refuses_wrong_key_unrelated_root_and_external_edits_before_upload() {
        let (_dir, mut ws, remote) = copies();
        let before = fs::read(&ws.vault.path).unwrap();
        for data in [
            bytes(&remote, DatabaseKey::new().with_password("different")),
            bytes(&Database::new(), key()),
        ] {
            let file = prepare(&mut ws, data);
            assert!(matches!(
                ws.sync.as_ref().unwrap().phase,
                Phase::Done { success: false, .. }
            ));
            assert_eq!(fs::read(&ws.vault.path).unwrap(), before);
            assert_eq!(file.lock().unwrap().version, Some(1));
            ws.sync = None;
        }
        let file = prepare(&mut ws, bytes(&remote, key()));
        fs::write(&ws.vault.path, b"external").unwrap();
        ws.sync.as_mut().unwrap().confirm(&mut ws.vault);
        assert!(!finish(&mut ws).1);
        assert_eq!(fs::read(&ws.vault.path).unwrap(), b"external");
        assert_eq!(file.lock().unwrap().version, Some(1));
        assert!(!ws.vault.allows_plugins());
    }

    #[test]
    fn sync_conflict_and_partial_update_keep_backups_and_block_stale_queries() {
        for partial in [false, true] {
            let (_dir, mut ws, remote) = copies();
            let before = fs::read(&ws.vault.path).unwrap();
            let file = prepare(&mut ws, bytes(&remote, key()));
            file.lock().unwrap().conflict = !partial;
            let screen = ws.sync.as_mut().unwrap();
            screen.confirm(&mut ws.vault);
            let backups = screen.backups.clone().unwrap();
            if partial {
                fs::write(&ws.vault.path, b"external").unwrap();
            }
            let (message, success) = finish(&mut ws);
            assert!(!success);
            assert_eq!(message == PARTIAL, partial);
            assert_eq!(
                file.lock().unwrap().version,
                Some(if partial { 2 } else { 1 })
            );
            assert_eq!(fs::read(backups.join("local.kdbx")).unwrap(), before);
            assert_eq!(
                fs::read(&ws.vault.path).unwrap(),
                if partial {
                    b"external".to_vec()
                } else {
                    before
                }
            );
            assert!(!ws.vault.allows_plugins() && ws.vault.read_only());
            assert!(!ws.vault.path.with_added_extension("lock").exists());
        }
    }

    #[test]
    fn sync_does_not_discard_unsaved_draft_and_lock_drops_transaction() {
        let (_dir, mut ws, remote) = copies();
        let path = ws.vault.path.clone();
        let original = fs::read(&path).unwrap();
        let ctx = Context::default();
        ws.draft.password = "未儲存".into();
        ws.dirty = true;
        ws.begin_sync_ui(&ctx);
        assert!(ws.sync.is_none() && ws.dirty && ws.error.is_some());
        assert_eq!(ws.draft.password, "未儲存");
        ws.select(ws.selected, &ctx);
        let _file = prepare(&mut ws, bytes(&remote, key()));
        let screen = ws.sync.as_mut().unwrap();
        screen.confirm(&mut ws.vault);
        assert!(screen.uploading());
        let mut app = App {
            path: Some(path.clone()),
            workspace: Some(ws),
            ..Default::default()
        };
        app.lock(&ctx);
        assert!(app.workspace.is_none() && app.error.is_some());
        assert!(!path.with_added_extension("lock").exists());
        assert_eq!(fs::read(path).unwrap(), original);
    }
}
