use super::*;
use std::path::Path;

#[derive(Default)]
pub(super) struct Tabs {
    // 目前頁由 App.workspace 持有，其他頁保留原順序。開檔畫面固定在最後。
    pub(super) others: Vec<Workspace>,
    current: usize,
}

impl Tabs {
    pub(super) fn contains_local(&self, path: &Path) -> bool {
        let canonical = path.canonicalize().ok();
        let identity = vault::file_identity(path).map(|(id, _)| id);
        self.others.iter().any(|ws| {
            !ws.vault.is_remote()
                && (ws.vault.path == path
                    || identity.is_some_and(|id| {
                        vault::file_identity(&ws.vault.path).is_some_and(|(other, _)| other == id)
                    })
                    || canonical.as_ref().is_some_and(|key| {
                        ws.vault
                            .path
                            .canonicalize()
                            .as_ref()
                            .is_ok_and(|p| p == key)
                    }))
        })
    }

    pub(super) fn check_remote(&self, url: &str) -> Result<[u8; 32], &'static str> {
        let id = remote::identity(url)?;
        if self
            .others
            .iter()
            .any(|ws| ws.vault.remote_identity() == Some(id))
        {
            return Err("這個 WebDAV 網址已在另一分頁開啟。若要同步，請先關閉該頁。");
        }
        Ok(id)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Close {
    Tab,
    Lock,
    Window,
}

impl Workspace {
    pub(super) fn unsaved(&self) -> bool {
        self.dirty
            || self.vault.uploading()
            || self.sync.as_ref().is_some_and(sync_ui::Screen::uploading)
            || self.details.editing_folder()
            || self.details.confirming_attachment()
    }

    fn busy(&self) -> bool {
        self.vault.uploading() || self.sync.is_some() || self.rekey.is_some()
    }

    fn deactivate(&mut self) {
        self.plugins = Host::default();
        self.details.hide();
        self.copy = None;
        self.copy_notice = None;
        self.visible = false;
        self.deleting = false;
    }

    fn tab_name(&self, index: usize) -> String {
        let name = self
            .vault
            .path
            .file_name()
            .map_or_else(|| "WebDAV".into(), |n| n.to_string_lossy());
        let mark = if self.unsaved() {
            " *"
        } else if self.vault.read_only() {
            "（唯讀）"
        } else {
            ""
        };
        format!("{}. {name}{mark}", index + 1)
    }
}

impl App {
    pub(super) fn clear_transient(&mut self, ctx: &Context) {
        self.auto_type.stop();
        self.clipboard.expire(ctx, true);
        clear_edits(ctx);
        ctx.memory_mut(|m| m.surrender_focus(m.focused().unwrap_or(Id::NULL)));
        if let Some(selection) = ctx.plugin_opt::<text_selection::LabelSelectionState>() {
            *selection.lock() = Default::default();
        }
        ctx.request_repaint();
    }

    pub(super) fn clear_open_form(&mut self, ctx: &Context) {
        self.clear_transient(ctx);
        self.remote = None;
        self.opening_remote = None;
        self.recent.close();
        self.key_file = None;
        self.key_only = false;
        self.password.zeroize();
        self.confirmation.zeroize();
        self.path = None;
        self.creating = false;
        self.error = None;
        self.local_version = None;
    }

    fn switch_tab(&mut self, ctx: &Context, index: Option<usize>) {
        if self.workspace.as_ref().is_some_and(Workspace::busy) {
            return;
        }
        let n = self.tabs.others.len() + usize::from(self.workspace.is_some());
        if index.is_some_and(|i| i >= n || (self.workspace.is_some() && i == self.tabs.current)) {
            return;
        }
        self.clear_open_form(ctx);
        if let Some(mut ws) = self.workspace.take() {
            ws.deactivate();
            self.tabs.others.insert(self.tabs.current, ws);
        }
        self.tabs.current = index.unwrap_or(n);
        if let Some(i) = index {
            let ws = self.tabs.others.remove(i);
            self.path = (!ws.vault.is_remote()).then(|| ws.vault.path.clone());
            self.workspace = Some(ws);
        }
    }

    fn close_current(&mut self, ctx: &Context) {
        self.workspace = None;
        if self.tabs.others.is_empty() {
            self.path = None;
            self.lock(ctx);
        } else {
            self.switch_tab(ctx, Some(self.tabs.current.min(self.tabs.others.len() - 1)));
        }
    }

    pub(super) fn request_close(&mut self, ctx: &Context, mode: Close) {
        self.auto_type.stop();
        if matches!(mode, Close::Tab) {
            if self.workspace.as_ref().is_some_and(Workspace::busy) {
                return;
            }
            if !self.workspace.as_ref().is_some_and(Workspace::unsaved) {
                self.close_current(ctx);
                return;
            }
        } else if !self.has_unsaved_changes() {
            self.lock(ctx);
            return;
        }
        self.close_pending = Some(mode);
        ctx.request_repaint();
    }

    fn confirm_close(&mut self, ctx: &Context, mode: Close) {
        let mut discard = false;
        Modal::new(Id::unique("close-unsaved")).show(ctx, |ui| {
            ui.heading("尚有未儲存的變更");
            let label = if matches!(mode, Close::Tab) {
                "捨棄並關閉此頁"
            } else {
                let count = self
                    .workspace
                    .iter()
                    .chain(&self.tabs.others)
                    .filter(|ws| ws.unsaved())
                    .count();
                ui.label(format!(
                    "共有 {count} 個分頁尚未儲存。若已送出 WebDAV 寫入，伺服器仍可能完成更新。"
                ));
                if matches!(mode, Close::Lock) {
                    "捨棄並鎖定全部"
                } else {
                    "捨棄並關閉全部"
                }
            };
            ui.horizontal(|ui| {
                if ui.button("返回").clicked() {
                    self.close_pending = None;
                }
                discard = ui.button(label).clicked();
            });
        });
        if discard {
            self.close_pending = None;
            match mode {
                Close::Tab => self.close_current(ctx),
                Close::Lock => self.lock(ctx),
                Close::Window => {
                    self.lock(ctx);
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }

    pub(super) fn tab_bar(&mut self, ui: &mut Ui) -> bool {
        if let Some(pending) = self.close_pending {
            self.confirm_close(ui.ctx(), pending);
            return true;
        }
        if self.workspace.is_none() && self.tabs.others.is_empty() {
            return false;
        }
        let current = self.tabs.current;
        let count = self.tabs.others.len() + 1;
        let enabled = !self.workspace.as_ref().is_some_and(Workspace::busy);
        let mut next = None;
        let mut close = false;
        let mut open = false;
        let mut lock = false;
        if enabled {
            ui.input_mut(|i| {
                if i.consume_key(Modifiers::CTRL | Modifiers::SHIFT, Key::Tab) {
                    next = Some((current + count - 1) % count);
                } else if i.consume_key(Modifiers::CTRL, Key::Tab) {
                    next = Some((current + 1) % count);
                }
                open = self.workspace.is_some() && i.consume_key(Modifiers::CTRL, Key::O);
                close = i.consume_key(Modifiers::CTRL, Key::W);
            });
        }
        Panel::top("database-tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    if self.workspace.is_some() {
                        open |= ui
                            .button("＋ 開啟")
                            .on_hover_text("Ctrl+O · 切換或開新頁會停用外掛及自動輸入")
                            .clicked();
                    }
                    close |= ui.button("關閉此頁").on_hover_text("Ctrl+W").clicked();
                })
                .response
                .on_disabled_hover_text("請先完成目前的儲存、同步或主金鑰變更。");
                if self.workspace.is_none() {
                    lock = ui.button("鎖定全部").clicked()
                        || ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::L));
                } else if enabled {
                    self.auto_type.settings(ui);
                }
                let mut others = self.tabs.others.iter();
                ScrollArea::horizontal()
                    .id_salt("database-tabs-scroll")
                    .show(ui, |ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            for i in 0..count {
                                let item = if i == current {
                                    self.workspace.as_ref()
                                } else {
                                    others.next()
                                };
                                let label = item
                                    .map_or_else(|| "開啟資料庫".to_string(), |w| w.tab_name(i));
                                let label = RichText::new(label);
                                let response = ui.selectable_label(
                                    i == current,
                                    if i == current {
                                        label.color(WHITE)
                                    } else {
                                        label
                                    },
                                );
                                if response.clicked() && i != current {
                                    next = Some(i);
                                }
                                if let Some(ws) = item.filter(|w| !w.vault.is_remote()) {
                                    response.on_hover_text(ws.vault.path.display().to_string());
                                }
                            }
                        });
                    });
            });
        });
        if lock {
            self.request_close(ui.ctx(), Close::Lock);
        } else if close {
            self.request_close(ui.ctx(), Close::Tab);
        } else if open {
            self.switch_tab(ui.ctx(), None);
        } else if let Some(i) = next.filter(|&i| i != current) {
            self.switch_tab(ui.ctx(), Some(i));
        } else {
            if self.workspace.is_some() && enabled {
                let (before, after) = self.tabs.others.split_at(current);
                self.auto_type
                    .poll(ui.ctx(), before.iter().chain(&self.workspace).chain(after));
            } else {
                self.auto_type.stop();
            }
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{download, finish};
    use egui::text_edit::TextEditState;

    fn create(app: &mut App, ctx: &Context, folder: &Path, name: &str) {
        app.path = Some(folder.join(format!("{name}.kdbx")));
        app.creating = true;
        app.password.push_str(name);
        app.confirmation.push_str(name);
        app.unlock(ctx);
        assert!(app.workspace.is_some(), "{:?}", app.error);
    }

    fn shortcut(app: &mut App, ctx: &Context, key: Key, shift: bool) {
        let modifiers = Modifiers {
            ctrl: true,
            shift,
            command: true,
            ..Default::default()
        };
        let event = |pressed| Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800., 560.))),
            events: vec![event(true), event(false)],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            app.tab_bar(ui);
            assert!(ui.available_height() >= 450.);
        });
        output.textures_delta.clear();
    }

    fn type_in_password(ctx: &Context, app: &mut App, input: Event) {
        let id = Id::unique("test-password");
        let ws = app.workspace.as_mut().unwrap();
        let mut output = ctx.run_ui(
            RawInput {
                events: vec![input],
                ..Default::default()
            },
            |ui| {
                ui.memory_mut(|m| m.request_focus(id));
                ui.add(
                    TextEdit::singleline(&mut ws.draft.password)
                        .id(id)
                        .password(true),
                );
            },
        );
        output.textures_delta.clear();
    }

    #[test]
    fn hard_links_block_duplicate_open_and_atomic_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::default();
        let mut app = App::default();
        create(&mut app, &ctx, dir.path(), "A");
        let first = app.path.clone().unwrap();
        let before = fs::read(&first).unwrap();
        let alias = dir.path().join("alias.kdbx");
        fs::hard_link(&first, &alias).unwrap();
        let ws = app.workspace.as_mut().unwrap();
        ws.draft.title = "must not write".into();
        ws.save(&ctx);
        assert!(ws.error.is_some());
        assert_eq!(fs::read(&first).unwrap(), before);
        assert_eq!(fs::read(&alias).unwrap(), before);
        assert!(Vault::open(&alias, "A").unwrap().read_only());
        app.switch_tab(&ctx, None);
        app.path = Some(alias);
        app.password.push('A');
        app.unlock(&ctx);
        assert!(app.workspace.is_none() && app.error.unwrap().contains("已開啟"));
    }

    #[test]
    fn ctrl_z_cannot_restore_password_from_another_tab() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::default();
        let mut app = App::default();
        create(&mut app, &ctx, dir.path(), "A");
        app.switch_tab(&ctx, None);
        let other_dir = tempfile::tempdir().unwrap();
        create(&mut app, &ctx, other_dir.path(), "A");
        assert_eq!(app.tabs.others[0].tab_name(0), "1. A.kdbx");
        assert_eq!(app.workspace.as_ref().unwrap().tab_name(1), "2. A.kdbx");
        app.switch_tab(&ctx, Some(0));
        let undo = Event::Key {
            key: Key::Z,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::CTRL | Modifiers::COMMAND,
        };
        let ws = app.workspace.as_mut().unwrap();
        ws.draft.password = "only-A".into();
        ws.dirty = true;
        type_in_password(&ctx, &mut app, Event::Text("!".into()));
        assert_eq!(app.workspace.as_ref().unwrap().draft.password, "only-A!");
        type_in_password(&ctx, &mut app, undo.clone());
        assert_eq!(app.workspace.as_ref().unwrap().draft.password, "only-A");
        type_in_password(&ctx, &mut app, Event::Text("?".into()));
        shortcut(&mut app, &ctx, Key::Tab, false);
        type_in_password(&ctx, &mut app, undo);
        assert!(app.workspace.as_ref().unwrap().draft.password.is_empty());
        shortcut(&mut app, &ctx, Key::Tab, false);
        assert_eq!(app.workspace.as_ref().unwrap().draft.password, "only-A?");
    }

    #[test]
    fn shortcuts_keep_order_drafts_and_keys_but_revoke_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::default();
        let mut app = App::default();
        create(&mut app, &ctx, dir.path(), "A");
        let first = app.path.clone().unwrap();
        let ws = app.workspace.as_mut().unwrap();
        ws.draft.title = "only A".into();
        ws.draft.password = "synthetic".into();
        ws.query = "filter A".into();
        ws.dirty = true;
        ws.plugins.share = true;
        ws.details.grant.enabled = true;
        ws.visible = true;
        let id = Id::unique("secret");
        TextEditState::default().store(&ctx, id);
        shortcut(&mut app, &ctx, Key::O, false);
        assert!(app.workspace.is_none() && app.path.is_none() && app.has_unsaved_changes());
        assert!(TextEditState::load(&ctx, id).is_none());
        assert!(!app.tabs.others[0].plugins.share && !app.tabs.others[0].details.grant.enabled);
        app.path = Some(dir.path().join(".").join("A.kdbx"));
        app.password.push('A');
        app.unlock(&ctx);
        assert!(app.error.unwrap().contains("已開啟") && app.password.is_empty());
        app.back(&ctx);
        create(&mut app, &ctx, dir.path(), "B");
        let second = app.path.clone().unwrap();
        let b = fs::read(&second).unwrap();
        shortcut(&mut app, &ctx, Key::O, false);
        create(&mut app, &ctx, dir.path(), "C");
        shortcut(&mut app, &ctx, Key::Tab, false);
        assert_eq!(app.path.as_ref(), Some(&first));
        let ws = app.workspace.as_mut().unwrap();
        assert!(
            ws.dirty && !ws.visible && ws.query == "filter A" && ws.draft.password == "synthetic"
        );
        shortcut(&mut app, &ctx, Key::W, false);
        assert!(matches!(app.close_pending, Some(Close::Tab)));
        app.close_pending = None;
        shortcut(&mut app, &ctx, Key::Tab, true);
        assert_eq!(app.tabs.current, 2);
        shortcut(&mut app, &ctx, Key::W, false);
        assert_eq!(app.path.as_ref(), Some(&second));
        assert!(app.workspace.as_ref().unwrap().draft.password.is_empty());
        app.request_close(&ctx, Close::Lock);
        assert!(matches!(app.close_pending, Some(Close::Lock)));
        app.close_pending = None;
        shortcut(&mut app, &ctx, Key::Tab, false);
        app.workspace.as_mut().unwrap().save(&ctx);
        assert!(!app.has_unsaved_changes());
        app.request_close(&ctx, Close::Lock);
        assert!(app.workspace.is_none() && app.tabs.others.is_empty());
        assert_eq!(fs::read(second).unwrap(), b);
        assert_eq!(Vault::open(&first, "A").unwrap().search("only A").len(), 1);
    }

    #[test]
    fn webdav_upload_stays_on_its_tab_and_failed_open_clears_secrets() {
        let ctx = Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.kdbx");
        Vault::create(&path, "test", "test").unwrap();
        let original = fs::read(&path).unwrap();
        let (mut app, server) = download(&ctx, original.clone(), Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        let id = app.opening_remote.as_ref().unwrap().0;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        assert_eq!(ws.vault.remote_identity(), Some(id));
        ws.draft.title = "only remote".into();
        ws.save(&ctx);
        assert!(ws.vault.uploading());
        app.switch_tab(&ctx, None);
        app.request_close(&ctx, Close::Tab);
        assert!(app.workspace.is_some() && app.has_unsaved_changes());
        finish(app.workspace.as_mut().unwrap(), &ctx);
        app.switch_tab(&ctx, None);
        app.path = Some(path.clone());
        app.password.push_str("bad");
        app.unlock(&ctx);
        assert!(app.workspace.is_none() && app.password.is_empty());
        app.password.push_str("test");
        app.unlock(&ctx);
        assert!(app.workspace.as_ref().unwrap().draft.title.is_empty());
        app.workspace.as_mut().unwrap().begin_sync_ui(&ctx);
        app.switch_tab(&ctx, Some(0));
        assert_eq!(app.path.as_ref(), Some(&path));
        app.workspace.as_mut().unwrap().sync = None;
        app.switch_tab(&ctx, None);
        app.password.push_str("unsent");
        app.key_file = Some(path.clone());
        app.switch_tab(&ctx, Some(0));
        assert!(app.password.is_empty() && app.key_file.is_none() && app.path.is_none());
        assert_eq!(app.workspace.as_ref().unwrap().draft.title, "only remote");
        assert_eq!(fs::read(path).unwrap(), original);
        assert_ne!(server.lock().unwrap().bytes, original);
    }

    #[test]
    fn readonly_remote_duplicate_url_alias_is_blocked_before_network() {
        let ctx = Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("demo.kdbx");
        Vault::create(&path, "test", "test").unwrap();
        let (mut app, _server) = download(&ctx, fs::read(path).unwrap(), None);
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        assert!(ws.vault.read_only() && ws.vault.remote_identity().is_some());
        assert_eq!(ws.tab_name(0), "1. WebDAV（唯讀）");
        ws.vault.set_remote_identity(Some(
            remote::identity("webdavs://EXAMPLE.invalid:443/private?x=1").unwrap(),
        ));
        app.switch_tab(&ctx, None);
        let url = "https://example.invalid/private?x=1";
        assert!(app.tabs.check_remote(url).is_err());
        app.remote = Some(Remote::Form(RemoteForm {
            url: Zeroizing::new(url.into()),
            ..Default::default()
        }));
        app.start_download(&ctx);
        assert!(app.error.unwrap().contains("另一分頁"));
        assert!(matches!(app.remote, Some(Remote::Form(_))));
        app.request_close(&ctx, Close::Tab);
        assert!(app.workspace.is_some() && app.tabs.others.is_empty() && app.remote.is_none());
    }
}
