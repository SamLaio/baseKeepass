use super::*;
use crate::keys::Credentials;

#[derive(Default)]
struct KeyInput {
    password: Zeroizing<String>,
    confirmation: Zeroizing<String>,
    file: Option<PathBuf>,
    only: bool,
}

impl KeyInput {
    fn credentials(&self) -> Credentials<'_> {
        Credentials {
            password: (!self.only).then_some(self.password.as_str()),
            file: self.file.as_deref(),
        }
    }

    fn render(&mut self, ui: &mut Ui, new: bool) -> bool {
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("選取金鑰檔…").clicked()
                && let Some(file) = rfd::FileDialog::new().set_title("請選擇金鑰檔").pick_file()
            {
                self.file = Some(file);
                changed = true;
            }
            if self.file.is_some() && ui.button("移除").clicked() {
                self.file = None;
                self.only = false;
                changed = true;
            }
            if let Some(file) = self.file.as_deref().and_then(|p| p.file_name()) {
                ui.add(
                    Label::new(file.to_string_lossy())
                        .truncate()
                        .selectable(false),
                );
            }
        });
        if self.file.is_some()
            && ui
                .checkbox(&mut self.only, "只使用金鑰檔，不加入主密碼")
                .changed()
        {
            self.password.zeroize();
            self.confirmation.zeroize();
            clear_edits(ui.ctx());
            changed = true;
        }
        if !self.only {
            let prompt = if new {
                "新主密碼"
            } else {
                "目前主密碼"
            };
            changed |= paste_field(
                ui,
                field(&mut self.password, "master", true).hint_text(prompt),
            )
            .changed();
            if new {
                changed |= paste_field(
                    ui,
                    field(&mut self.confirmation, "confirm", true).hint_text("再次輸入新主密碼"),
                )
                .changed();
            }
            if self.file.is_some() && self.password.is_empty() {
                ui.label("主密碼留空代表空密碼加金鑰檔。");
            }
        }
        changed
    }
}

#[derive(Default)]
pub(super) struct KeyChange {
    old: KeyInput,
    new: KeyInput,
    approved: bool,
    error: Option<&'static str>,
    backup: Option<PathBuf>,
}

impl Workspace {
    pub(super) fn begin_rekey(&mut self, ctx: &Context) {
        if self.dirty || self.deleting {
            self.error = Some("請先儲存或取消目前變更，再變更主金鑰。");
            return;
        }
        if self.vault.is_remote() || self.vault.read_only() || self.sync.is_some() {
            return;
        }
        self.plugins = Host::default();
        self.details.grant = Default::default();
        self.visible = false;
        self.times = None;
        self.error = None;
        self.notice = None;
        self.rekey = Some(Box::default());
        clear_edits(ctx);
    }

    pub(super) fn show_rekey(&mut self, ui: &mut Ui) -> bool {
        let Some(state) = &mut self.rekey else {
            return false;
        };
        let mut lock = false;
        let mut back = false;
        CentralPanel::default()
            .frame(Frame::NONE.fill(WHITE).inner_margin(24))
            .show(ui, |ui| {
                ScrollArea::vertical().id_salt("change-key").show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.heading("變更本機資料庫主金鑰");
                        lock = ui.button("鎖定").clicked();
                    });
                    if let Some(backup) = &state.backup {
                        ui.label("已使用新主金鑰加密並重開驗證。保留的備份仍需舊主金鑰。");
                        ui.label(backup.display().to_string());
                        lock |= ui.add(action("鎖定並重新解鎖", 200., true)).clicked();
                        return;
                    }
                    ui.label(
                        "所有外掛和瀏覽器授權已停用。只變更本機原檔，WebDAV 副本不會一起換金鑰。",
                    );
                    ui.strong("驗證目前主金鑰");
                    let old_changed = ui
                        .push_id("old-key", |ui| state.old.render(ui, false))
                        .inner;
                    ui.strong("設定新主金鑰");
                    let mut new_changed =
                        ui.push_id("new-key", |ui| state.new.render(ui, true)).inner;
                    if state.old.file.is_some() && state.new.file.is_none() {
                        ui.colored_label(RED, "新的解鎖方式將不再需要金鑰檔。");
                        if ui.button("沿用目前的金鑰檔").clicked() {
                            state.new.file.clone_from(&state.old.file);
                            new_changed = true;
                        }
                    }
                    let mode = match (
                        state.new.file.is_some(),
                        state.new.only,
                        state.new.password.is_empty(),
                    ) {
                        (false, ..) => "主密碼",
                        (true, true, _) => "僅金鑰檔",
                        (true, false, true) => "空密碼與金鑰檔",
                        (true, false, false) => "主密碼與金鑰檔",
                    };
                    ui.strong(format!("新解鎖方式　{mode}"));
                    if old_changed || new_changed {
                        state.approved = false;
                        state.error = None;
                    }
                    ui.checkbox(
                        &mut state.approved,
                        "我已保管新主金鑰，同意在原檔旁保留舊金鑰加密的備份並更新本機原檔。",
                    );
                    if let Some(error) = state.error {
                        ui.colored_label(RED, error);
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(state.approved, action("確認變更主金鑰", 180., true))
                            .clicked()
                        {
                            let result = self.vault.rekey(
                                state.old.credentials(),
                                state.new.credentials(),
                                &state.new.confirmation,
                            );
                            **state = Default::default();
                            match result {
                                Ok(path) => state.backup = Some(path),
                                Err(error) => state.error = Some(error),
                            }
                            clear_edits(ui.ctx());
                            ui.ctx().request_repaint();
                        }
                        back = ui.button("取消").clicked();
                    });
                });
            });
        if back {
            self.rekey = None;
            clear_edits(ui.ctx());
        }
        lock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rekey_screen_preserves_dirty_draft_then_revokes_plugin_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.kdbx");
        let mut ws = Workspace::new(Vault::create(&path, "test", "test").unwrap());
        let ctx = Context::default();
        ws.dirty = true;
        ws.draft.title = "unsaved".into();
        ws.begin_rekey(&ctx);
        assert!(ws.rekey.is_none() && ws.dirty);
        assert_eq!(ws.draft.title, "unsaved");
        ws.select(None, &ctx);
        ws.details.grant.enabled = true;
        ws.plugins.expanded = true;
        ws.plugins.share = true;
        ws.visible = true;
        ws.begin_rekey(&ctx);
        assert!(ws.rekey.is_some() && !ws.plugins.share && !ws.plugins.expanded);
        assert!(!ws.details.grant.enabled && !ws.visible);
        for width in [800., 1400.] {
            let mut output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 700.))),
                    ..Default::default()
                },
                |ui| assert!(!ws.show_rekey(ui)),
            );
            output.textures_delta.clear();
            assert!(output.shapes.iter().any(|shape| {
                matches!(&shape.shape, Shape::Text(t)
                    if t.galley.text() == "貼上" && t.visual_bounding_rect().right() > width - 100.)
            }));
        }
        let mut app = App {
            path: Some(path),
            workspace: Some(ws),
            ..Default::default()
        };
        app.lock(&ctx);
        assert!(app.workspace.is_none());
    }
}
