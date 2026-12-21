//! 熱鍵只取得目標。使用者核准候選後須在原視窗再次按熱鍵，不搶回前景。
use crate::{Workspace, egui};
#[cfg(windows)]
use {
    self::{
        sequence::{Choice, matched},
        windows::{Hotkey, Target},
    },
    std::time::{Duration, Instant},
};

#[cfg(windows)]
mod sequence;
#[cfg(windows)]
pub(crate) use sequence::editable;
#[cfg(not(windows))]
pub(crate) fn editable(_: &keepass::db::AutoType) -> bool {
    false
}
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
#[derive(Default)]
pub(super) struct AutoType;
#[cfg(not(windows))]
impl AutoType {
    pub(super) fn stop(&mut self) {}
    pub(super) fn wake(&mut self, _: &egui::Context) {}
    pub(super) fn settings(&mut self, _: &mut egui::Ui) {}
    pub(super) fn poll<'a>(
        &mut self,
        _: &egui::Context,
        _: impl IntoIterator<Item = &'a Workspace>,
    ) {
    }
}

#[cfg(windows)]
struct Request {
    target: Target,
    program: String,
    deadline: Instant,
    approved: Option<(Instant, Choice)>,
}

#[cfg(windows)]
#[derive(Default)]
pub(super) struct AutoType {
    key: u8,
    listener: Option<Hotkey>,
    event: Option<(Instant, Option<Target>)>,
    pending: Option<Request>,
    message: Option<&'static str>,
}

#[cfg(windows)]
impl AutoType {
    pub(super) fn stop(&mut self) {
        *self = Self::default()
    }

    pub(super) fn wake(&mut self, ctx: &egui::Context) {
        if self.event.is_none() {
            self.event = self
                .listener
                .as_ref()
                .and_then(|h| h.events.try_recv().ok());
            // 最小化時 eframe 只執行 logic，不在這裡取得或送出任何欄位。
            if self.event.is_some() && ctx.input(|i| i.viewport().minimized == Some(true)) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.request_repaint();
            }
        }
    }

    pub(super) fn settings(&mut self, ui: &mut egui::Ui) {
        let mut key = self.key;
        let label = |key: u8| {
            if key == 0 {
                "自動輸入".into()
            } else {
                format!("Ctrl+Alt+{}", char::from(key))
            }
        };
        egui::ComboBox::from_id_salt("auto-type")
            .selected_text(label(key))
            .show_ui(ui, |ui| {
                ui.label("全域自動輸入 · 所有已解鎖資料庫");
                ui.label("在目標視窗按熱鍵，選擇項目後回到原欄位再按一次。");
                ui.label("切換分頁或鎖定時停用。");
                ui.selectable_value(&mut key, 0, "停用");
                for k in *b"AQTUZ" {
                    ui.selectable_value(&mut key, k, label(k));
                }
            })
            .response
            .on_hover_text("全域自動輸入（Windows）");
        if self.key != key {
            self.stop();
            if key != 0 {
                self.listener = windows::register(ui.ctx().clone(), key);
                if self.listener.is_some() {
                    self.key = key;
                } else {
                    self.message = Some("熱鍵已被使用或無法註冊，請選其他組合。");
                }
            }
        }
    }

    pub(super) fn poll<'a>(
        &mut self,
        ctx: &egui::Context,
        workspaces: impl IntoIterator<Item = &'a Workspace>,
    ) {
        let now = Instant::now();
        if self.pending.as_ref().is_some_and(|p| now >= p.deadline) {
            self.pending = None;
            self.message = Some("已逾時，請重新按熱鍵。");
        }
        let mut tabs = workspaces.into_iter();
        if let Some((sent, target)) = self.event.take() {
            let previous = self.pending.take();
            self.message = None;
            let fresh = target.filter(|_| sent.elapsed() < Duration::from_secs(2));
            let program = fresh.as_ref().and_then(Target::program);
            match (previous, fresh, program) {
                (
                    Some(Request {
                        target,
                        program,
                        approved: Some((when, choice)),
                        ..
                    }),
                    Some(current),
                    Some(path),
                ) if sent > when && target == current && program == path => {
                    let ok = tabs
                        .nth(choice.tab)
                        .and_then(|ws| {
                            matched(ws, choice.id, &target.title.to_lowercase(), |steps| {
                                choice.signature
                                    == Choice::new(choice.tab, choice.id, steps).signature
                                    && windows::send(&target, self.key, steps)
                            })
                        })
                        .unwrap_or(false);
                    if ok {
                        return;
                    }
                    self.message = Some(
                        "項目、視窗或焦點已變更，或系統拒絕輸入。請檢查欄位，可能已輸入部分內容。",
                    );
                }
                (None, Some(target), Some(program)) => {
                    self.pending = Some(Request {
                        target,
                        program,
                        deadline: sent + Duration::from_secs(30),
                        approved: None,
                    });
                }
                _ => {
                    self.message = Some("無法確認原視窗或欄位，已取消。請回到目標視窗重新按熱鍵。")
                }
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.message.is_none() && self.pending.is_none() {
            return;
        }
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("confirm-auto-type")).show(ctx, |ui| {
            ui.set_max_width(510.);
            ui.heading("全域自動輸入");
            if let Some(message) = self.message {
                ui.label(message);
            } else if let Some(request) = self.pending.as_mut() {
                let remaining = request.deadline.saturating_duration_since(now);
                ctx.request_repaint_after(Duration::from_secs(1).min(remaining));
                ui.label(format!("目標視窗　{}", request.target.title));
                ui.label(format!("{}（PID {}）", request.program, request.target.pid));
                ui.label(
                    "視窗標題可能被冒用。請核對應用程式、網站和起始欄位，輸入後可能自動送出。",
                );
                ui.separator();
                if request.approved.is_some() {
                    ui.strong(format!(
                        "請在 {} 秒內回到原視窗的相同欄位，再按 Ctrl+Alt+{}。",
                        remaining.as_secs() + 1,
                        char::from(self.key)
                    ));
                } else {
                    let window = request.target.title.to_lowercase();
                    let mut found = false;
                    egui::ScrollArea::vertical()
                        .max_height(240.)
                        .show(ui, |ui| {
                            for (tab, ws) in tabs.enumerate() {
                                for e in ws.vault.auto_type_db().iter_all_entries() {
                                    let id = e.id();
                                    if let Some(choice) = matched(ws, id, &window, |steps| {
                                        Choice::new(tab, id, steps)
                                    }) {
                                        found = true;
                                        let file = ws
                                            .vault
                                            .path
                                            .file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy();
                                        let title = e.get_title().unwrap_or_default();
                                        let who = e
                                            .fields
                                            .get("UserName")
                                            .filter(|v| !v.is_protected())
                                            .map_or("", |v| v.as_str());
                                        ui.push_id((tab, id), |ui| {
                                            let label = format!(
                                                "核准　{title}　{who}\n{}. {file}　{}　·　{:.8}",
                                                tab + 1,
                                                ws.vault.group_path(Some(id)),
                                                id.to_string()
                                            );
                                            if ui.button(label).clicked() {
                                                request.approved = Some((Instant::now(), choice));
                                            }
                                        });
                                    }
                                }
                            }
                        });
                    if !found {
                        ui.label("找不到可用項目。請檢查標題、視窗關聯、未存草稿及輸入序列。");
                    }
                }
            }
            cancel = ui.button("取消").clicked();
        });
        if cancel || modal.should_close() {
            self.pending = None;
            self.message = None;
        }
    }
}
