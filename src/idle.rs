use crate::{App, GRAY, egui::*, text};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct IdleLock {
    minutes: u64,
    deadline: Option<Instant>,
}

impl IdleLock {
    pub fn settings(&mut self, ui: &mut Ui) {
        let label = |n| {
            if n == 0 {
                "停用".to_owned()
            } else {
                format!("{n} 分鐘")
            }
        };
        ui.horizontal_wrapped(|ui| {
            ui.label("閒置自動鎖定");
            ComboBox::from_id_salt("idle-lock")
                .selected_text(label(self.minutes))
                .show_ui(ui, |ui| {
                    for minutes in [0, 1, 5, 10, 15, 30] {
                        ui.selectable_value(&mut self.minutes, minutes, label(minutes));
                    }
                });
        });
        if self.minutes > 0 {
            ui.label(text(
                "計算主視窗和外掛管理視窗的操作，設定保留至程式關閉。自動鎖定會關閉所有分頁、捨棄未儲存的變更、停用外掛。已送出的 WebDAV 寫入仍可能生效。",
                14., GRAY,
            ));
        }
    }

    pub fn start(&mut self, ctx: &Context, now: Instant) {
        if self.minutes != 0 {
            let delay = Duration::from_secs(60 * self.minutes);
            self.deadline = Some(now + delay);
            ctx.request_repaint_after(delay);
        }
    }

    pub fn locked(&self) -> Self {
        Self {
            minutes: self.minutes,
            deadline: None,
        }
    }

    // 隱藏視窗的 logic 仍看得到上一幀的輸入，所以只有 UI 真正收到操作時才延長。
    pub fn activity(&mut self, ctx: &Context, now: Instant) {
        if self.deadline.is_some_and(|deadline| now < deadline)
            && ctx.input(|i| {
                i.focused
                    && i.events.iter().any(|event| {
                        matches!(
                            event,
                            Event::Key { pressed: true, .. }
                                | Event::Text(_)
                                | Event::Paste(_)
                                | Event::Copy
                                | Event::Cut
                                | Event::PointerMoved(_)
                                | Event::PointerButton { .. }
                                | Event::MouseWheel { .. }
                                | Event::Touch { .. }
                        )
                    })
            })
        {
            self.start(ctx, now);
        }
    }
}

impl App {
    pub(super) fn check_idle(&mut self, ctx: &Context, now: Instant) {
        let Some(deadline) = self.idle.deadline else {
            return;
        };
        if now < deadline {
            ctx.request_repaint_after(deadline - now);
            return;
        }
        let sending = self.workspace.as_ref().is_some_and(|w| w.vault.uploading());
        let unsaved = self.has_unsaved_changes();
        self.lock(ctx);
        self.error.get_or_insert(if sending {
            "已因閒置而鎖定。已送出的 WebDAV 寫入仍可能生效，請重新開啟確認。"
        } else if unsaved {
            "已因閒置而鎖定，未儲存的變更已捨棄。"
        } else {
            "已因閒置而鎖定。"
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Vault, Workspace};

    #[test]
    fn idle_is_opt_in_and_only_focused_input_extends_the_deadline() {
        let ctx = Context::default();
        let start = Instant::now();
        let mut timer = IdleLock::default();
        timer.start(&ctx, start);
        assert!(timer.deadline.is_none());
        timer.minutes = 1;
        timer.start(&ctx, start);
        for (second, focused, event, due) in [
            (8, true, Event::WindowFocused(true), 60),
            (20, false, Event::PointerMoved(Pos2::ZERO), 60),
            (40, true, Event::PointerMoved(Pos2::ZERO), 100),
            (101, true, Event::Text("late".into()), 100),
        ] {
            let mut output = ctx.run_ui(
                RawInput {
                    focused,
                    events: vec![event],
                    ..Default::default()
                },
                |_| {
                    timer.activity(&ctx, start + Duration::from_secs(second));
                },
            );
            output.textures_delta.clear();
            assert_eq!(timer.deadline, Some(start + Duration::from_secs(due)));
        }
    }

    #[test]
    fn hidden_window_without_ui_pass_locks_and_clears_draft() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auto-lock.kdbx");
        let mut ws = Workspace::new(Vault::create(&path, "example", "example").unwrap());
        ws.dirty = true;
        ws.draft.password = "synthetic".into();
        let mut app = App {
            path: Some(path),
            workspace: Some(ws),
            ..Default::default()
        };
        app.tabs.others.push(Workspace::new(
            Vault::create(&dir.path().join("other.kdbx"), "example2", "example2").unwrap(),
        ));
        let ctx = Context::default();
        let now = Instant::now();
        app.idle.minutes = 1;
        app.idle.start(&ctx, now);
        let _ = ctx.run_logic(&RawInput::default(), |ctx| {
            app.check_idle(ctx, now + Duration::from_secs(59))
        });
        assert!(app.workspace.is_some());
        let _ = ctx.run_logic(&RawInput::default(), |ctx| {
            app.check_idle(ctx, now + Duration::from_secs(60))
        });
        assert!(
            app.workspace.is_none() && app.tabs.others.is_empty() && app.idle.deadline.is_none()
        );
        assert_eq!(app.idle.minutes, 1);
        assert!(app.error.unwrap().contains("捨棄"));
    }
}
