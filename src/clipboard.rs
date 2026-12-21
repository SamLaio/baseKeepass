use crate::egui::{Context, Event, Key, text_selection::LabelSelectionState};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CopyField {
    Title,
    Username,
    Password,
    Url,
    Notes,
}

impl CopyField {
    pub const ALL: [Self; 5] = [
        Self::Title,
        Self::Username,
        Self::Password,
        Self::Url,
        Self::Notes,
    ];

    fn binding(self) -> (&'static str, Key) {
        match self {
            Self::Title => ("標題", Key::Num1),
            Self::Username => ("帳號", Key::Num2),
            Self::Password => ("密碼", Key::Num3),
            Self::Url => ("網址", Key::Num4),
            Self::Notes => ("備註", Key::Num5),
        }
    }

    pub fn name(self) -> &'static str {
        self.binding().0
    }

    pub fn hint(self) -> String {
        format!("Ctrl+{}", self.binding().1.name())
    }

    pub fn value_mut(self, draft: &mut crate::Record) -> &mut String {
        match self {
            Self::Title => &mut draft.title,
            Self::Username => &mut draft.username,
            Self::Password => &mut draft.password,
            Self::Url => &mut draft.url,
            Self::Notes => &mut draft.notes,
        }
    }
}

pub(super) fn shortcut(ctx: &Context, row: Option<crate::egui::Id>) -> Option<CopyField> {
    // Ctrl+C 和 Copy 事件一律交給 egui 處理原生選取範圍。
    if ctx.memory(|m| m.focused().is_some() && m.focused() != row)
        || ctx
            .plugin_opt::<LabelSelectionState>()
            .is_some_and(|p| p.lock().has_selection())
    {
        return None;
    }
    ctx.input_mut(|input| {
        if !input.focused {
            return None;
        }
        // 同一幀可能已放開 Ctrl、Shift 或 Alt，須以按下數字當時的修飾鍵為準。
        for (index, event) in input.events.iter().enumerate() {
            if let Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } = event
                && modifiers.ctrl
                && modifiers.command_only()
                && let Some(field) = CopyField::ALL
                    .into_iter()
                    .find(|field| field.binding().1 == *key)
            {
                input.events.remove(index);
                return Some(field);
            }
        }
        None
    })
}

#[derive(Clone, Copy, PartialEq)]
struct Stamp {
    owner: isize,
    sequence: u32,
}

#[derive(Default)]
pub(super) struct Clipboard {
    pending: Option<(Stamp, Instant)>,
}

impl Clipboard {
    pub fn copy(&mut self, ctx: &Context, frame: &eframe::Frame, text: &str) -> bool {
        if text.is_empty() || text.contains('\0') {
            return false;
        }
        let Some(stamp) = platform::write(frame, text) else {
            return false;
        };
        let delay = Duration::from_secs(12);
        self.pending = Some((stamp, Instant::now() + delay));
        ctx.request_repaint_after(delay);
        true
    }

    fn poll(
        &mut self,
        now: Instant,
        force: bool,
        clear: impl FnOnce(Stamp) -> bool,
    ) -> Option<Duration> {
        let (stamp, deadline) = self.pending?;
        if !force && now < deadline {
            return Some(deadline - now);
        }
        if clear(stamp) {
            self.pending = None;
            None
        } else {
            // 剪貼簿暫時被其他視窗占用，鎖定後也要繼續重試。
            self.pending = Some((stamp, now));
            Some(Duration::from_millis(250))
        }
    }

    pub fn expire(&mut self, ctx: &Context, force: bool) {
        if let Some(delay) = self.poll(Instant::now(), force, platform::clear) {
            ctx.request_repaint_after(delay);
        }
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        #[cfg(not(test))]
        self.poll(Instant::now(), true, platform::clear);
    }
}

#[cfg(windows)]
mod platform {
    use super::Stamp;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::{
        Win32::{
            Foundation::{GlobalFree, HWND},
            System::{DataExchange::*, Memory::*},
        },
        core::w,
    };
    use zeroize::Zeroizing;

    struct Open;
    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: Open 僅於同執行緒成功開啟後建立。
            unsafe {
                CloseClipboard();
            }
        }
    }

    fn stamp() -> Stamp {
        // SAFETY: 呼叫者已持有剪貼簿，不解參考回傳的視窗代號。
        unsafe {
            Stamp {
                owner: GetClipboardOwner() as isize,
                sequence: GetClipboardSequenceNumber(),
            }
        }
    }

    fn publish(format: u32, words: &[u16]) -> bool {
        // SAFETY: 記憶體長度與來源相同，鎖定後才寫入。SetClipboardData
        // 成功會移轉所有權，失敗時仍由此處抹除並釋放。
        unsafe {
            let handle = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(words));
            if handle.is_null() {
                return false;
            }
            let dst = GlobalLock(handle).cast::<u16>();
            if dst.is_null() {
                GlobalFree(handle);
                return false;
            }
            std::ptr::copy_nonoverlapping(words.as_ptr(), dst, words.len());
            GlobalUnlock(handle);
            if !SetClipboardData(format, handle).is_null() {
                return true;
            }
            let dst = GlobalLock(handle).cast::<u16>();
            if !dst.is_null() {
                use zeroize::Zeroize;
                std::slice::from_raw_parts_mut(dst, words.len()).zeroize();
                GlobalUnlock(handle);
            }
            GlobalFree(handle);
            false
        }
    }

    pub(super) fn write(frame: &eframe::Frame, text: &str) -> Option<Stamp> {
        let RawWindowHandle::Win32(window) = frame.window_handle().ok()?.as_raw() else {
            return None;
        };
        let owner = window.hwnd.get();
        let words = Zeroizing::new(text.encode_utf16().chain([0]).collect::<Vec<_>>());
        // SAFETY: HWND 由當前 Frame 提供，僅在本次 UI 回呼內使用。
        unsafe {
            let exclude =
                RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
            if exclude == 0 || OpenClipboard(owner as HWND) == 0 {
                return None;
            }
            let _open = Open;
            const CF_UNICODETEXT: u32 = 13;
            if GetClipboardSequenceNumber() == 0
                || EmptyClipboard() == 0
                || !publish(exclude, &[1, 0])
                || !publish(CF_UNICODETEXT, &words)
            {
                return None;
            }
            let written = stamp();
            if written.sequence == 0 || written.owner != owner {
                EmptyClipboard();
                return None;
            }
            Some(written)
        }
    }

    pub(super) fn clear(expected: Stamp) -> bool {
        // SAFETY: 整個檢查與清除過程持有同一次 OpenClipboard 的獨佔權。
        // 從不讀取其他應用程式或使用者後來複製的內容。
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return false;
            }
            let _open = Open;
            stamp() != expected || EmptyClipboard() != 0
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::Stamp;
    pub(super) fn write(_: &eframe::Frame, _: &str) -> Option<Stamp> {
        None
    }
    pub(super) fn clear(_: Stamp) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egui::{Id, Modifiers, RawInput};

    #[test]
    fn keyboard_copy_respects_native_events_and_focus() {
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let key = |key, modifiers| Event::Key {
            key,
            modifiers,
            pressed: true,
            physical_key: None,
            repeat: false,
        };
        for (event, modifiers, focused, editor) in [
            (Event::Copy, ctrl, true, false),
            (key(Key::C, ctrl), ctrl, true, false),
            (key(Key::B, ctrl), ctrl, true, false),
            (key(Key::Num3, ctrl), ctrl, true, true),
            (key(Key::Num3, ctrl), ctrl, false, false),
            (
                key(Key::Num3, Modifiers::NONE),
                Modifiers::NONE,
                true,
                false,
            ),
        ] {
            let ctx = Context::default();
            let input = RawInput {
                events: vec![Event::ModifiersChanged(modifiers), event.clone()],
                focused,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                if editor {
                    ui.memory_mut(|m| m.request_focus(Id::unique("test-editor")));
                }
                assert_eq!(shortcut(&ctx, None), None);
                assert!(ui.input(|i| i.events.contains(&event)));
            });
            output.textures_delta.clear();
        }
    }

    #[test]
    fn copy_checks_modifiers_at_key_down_before_same_frame_release() {
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        for (pressed, released, expected) in [
            (ctrl, Modifiers::NONE, Some(CopyField::Password)),
            (
                Modifiers {
                    shift: true,
                    ..ctrl
                },
                ctrl,
                None,
            ),
            (Modifiers { alt: true, ..ctrl }, ctrl, None),
        ] {
            let ctx = Context::default();
            let key = Event::Key {
                key: Key::Num3,
                modifiers: pressed,
                pressed: true,
                physical_key: None,
                repeat: false,
            };
            let mut output = ctx.run_ui(
                RawInput {
                    events: vec![
                        Event::ModifiersChanged(pressed),
                        key.clone(),
                        Event::ModifiersChanged(released),
                        Event::Copy,
                    ],
                    ..Default::default()
                },
                |ui| {
                    assert_eq!(shortcut(&ctx, None), expected);
                    assert!(ui.input(|i| i.events.contains(&Event::Copy)));
                    assert_eq!(ui.input(|i| i.events.contains(&key)), expected.is_none());
                },
            );
            output.textures_delta.clear();
        }
    }
    #[test]
    fn expiry_and_lock_clear_only_unchanged_owned_data_and_retry_if_busy() {
        let start = Instant::now();
        let owned = Stamp {
            owner: 1,
            sequence: 7,
        };
        let mut clip = Clipboard::default();
        for current in [
            owned,
            Stamp { owner: 2, ..owned },
            Stamp {
                sequence: 8,
                ..owned
            },
        ] {
            clip.pending = Some((owned, start + Duration::from_secs(12)));
            assert!(clip.poll(start, false, |_| panic!()).is_some());
            assert!(clip.poll(start, true, |_| false).is_some());
            let mut cleared = false;
            clip.poll(start, false, |expected| {
                cleared = expected == current;
                true
            });
            assert_eq!(cleared, current == owned);
            assert!(clip.pending.is_none());
        }
        clip.pending = Some((owned, start));
        assert!(
            clip.poll(start, false, |expected| expected == owned)
                .is_none()
        );
    }
}
