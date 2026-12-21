use super::sequence::Step;
use crate::egui;
use std::{
    ptr::null_mut,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    window: isize,
    focus: isize,
    thread: u32,
    pub pid: u32,
    pub title: String,
}

impl Target {
    fn capture() -> Option<Self> {
        let mut title = [0u16; 1025];
        let mut pid = 0;
        let mut info = GUITHREADINFO {
            cbSize: size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: 只查前景視窗，輸出緩衝區和結構皆有明確容量。
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return None;
            }
            let thread = GetWindowThreadProcessId(hwnd, &mut pid);
            if thread == 0
                || pid == 0
                || pid == std::process::id()
                || GetGUIThreadInfo(thread, &mut info) == 0
                || info.hwndActive != hwnd
                || info.hwndFocus.is_null()
                || !info.hwndMenuOwner.is_null()
                || GetWindowThreadProcessId(info.hwndFocus, null_mut()) != thread
            {
                return None;
            }
            let n = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
            if !(1..1024).contains(&n) || GetForegroundWindow() != hwnd {
                return None;
            }
            let title = String::from_utf16(&title[..n as usize]).ok()?;
            if title.trim().is_empty() || title.chars().any(char::is_control) {
                return None;
            }
            Some(Self {
                window: hwnd as isize,
                focus: info.hwndFocus as isize,
                thread,
                pid,
                title,
            })
        }
    }

    pub fn program(&self) -> Option<String> {
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        // SAFETY: 僅查詢已捕捉目標的程式路徑，成功開啟的控制代碼一律關閉。
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, self.pid);
            if handle.is_null() {
                return None;
            }
            let ok = QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
        }
        let path = String::from_utf16(&path[..len as usize]).ok()?;
        supported_program(&path).then_some(path)
    }
}

// 結尾 ENTER 在常見命令列視窗可能執行整段輸入。程式名稱無法替代使用者核對。
fn supported_program(path: &str) -> bool {
    let name = path
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    !matches!(
        name.as_str(),
        "" | "cmd.exe"
            | "conhost.exe"
            | "openconsole.exe"
            | "windowsterminal.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "mintty.exe"
            | "putty.exe"
    )
}

pub(super) struct Hotkey {
    pub events: Receiver<(Instant, Option<Target>)>,
    quit: Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for Hotkey {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn register(ctx: egui::Context, key: u8) -> Option<Hotkey> {
    let (ready, result) = mpsc::channel();
    let (tx, events) = mpsc::sync_channel(1);
    let (quit, stop) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("auto-type".into())
        .spawn(move || {
            // SAFETY: 註冊、處理與解除熱鍵均在同一專用執行緒，不攔截其他按鍵。
            unsafe {
                if RegisterHotKey(
                    null_mut(),
                    1,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    u32::from(key),
                ) == 0
                {
                    return;
                }
                let _ = ready.send(());
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    stop.recv_timeout(Duration::from_millis(20))
                {
                    let mut msg = MSG::default();
                    if PeekMessageW(&mut msg, null_mut(), WM_HOTKEY, WM_HOTKEY, PM_REMOVE) != 0
                        && msg.message == WM_HOTKEY
                        && msg.wParam == 1
                        && msg.hwnd.is_null()
                    {
                        let _ = tx.try_send((Instant::now(), Target::capture()));
                        ctx.request_repaint();
                    }
                }
                UnregisterHotKey(null_mut(), 1);
            }
        })
        .ok()?;
    result.recv().ok()?;
    Some(Hotkey {
        events,
        quit,
        worker: Some(worker),
    })
}

fn pressed(key: u8) -> bool {
    // SAFETY: 僅在使用者送出熱鍵後確認修飾鍵已放開，不代替使用者送出放開事件。
    [
        VK_CONTROL,
        VK_MENU,
        VK_SHIFT,
        VK_LWIN,
        VK_RWIN,
        VK_ESCAPE,
        VK_LBUTTON,
        VK_RBUTTON,
        u16::from(key),
    ]
    .iter()
    .any(|&k| unsafe { GetAsyncKeyState(i32::from(k)) } < 0)
}

fn pair(vk: u16, scan: u16) -> [INPUT; 2] {
    [0, KEYEVENTF_KEYUP].map(|up| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: up | if vk == 0 { KEYEVENTF_UNICODE } else { 0 },
                ..Default::default()
            },
        },
    })
}

fn emit(vk: u16, scan: u16) -> bool {
    let mut keys = pair(vk, scan);
    // SAFETY: 一次提交相鄰的按下與放開。若僅提交了按下，補送放開後停止。
    let n = unsafe { SendInput(2, keys.as_ptr(), size_of::<INPUT>() as i32) };
    if n == 1 {
        unsafe {
            SendInput(1, &keys[1], size_of::<INPUT>() as i32);
        }
    }
    for key in &mut keys {
        // SAFETY: 緩衝區由本函式擁有，清除剛送出的字元。
        unsafe {
            std::ptr::write_volatile(key, INPUT::default());
        }
    }
    n == 2
}

pub(super) fn send(target: &Target, key: u8, steps: &[Step<'_>]) -> bool {
    let start = Instant::now();
    while pressed(key) {
        if start.elapsed() > Duration::from_millis(700)
            || Target::capture().as_ref() != Some(target)
        {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    dispatch(
        target,
        steps,
        || {
            if pressed(key) || start.elapsed() > Duration::from_secs(3) {
                None
            } else {
                Target::capture()
            }
        },
        emit,
    )
}

fn dispatch(
    target: &Target,
    steps: &[Step<'_>],
    mut capture: impl FnMut() -> Option<Target>,
    mut output: impl FnMut(u16, u16) -> bool,
) -> bool {
    let mut expected = target.clone();
    for step in steps {
        if capture().as_ref() != Some(&expected) {
            return false;
        }
        match step {
            Step::Wait(ms) => {
                let mut left = *ms;
                while left > 0 {
                    let tick = left.min(10);
                    thread::sleep(Duration::from_millis(u64::from(tick)));
                    if capture().as_ref() != Some(&expected) {
                        return false;
                    }
                    left -= tick;
                }
            }
            Step::Text(text) => {
                for scan in text.encode_utf16() {
                    if capture().as_ref() != Some(&expected) || !output(0, scan) {
                        return false;
                    }
                }
            }
            Step::Tab => {
                if !output(VK_TAB, 0) {
                    return false;
                }
                // TAB 可能將焦點移到同一視窗內的另一個控制項。
                thread::sleep(Duration::from_millis(60));
                let Some(after) = capture() else {
                    return false;
                };
                expected.focus = after.focus;
                if expected != after {
                    return false;
                }
            }
            Step::Enter => return output(VK_RETURN, 0),
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target() -> Target {
        Target {
            window: 1,
            focus: 2,
            thread: 3,
            pid: 4,
            title: "Demo".into(),
        }
    }

    #[test]
    fn only_the_registered_instance_can_own_and_release_the_hotkey() {
        let ctx = egui::Context::default();
        // 測試保留鍵，絕不產生實際熱鍵事件。
        let key = VK_F24 as u8;
        let listener = register(ctx.clone(), key).unwrap();
        assert!(register(ctx.clone(), key).is_none());
        drop(listener);
        assert!(register(ctx, key).is_some());
    }

    #[test]
    fn target_and_focus_must_still_match_before_each_character() {
        assert!(!supported_program(r"C:\QA\WindowsTerminal.exe"));
        assert!(supported_program(r"C:\QA\SyntheticLogin.exe"));
        for i in 0..5 {
            let mut switched = target();
            match i {
                0 => switched.focus += 1,
                1 => switched.pid += 1,
                2 => switched.window += 1,
                3 => switched.thread += 1,
                _ => switched.title = "Changed".into(),
            }
            let mut states = [target(), target(), switched].into_iter();
            let mut sent = Vec::new();
            assert!(!dispatch(
                &target(),
                &[Step::Text("ab")],
                || states.next(),
                |_, scan| {
                    sent.push(scan);
                    true
                }
            ));
            assert_eq!(sent, [u16::from(b'a')]);
        }
        assert!(!dispatch(
            &target(),
            &[Step::Enter],
            || Some(target()),
            |_, _| false
        ));
        let mut states = [target()].into_iter();
        assert!(!dispatch(
            &target(),
            &[Step::Wait(20), Step::Enter],
            || states.next(),
            |_, _| panic!()
        ));
    }

    #[test]
    fn unicode_and_tab_go_only_to_hidden_edit_controls() {
        // 測試接收器只呼叫 SendMessageW，沒有全域 SendInput。HWND_MESSAGE 不會取得焦點。
        unsafe {
            let create = || {
                CreateWindowExW(
                    0,
                    windows_sys::core::w!("EDIT"),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    null_mut(),
                    null_mut(),
                    std::ptr::null(),
                )
            };
            let fields = [create(), create()];
            assert!(
                fields
                    .iter()
                    .all(|&h| !h.is_null() && IsWindowVisible(h) == 0)
            );
            let mut index = 0;
            let mut submitted = false;
            let sequence = [
                Step::Text("帳號"),
                Step::Tab,
                Step::Wait(1),
                Step::Text("密碼{TAB}"),
                Step::Enter,
            ];
            let sent = dispatch(
                &target(),
                &sequence,
                || Some(target()),
                |vk, scan| {
                    let [down, up] = pair(vk, scan);
                    let (key, release) = (down.Anonymous.ki, up.Anonymous.ki);
                    assert_eq!(key.dwFlags | KEYEVENTF_KEYUP, release.dwFlags);
                    match key.wVk {
                        VK_TAB => index += 1,
                        VK_RETURN => submitted = true,
                        0 => {
                            assert_eq!(key.dwFlags, KEYEVENTF_UNICODE);
                            SendMessageW(fields[index], WM_CHAR, key.wScan as usize, 1);
                        }
                        _ => panic!(),
                    }
                    true
                },
            );
            assert!(sent && submitted);
            for (h, expected) in fields.into_iter().zip(["帳號", "密碼{TAB}"]) {
                let mut text = [0; 40];
                let n = GetWindowTextW(h, text.as_mut_ptr(), 40);
                assert_ne!(DestroyWindow(h), 0);
                assert_eq!(String::from_utf16(&text[..n as usize]).unwrap(), expected);
            }
        }
    }
}
