mod auto_type;
mod clipboard;
mod details_ui;
mod entry_list;
mod idle;
mod keys;
mod plugin_details;
pub mod plugin_store;
mod plugins;
mod recent;
mod rekey_ui;
mod remote;
mod rpc_write;
mod selection;
mod sync;
mod sync_ui;
mod tabs;
mod vault;
mod visibility;

pub use eframe::egui;
pub use keepass::db::Times as EntryTimes;
pub use plugin_details::{DetailKind, EntryDetails, TemplateDefinition};
use plugins::Host;
pub use plugins::{Login, LoginRequest, Plugin, PluginDescriptor};
pub use rpc_write::{
    GenerateRequest, LoginWriter, RpcGroup, RpcSummary, WriteRequest, WriteStatus,
};
pub use selection::{BatchEdit, SelectedEntry, SelectionKind, list_height};
pub use vault::Record;
pub use vault::details::Field as CustomField;

use clipboard::CopyField;
use egui::*;
use keepass::config::DatabaseVersion;
use keepass::db::EntryId;
use rand::distr::{Alphanumeric, SampleString};
use std::{env, fs, path::PathBuf, time::Duration};
use vault::{Commit, Vault};
use zeroize::{Zeroize, Zeroizing};

const NAVY: Color32 = Color32::from_rgb(13, 49, 63);
const TEAL: Color32 = Color32::from_rgb(0, 112, 103);
const MINT: Color32 = Color32::from_rgb(102, 228, 197);
const PALE: Color32 = Color32::from_rgb(225, 245, 241);
const PAPER: Color32 = Color32::from_rgb(244, 248, 249);
const GRAY: Color32 = Color32::from_rgb(78, 103, 114);
const RED: Color32 = Color32::from_rgb(171, 41, 52);
const WHITE: Color32 = Color32::WHITE;

pub fn run(plugins: &'static [PluginDescriptor]) -> eframe::Result {
    let icon = image::load_from_memory(include_bytes!("../assets/basekeepass.ico"))
        .expect("無法解碼內嵌的應用程式圖示")
        .into_rgba8();
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_icon(IconData {
                width: icon.width(),
                height: icon.height(),
                rgba: icon.into_raw(),
            })
            .with_title(concat!("baseKeepass ", env!("CARGO_PKG_VERSION")))
            .with_inner_size([960., 680.])
            .with_min_inner_size([800., 560.]),
        ..Default::default()
    };
    eframe::run_native(
        "baseKeepass",
        options,
        Box::new(move |cc| {
            configure_ui(&cc.egui_ctx);
            Ok(Box::new(App {
                plugins,
                ..App::default()
            }))
        }),
    )
}

fn configure_ui(ctx: &Context) {
    let fonts_dir =
        PathBuf::from(env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into())).join("Fonts");
    let mut fonts = FontDefinitions::default();
    for face in ["msjh.ttc", "mingliu.ttc"] {
        if let Ok(data) = fs::read(fonts_dir.join(face)) {
            fonts
                .font_data
                .insert(face.into(), FontData::from_owned(data).into());
            fonts
                .families
                .get_mut(&FontFamily::Proportional)
                .unwrap()
                .insert(0, face.into());
            break;
        }
    }
    ctx.set_fonts(fonts);
    ctx.set_theme(Theme::Light);
    ctx.global_style_mut(|style| {
        style.spacing.item_spacing = vec2(10., 8.);
        style.spacing.button_padding = vec2(12., 7.);
        style.visuals.override_text_color = Some(NAVY);
        style.visuals.text_edit_bg_color = Some(WHITE);
        style.visuals.selection.bg_fill = TEAL;
        style.visuals.widgets.inactive.weak_bg_fill = PAPER;
        style.visuals.widgets.hovered.weak_bg_fill = PALE;
        style.visuals.widgets.inactive.bg_stroke =
            Stroke::new(1., Color32::from_rgb(191, 208, 213));
        for s in [TextStyle::Body, TextStyle::Button] {
            style.text_styles.insert(s, FontId::proportional(16.));
        }
    });
}

fn text(s: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(s).size(size).color(color)
}

fn action(label: &str, width: f32, primary: bool) -> Button<'_> {
    Button::new(text(label, 16., if primary { WHITE } else { TEAL }).strong())
        .min_size(vec2(width, 42.))
        .corner_radius(8)
        .fill(if primary { TEAL } else { PALE })
        .stroke(Stroke::NONE)
}

fn field<'a>(value: &'a mut String, id: &'static str, secret: bool) -> TextEdit<'a> {
    singleline(value, id, secret)
}

fn singleline<'a>(value: &'a mut dyn TextBuffer, id: &'static str, secret: bool) -> TextEdit<'a> {
    TextEdit::singleline(value)
        .id_salt(id)
        .password(secret)
        .margin(Margin::symmetric(11, 8))
        .desired_width(f32::INFINITY)
}

fn paste_field(ui: &mut Ui, edit: TextEdit<'_>) -> Response {
    ui.horizontal(|ui| {
        // 按下貼上時 egui 會先取消文字選取，保留同一欄的選取範圍供貼上取代。
        let selected = if ui.input(|i| i.pointer.primary_clicked()) {
            ui.memory(|m| m.focused())
                .and_then(|id| TextEdit::load_state(ui.ctx(), id).map(|state| (id, state)))
        } else {
            None
        };
        let button_width = 60.;
        let width = ui.available_width() - ui.spacing().item_spacing.x - button_width;
        let response = ui.add(edit.desired_width(width));
        if ui
            .add(Button::new("貼上").min_size(vec2(button_width, 0.)))
            .clicked()
        {
            if let Some((id, state)) = selected
                && response.id == id
            {
                state.store(ui.ctx(), id);
            }
            response.request_focus();
            ui.ctx().send_viewport_cmd(ViewportCommand::RequestPaste);
        }
        response
    })
    .inner
}

fn clear_edits(ctx: &Context) {
    ctx.data_mut(|d| d.remove_by_type::<egui::text_edit::TextEditState>());
}

#[derive(Default)]
struct RemoteForm {
    url: Zeroizing<String>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    allow_http: bool,
    show_password: bool,
}

impl RemoteForm {
    fn render(
        &mut self,
        ui: &mut Ui,
        error: &mut Option<&'static str>,
        button: &str,
        recent: &mut recent::Store,
    ) -> bool {
        ui.label("資料庫網址");
        let url = paste_field(
            ui,
            field(&mut self.url, "webdav-url", false).hint_text("https://…/vault.kdbx"),
        );
        if url.changed() {
            self.username.zeroize();
            self.password.zeroize();
            self.show_password = false;
        }
        ui.label("伺服器帳號（選填）");
        let username = paste_field(ui, field(&mut self.username, "webdav-user", false));
        ui.label("伺服器密碼（選填，請勿輸入資料庫主密碼）");
        let password = paste_field(
            ui,
            field(&mut self.password, "webdav-password", !self.show_password),
        );
        if url.changed() {
            // 避免透過復原操作把上一個端點的帳密帶到新網址。
            ui.ctx().data_mut(|d| {
                for id in [username.id, password.id] {
                    d.remove::<egui::text_edit::TextEditState>(id);
                }
            });
        }
        if url.changed() || username.changed() || password.changed() {
            self.allow_http = false;
            *error = None;
        }
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.show_password, "顯示密碼");
            ui.visuals_mut().widgets.inactive.weak_bg_fill = WHITE;
            if let Some(recent::Item::WebDav(server)) = recent.picker(ui, true, error) {
                *self = server.into_form();
                clear_edits(ui.ctx());
                ui.ctx().request_repaint();
            }
        });
        let insecure = remote::insecure(&self.url);
        if insecure {
            ui.checkbox(
                &mut self.allow_http,
                text(
                    "我了解 HTTP 會明文傳送帳密，仍允許本次連線與後續寫回。",
                    15.,
                    RED,
                ),
            );
        }
        if let Some(error) = *error {
            ui.colored_label(RED, error);
        }
        let enabled = !self.url.is_empty() && (!insecure || self.allow_http);
        ui.add_enabled(enabled, action(button, ui.available_width(), true))
            .clicked()
    }

    fn start(&mut self) -> Result<remote::Download, &'static str> {
        remote::Download::start(
            &self.url,
            &self.username,
            &self.password,
            std::mem::take(&mut self.allow_http),
        )
    }
}

enum Remote {
    Form(RemoteForm),
    Downloading(remote::Download),
    Ready {
        bytes: Zeroizing<Vec<u8>>,
        session: Option<remote::Session>,
        write: bool,
    },
}

fn write_consent(bytes: &[u8]) -> Option<&'static str> {
    match DatabaseVersion::parse(bytes).ok()? {
        DatabaseVersion::KDB4(0 | 1) => Some("允許寫回 WebDAV"),
        _ => None,
    }
}

#[derive(Default)]
struct App {
    auto_type: auto_type::AutoType,
    tabs: tabs::Tabs,
    idle: idle::IdleLock,
    clipboard: clipboard::Clipboard,
    close_pending: Option<tabs::Close>,
    plugins: &'static [PluginDescriptor],
    path: Option<PathBuf>,
    creating: bool,
    local_version: Option<DatabaseVersion>,
    remote: Option<Remote>,
    opening_remote: Option<([u8; 32], recent::Server)>,
    recent: recent::Store,
    password: Zeroizing<String>,
    confirmation: Zeroizing<String>,
    key_file: Option<PathBuf>,
    key_only: bool,
    error: Option<&'static str>,
    workspace: Option<Workspace>,
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.clipboard.expire(ctx, false);
        self.check_idle(ctx, std::time::Instant::now());
        self.auto_type.wake(ctx);
        if ctx.input(|i| i.viewport().close_requested()) && self.has_unsaved_changes() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if ctx.input(|i| i.viewport().minimized == Some(true)) {
                ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            }
            self.auto_type.stop();
            self.close_pending = Some(tabs::Close::Window);
        }
    }
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        self.idle.activity(ui.ctx(), std::time::Instant::now());
        if self.tab_bar(ui) {
            return;
        }
        if let Some(workspace) = &mut self.workspace {
            if workspace.show(ui, self.plugins, &self.tabs, &mut self.idle) {
                self.request_close(ui.ctx(), tabs::Close::Lock);
            } else if let Some(field) = workspace.copy.take() {
                let value = field.value_mut(&mut workspace.draft);
                workspace.copy_notice = Some(if self.clipboard.copy(ui.ctx(), frame, value) {
                    "已複製，12 秒後會清除未變動的剪貼簿內容。"
                } else {
                    "內容空白或剪貼簿無法使用，未複製。"
                });
                ui.ctx().request_repaint();
            }
        } else {
            welcome(ui);
            CentralPanel::default()
                .frame(Frame::NONE.fill(WHITE).inner_margin(42))
                .show(ui, |ui| {
                    ScrollArea::vertical().show(ui, |ui| {
                        let gap = if self.remote.is_some() {
                            540.
                        } else if self.path.is_some() {
                            460.
                        } else {
                            380.
                        };
                        ui.add_space(((ui.available_height() - gap) * 0.5).max(0.));
                        if self.path.is_some() || matches!(self.remote, Some(Remote::Ready { .. }))
                        {
                            ui.label(
                                text(
                                    if self.creating {
                                        "設定解鎖方式"
                                    } else if self.remote.is_some() {
                                        "解鎖遠端資料庫"
                                    } else {
                                        "解鎖資料庫"
                                    },
                                    30.,
                                    NAVY,
                                )
                                .strong(),
                            );
                            if let Some(path) = &self.path {
                                ui.add(
                                    Label::new(text(path.display().to_string(), 14., GRAY))
                                        .truncate(),
                                )
                                .on_hover_text(path.display().to_string());
                                if self.local_version == Some(DatabaseVersion::KDB3(1)) {
                                    ui.label(text("KDBX 3.1 原檔僅供讀取。可用相同解鎖方式另存 4.1 新檔，保留原檔。", 14., GRAY));
                                }
                            } else if let Some(Remote::Ready { bytes, session, write }) =
                                &mut self.remote
                            {
                                ui.label(text(
                                    "已下載加密檔案。主密碼與金鑰檔只用於本機解鎖，不會傳送至伺服器。",
                                    15.,
                                    GRAY,
                                ));
                                if let Some(label) = write_consent(bytes).filter(|_| session.is_some()) {
                                    ui.checkbox(write, label);
                                    ui.label(text(
                                        "儲存會沿用原本的 KDBX 版本並更新遠端原檔，請先備份。無法完整保留內容的檔案仍為唯讀。",
                                        14.,
                                        GRAY,
                                    ));
                                } else {
                                    ui.label(text(
                                        "此版本不支援寫回，或伺服器未提供強 ETag，僅能唯讀開啟。",
                                        14.,
                                        GRAY,
                                    ));
                                }
                            }
                            ui.add_space(10.);
                            self.credentials_panel(ui);
                            if self.tabs.others.is_empty() {
                                self.idle.settings(ui);
                            } else {
                                ui.label("此資料庫沿用目前所有分頁的閒置鎖定設定。");
                            }
                            if let Some(error) = self.error {
                                ui.colored_label(RED, error);
                            }
                            ui.add_space(8.);
                            let button = if self.creating {
                                "建立資料庫"
                            } else if self.local_version == Some(DatabaseVersion::KDB3(1)) {
                                "唯讀解鎖"
                            } else {
                                "解鎖"
                            };
                            if ui.add(action(button, ui.available_width(), true)).clicked()
                                || ui.input(|i| i.key_pressed(Key::Enter))
                                    && ui.memory(|m| m.focused().is_none())
                            {
                                self.unlock(ui.ctx());
                            }
                            if self.local_version == Some(DatabaseVersion::KDB3(1))
                                && ui.add(action("解鎖並另存 KDBX 4.1…", ui.available_width(), false)).clicked()
                                && let Some(destination) = rfd::FileDialog::new()
                                    .set_title("另存 KDBX 4.1 新檔")
                                    .add_filter("KeePass 資料庫", &["kdbx"])
                                    .set_file_name("我的資料庫-4.1.kdbx")
                                    .save_file()
                            {
                                self.unlock_to(ui.ctx(), Some(destination));
                            }
                            if ui
                                .add(action("返回", ui.available_width(), false))
                                .clicked()
                            {
                                self.back(ui.ctx());
                            }
                        } else if self.remote.is_some() {
                            self.remote_panel(ui);
                        } else {
                            ui.label(text("我的資料庫", 32., NAVY).strong());
                            if let Some(message) = self.error {
                                ui.colored_label(RED, message);
                            }
                            ui.label(text(
                                "選擇本機檔案或 WebDAV 連結。支援 KeePass KDBX 3.1 和 4。",
                                16.,
                                GRAY,
                            ));
                            ui.add_space(18.);
                            if let Some(item) = self.recent.picker(ui, false, &mut self.error) {
                                self.select_recent(ui.ctx(), item);
                            }
                            for (label, creating) in [("開啟資料庫", false), ("建立資料庫", true)]
                            {
                                if ui
                                    .add(action(label, ui.available_width(), !creating))
                                    .clicked()
                                {
                                    let dialog = rfd::FileDialog::new()
                                        .set_title(label)
                                        .add_filter("KeePass 資料庫", &["kdbx"]);
                                    self.recent.close();
                                    self.path = if creating {
                                        dialog.set_file_name("我的資料庫.kdbx").save_file()
                                    } else {
                                        dialog.pick_file()
                                    };
                                    self.creating = creating;
                                    self.error = None;
                                    self.local_version = self.path.as_deref().filter(|_| !creating).and_then(Vault::version);
                                }
                            }
                            if ui
                                .add(action("從網址開啟", ui.available_width(), false))
                                .clicked()
                            {
                                self.creating = false;
                                self.error = None;
                                self.recent.close();
                                self.remote = Some(Remote::Form(RemoteForm::default()));
                            }
                        }
                    });
                });
        }
    }
}

impl App {
    fn select_recent(&mut self, ctx: &Context, item: recent::Item) {
        self.clear_open_form(ctx);
        match item {
            recent::Item::Local(path) => {
                self.local_version = Vault::version(&path);
                self.path = Some(path);
            }
            recent::Item::WebDav(server) => self.remote = Some(Remote::Form(server.into_form())),
        }
    }

    fn has_unsaved_changes(&self) -> bool {
        self.workspace
            .iter()
            .chain(&self.tabs.others)
            .any(Workspace::unsaved)
    }
    fn credentials_panel(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let label = if self.key_file.is_some() {
                "更換金鑰檔…"
            } else {
                "選取金鑰檔（選填）…"
            };
            if ui.button(label).clicked()
                && let Some(file) = rfd::FileDialog::new()
                    .set_title("選擇本機金鑰檔")
                    .pick_file()
            {
                self.key_file = Some(file);
                self.error = None;
            }
            if self.key_file.is_some() && ui.button("移除").clicked() {
                self.key_file = None;
                self.key_only = false;
                self.error = None;
            }
            if let Some(name) = self.key_file.as_deref().and_then(|p| p.file_name()) {
                ui.add(
                    Label::new(name.to_string_lossy())
                        .selectable(false)
                        .truncate(),
                );
            }
        });
        if self.key_file.is_some()
            && ui
                .checkbox(&mut self.key_only, "只使用金鑰檔，不加入主密碼")
                .changed()
        {
            self.password.zeroize();
            self.confirmation.zeroize();
            clear_edits(ui.ctx());
        }
        if !self.key_only {
            ui.label("主密碼");
            paste_field(ui, field(&mut self.password, "master", true));
            if self.creating {
                ui.label("再次輸入主密碼");
                paste_field(ui, field(&mut self.confirmation, "confirmation", true));
            }
            if self.key_file.is_some() && self.password.is_empty() {
                ui.label(text("留空會將空密碼和金鑰檔一起使用。", 14., TEAL));
            }
        }
        if self.creating {
            ui.label(text(
                "請妥善保管主密碼及所選金鑰檔，遺失或變更檔案內容將無法解鎖。",
                14.,
                GRAY,
            ));
        }
    }

    fn remote_panel(&mut self, ui: &mut Ui) {
        ui.label(text("從網址開啟", 30., NAVY).strong());
        if let Some(Remote::Form(form)) = &mut self.remote {
            ui.label(text(
                "請貼上 HTTPS 或 WebDAV 檔案直連。成功解鎖後會用 Windows 加密保存網址與伺服器帳密，不記錄 KDBX 主密碼與金鑰檔。",
                15.,
                GRAY,
            ));
            if form.render(ui, &mut self.error, "下載資料庫", &mut self.recent) {
                self.start_download(ui.ctx());
            }
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("正在下載加密資料庫…");
            });
            self.poll_download(ui.ctx());
        }
        let label = if matches!(self.remote, Some(Remote::Downloading(_))) {
            "取消下載"
        } else {
            "返回"
        };
        if ui.add(action(label, ui.available_width(), false)).clicked() {
            self.back(ui.ctx());
        }
    }

    fn start_download(&mut self, ctx: &Context) {
        let Some(Remote::Form(form)) = &mut self.remote else {
            return;
        };
        match self
            .tabs
            .check_remote(&form.url)
            .and_then(|id| form.start().map(|job| (job, id)))
        {
            Ok((download, id)) => {
                self.recent.close();
                self.opening_remote = Some((id, recent::Server::take(form)));
                self.remote = Some(Remote::Downloading(download));
                self.error = None;
                ctx.request_repaint();
            }
            Err(message) => self.error = Some(message),
        }
        clear_edits(ctx);
    }

    fn poll_download(&mut self, ctx: &Context) {
        let Some(Remote::Downloading(download)) = &mut self.remote else {
            return;
        };
        match download.poll() {
            None => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Some(Ok((bytes, session))) => {
                self.remote = Some(Remote::Ready {
                    bytes: Zeroizing::new(bytes),
                    session,
                    write: false,
                });
            }
            Some(Err(message)) => {
                self.opening_remote = None;
                self.remote = Some(Remote::Form(RemoteForm::default()));
                self.error = Some(message);
            }
        }
        ctx.request_repaint();
    }

    fn unlock(&mut self, ctx: &Context) {
        self.unlock_to(ctx, None);
    }

    fn unlock_to(&mut self, ctx: &Context, destination: Option<PathBuf>) {
        self.auto_type.stop();
        if self.workspace.is_some()
            || self
                .path
                .as_deref()
                .is_some_and(|p| self.tabs.contains_local(p))
        {
            self.error = Some("此資料庫已開啟，請切換至原分頁。");
            self.password.zeroize();
            self.confirmation.zeroize();
            clear_edits(ctx);
            return;
        }
        let credentials = keys::Credentials {
            password: (!self.key_only).then_some(self.password.as_str()),
            file: self.key_file.as_deref(),
        };
        let result = match (&self.path, &mut self.remote) {
            (Some(path), None) if self.creating => {
                Vault::create(path, credentials, &self.confirmation)
            }
            (Some(path), None) if let Some(target) = destination.as_deref() => {
                Vault::convert_legacy(path, target, credentials)
            }
            (Some(path), None) => Vault::open(path, credentials),
            (
                None,
                Some(Remote::Ready {
                    bytes,
                    session,
                    write,
                }),
            ) => {
                let mut disabled = None;
                Vault::open_remote(
                    bytes,
                    credentials,
                    if *write { session } else { &mut disabled },
                )
            }
            _ => return,
        };
        self.password.zeroize();
        self.confirmation.zeroize();
        clear_edits(ctx);
        match result {
            Ok(mut vault) => {
                let item = if let Some((id, server)) = self.opening_remote.take() {
                    vault.set_remote_identity(Some(id));
                    recent::Item::WebDav(server)
                } else {
                    recent::Item::Local(vault.path.clone())
                };
                self.key_file = None;
                self.key_only = false;
                self.path = (!vault.is_remote()).then(|| vault.path.clone());
                self.local_version = None;
                let mut workspace = Workspace::new(vault);
                if self.recent.update(item, false).is_err() {
                    workspace.error = Some("資料庫已開啟，但無法加密儲存最近清單。");
                }
                self.workspace = Some(workspace);
                self.idle.start(ctx, std::time::Instant::now());
                self.error = None;
                self.creating = false;
                self.remote = None;
            }
            Err(message) => self.error = Some(message),
        }
    }

    fn back(&mut self, ctx: &Context) {
        if self.workspace.is_some() {
            self.request_close(ctx, tabs::Close::Tab);
        } else {
            self.clear_open_form(ctx);
        }
    }

    fn lock(&mut self, ctx: &Context) {
        self.clear_transient(ctx);
        let path = self.path.take();
        let interrupted = self
            .workspace
            .as_ref()
            .and_then(|ws| ws.sync.as_ref())
            .is_some_and(sync_ui::Screen::uploading);
        *self = Self {
            idle: self.idle.locked(),
            clipboard: std::mem::take(&mut self.clipboard),
            plugins: self.plugins,
            error: interrupted.then_some("等待同步時已鎖定。本機未寫入，遠端可能已更新，請檢查資料庫旁的 basekeepass-sync 備份資料夾。"),
            local_version: path.as_deref().and_then(Vault::version),
            path,
            ..Self::default()
        };
        clear_edits(ctx);
        ctx.request_repaint();
    }
}

fn welcome(ui: &mut Ui) {
    let width = ui.available_width() * 0.42;
    Panel::left("welcome")
        .exact_size(width)
        .resizable(false)
        .frame(Frame::NONE.fill(NAVY))
        .show(ui, |ui| {
            let p = ui.painter();
            let rect = ui.max_rect();
            let c = rect.center() - vec2(0., 48.);
            for r in [95., 119., 145.] {
                p.circle_stroke(c, r, Stroke::new(1., Color32::from_rgb(33, 79, 90)));
            }
            for (x, y) in [(-119., 0.), (0., -145.), (87., 116.)] {
                p.circle_filled(c + vec2(x, y), 4., MINT);
            }
            p.circle_stroke(c - vec2(0., 18.), 28., Stroke::new(9., WHITE));
            p.rect_filled(
                Rect::from_center_size(c + vec2(0., 15.), vec2(86., 65.)),
                15,
                MINT,
            );
            p.circle_filled(c + vec2(0., 11.), 8., NAVY);
            p.line_segment(
                [c + vec2(0., 11.), c + vec2(0., 28.)],
                Stroke::new(7., NAVY),
            );
            for (dy, label, size, color) in [
                (179., "baseKeepass", 34., WHITE),
                (222., "本機與 WebDAV 密碼管理", 16., MINT),
            ] {
                p.text(
                    c + vec2(0., dy),
                    Align2::CENTER_CENTER,
                    label,
                    FontId::proportional(size),
                    color,
                );
            }
            p.text(
                rect.left_top() + vec2(26., 24.),
                Align2::LEFT_TOP,
                "KDBX 4   /   AES-256",
                FontId::proportional(14.),
                MINT,
            );
        });
}

struct Workspace {
    rekey: Option<Box<rekey_ui::KeyChange>>,
    copy: Option<clipboard::CopyField>,
    copy_notice: Option<&'static str>,
    details: details_ui::Details,
    sync: Option<sync_ui::Screen>,
    plugins: Host,
    vault: Vault,
    query: String,
    selected: Option<EntryId>,
    list: entry_list::EntryList,
    draft: Record,
    times: Option<EntryTimes>,
    visible: bool,
    deleting: bool,
    dirty: bool,
    error: Option<&'static str>,
    notice: Option<&'static str>,
}

impl Workspace {
    fn new(vault: Vault) -> Self {
        let selected = vault.search("").first().map(|e| e.0);
        let draft = selected.and_then(|id| vault.entry(id)).unwrap_or_default();
        Self {
            rekey: None,
            copy: None,
            copy_notice: None,
            details: details_ui::Details::new(&vault, selected, None),
            sync: None,
            plugins: Host::default(),
            vault,
            selected,
            list: Default::default(),
            draft,
            times: None,
            query: String::new(),
            visible: false,
            deleting: false,
            dirty: false,
            error: None,
            notice: None,
        }
    }

    fn select(&mut self, id: Option<EntryId>, ctx: &Context) {
        self.copy = None;
        self.copy_notice = None;
        self.plugins.revoke(ctx);
        self.reset_details(id);
        self.times = None;
        self.selected = id;
        self.list = Default::default();
        self.draft = id.and_then(|id| self.vault.entry(id)).unwrap_or_default();
        self.visible = false;
        self.deleting = false;
        self.dirty = false;
        self.error = None;
        self.notice = None;
        clear_edits(ctx);
    }

    fn saved(&mut self, result: Result<Commit, &'static str>, ctx: &Context) {
        self.plugins.writes.finish(&self.vault, &result);
        match result {
            Ok(Commit::Uploading) => {
                self.plugins.suspend_queries(ctx);
                self.error = None;
                self.notice = None;
                self.visible = false;
                ctx.request_repaint();
            }
            Ok(Commit::Saved(id)) => {
                if id.is_some() {
                    self.query.clear();
                }
                self.select(id, ctx);
                if self.vault.is_remote() {
                    self.notice = Some(if self.vault.read_only() {
                        "已確認寫回，伺服器未提供強 ETag，已切換唯讀。"
                    } else {
                        "已更新遠端資料庫。"
                    });
                }
            }
            Err(err) => {
                self.details.pending_group = None;
                self.error = Some(err);
                self.notice = None;
                self.deleting = false;
            }
        }
    }

    fn save(&mut self, ctx: &Context) {
        if self.in_recycle_bin() || self.multiple_selected() {
            return;
        }
        let props = match self.details.properties.values() {
            Ok(values) => values,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        let saved = if self.details.custom_changed || self.destination_changed() || props.is_some()
        {
            self.vault.save_edit(
                self.selected,
                &self.draft,
                self.times.as_ref(),
                self.details.destination,
                self.details.custom_changed.then_some(&self.details.fields),
                props.as_ref(),
            )
        } else if let Some(times) = &self.times {
            self.vault
                .save_with_times(self.selected, &self.draft, Some(times))
        } else {
            self.vault.save(self.selected, &self.draft)
        };
        self.saved(saved, ctx);
    }

    fn poll_upload(&mut self, ctx: &Context) {
        if !self.vault.uploading() {
            return;
        }
        let result = self.vault.poll();
        // 包括收到回應的最後一輪，先拒絕排隊的舊查詢，再恢復核准畫面。
        self.plugins.suspend_queries(ctx);
        if let Some(result) = result {
            self.saved(result, ctx);
        }
    }

    fn show(
        &mut self,
        ui: &mut Ui,
        plugins: &'static [PluginDescriptor],
        tabs: &tabs::Tabs,
        idle: &mut idle::IdleLock,
    ) -> bool {
        self.poll_upload(ui.ctx());
        let mut lock = ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::L));
        if self.rekey.is_some() {
            return lock || self.show_rekey(ui);
        }
        let local = !self.vault.is_remote()
            && self.sync.is_none()
            && !self.details.editing_folder()
            && !self.details.confirming_attachment();
        let mut sync =
            local && ui.input_mut(|i| i.consume_key(Modifiers::CTRL | Modifiers::SHIFT, Key::R));
        if self.sync.is_none() && !self.vault.uploading() {
            self.main_menu(ui, &mut lock, &mut sync);
        }
        Panel::top("header")
            .frame(
                Frame::NONE
                    .fill(NAVY)
                    .inner_margin(Margin::symmetric(22, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(text("baseKeepass", 22., WHITE).strong());
                    if self.vault.is_remote() {
                        let status = if self.vault.read_only() {
                            "遠端唯讀"
                        } else {
                            "WebDAV 讀寫"
                        };
                        ui.label(text(status, 16., MINT).strong());
                    } else if self.vault.read_only() {
                        ui.label(text("唯讀", 16., MINT).strong());
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        lock |= ui
                            .add(action("鎖定全部", 98., false))
                            .on_hover_text("Ctrl+L")
                            .clicked();
                        if self.sync.is_none()
                            && !self.vault.uploading()
                            && ui.add(action("外掛管理", 110., false)).clicked()
                        {
                            self.toggle_manager(ui.ctx());
                        }
                        if local {
                            if !self.vault.read_only()
                                && ui.add(action("變更主金鑰", 116., false)).clicked()
                            {
                                self.begin_rekey(ui.ctx());
                            }
                            sync |= ui
                                .add_enabled(
                                    !self.vault.read_only(),
                                    action("與網址同步", 126., false),
                                )
                                .on_hover_text("Ctrl+Shift+R")
                                .on_disabled_hover_text("此本機資料庫為唯讀，無法同步。")
                                .clicked();
                        }
                        if let Some(name) = self.vault.path.file_name() {
                            ui.add(Label::new(text(name.to_string_lossy(), 15., MINT)).truncate());
                        }
                    });
                });
            });
        if lock {
            return true;
        }
        if self.rekey.is_some() {
            ui.ctx().request_repaint();
            return false;
        }
        if sync {
            self.begin_sync_ui(ui.ctx());
        }
        if self.sync.is_some() {
            return self.show_sync(ui, tabs);
        }
        if let Some(error) = self.error
            && (self.dirty || self.deleting)
        {
            Panel::top("draft-error")
                .frame(Frame::NONE.fill(WHITE).inner_margin(10))
                .show(ui, |ui| {
                    ui.colored_label(RED, error);
                });
        }
        if self.vault.uploading() {
            CentralPanel::default().show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(65.);
                    ui.spinner();
                    ui.heading("正在儲存到 WebDAV…");
                    ui.label("鎖定或關閉會中止等待。已送出的寫入仍可能生效，請重新開啟確認。");
                });
            });
            ui.ctx().request_repaint_after(Duration::from_millis(100));
            return false;
        }
        if self.show_manager(ui.ctx(), plugins, idle) {
            return true;
        }
        if self.show_plugin_requests(ui) {
            return false;
        }
        let mut focus_search = false;
        if !self.in_recycle_bin()
            && !self.deleting
            && !(self.plugins.expanded && ui.ctx().embed_viewports())
            && !self.details.editing_folder()
            && !self.details.confirming_attachment()
        {
            if cfg!(windows)
                && !self.plugins.expanded
                && self.selected.is_some()
                && !self.multiple_selected()
                && self.copy.is_none()
            {
                self.copy = clipboard::shortcut(ui.ctx(), self.list.focus);
            }
            focus_search = ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::F));
            if !self.vault.read_only() {
                if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::S)) && self.dirty {
                    self.save(ui.ctx());
                    if self.vault.uploading() {
                        return false;
                    }
                } else if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::I)) {
                    if self.dirty {
                        self.error = Some("請先儲存或取消目前的變更，再新增項目。");
                    } else {
                        self.new_entry(ui.ctx());
                    }
                }
            }
        }
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        Panel::left("groups")
            .default_size(270.)
            .size_range(220. ..=(ui.available_width() - 480.).max(220.))
            .frame(Frame::NONE.fill(PAPER).inner_margin(12))
            .show(ui, |ui| self.folder_tree(ui));
        let compact = self.multiple_selected() && !self.details.editing_folder();
        let details_frame = Frame::NONE.fill(WHITE).inner_margin(14);
        if compact {
            Panel::bottom("selection-summary")
                .frame(details_frame)
                .show(ui, |ui| self.editor(ui));
        }
        let height = ui.available_height();
        let id = ui.make_persistent_id("entries");
        // egui 預設記住絕對高度，改記拖曳後的比例，多選時暫時讓清單占滿剩餘空間。
        let fraction = ui.data_mut(|data| {
            data.remove::<PanelState>(id);
            data.get_temp::<f32>(id).unwrap_or(0.42)
        });
        let max = (height - 200.).max(116.);
        let target = (height * fraction).clamp(116., max);
        let panel = Panel::top("entries");
        let panel = if compact {
            panel.exact_size(height)
        } else {
            panel
                .resizable(true)
                .default_size(target)
                .size_range(116. ..=max)
        };
        let entries = panel
            .frame(Frame::NONE.fill(WHITE).inner_margin(12))
            .show(ui, |ui| {
                if self.in_recycle_bin() {
                    self.recycled_list(ui);
                } else {
                    self.entry_list(ui, focus_search);
                }
            });
        if compact {
            return false;
        }
        let actual = entries.response.rect.height();
        if height > 0. && (actual - target).abs() > 1. {
            ui.data_mut(|data| data.insert_temp(id, actual / height));
        }
        CentralPanel::default().frame(details_frame).show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("details")
                .auto_shrink([false, false])
                .min_scrolled_height(0.)
                .show(ui, |ui| self.editor(ui));
        });
        false
    }

    fn copy_button(&mut self, ui: &mut Ui, kind: CopyField) {
        ui.label(kind.name());
        if cfg!(windows)
            && ui
                .small_button(format!("複製{}  {}", kind.name(), kind.hint()))
                .clicked()
        {
            self.copy = Some(kind);
        }
    }

    fn draft_text(&mut self, ui: &mut Ui, kind: CopyField, read_only: bool) -> Response {
        ui.horizontal(|ui| self.copy_button(ui, kind));
        let value = kind.value_mut(&mut self.draft);
        // &str 允許原生反白複製，所有輸入、剪下與貼上都不會異動草稿。
        let mut view;
        let buffer: &mut dyn TextBuffer = if read_only {
            view = value.as_str();
            &mut view
        } else {
            value
        };
        let response = ui.add(if kind == CopyField::Notes {
            TextEdit::multiline(buffer)
                .id_salt(kind.name())
                .desired_rows(3)
                .margin(10)
                .desired_width(f32::INFINITY)
        } else {
            singleline(buffer, kind.name(), kind == CopyField::Password)
        });
        self.dirty |= !read_only && response.changed();
        response
    }

    fn editor(&mut self, ui: &mut Ui) {
        let read_only = self.vault.read_only();
        if let Some(error) = self.error
            && !self.dirty
            && !self.deleting
        {
            ui.colored_label(RED, error);
        }
        if self.folder_editor(ui) {
            return;
        }
        if self.details.editing_folder() {
            ui.label("請先完成或取消新增群組。");
            return;
        }
        if self.in_recycle_bin() {
            self.recycled_editor(ui);
            return;
        }
        if let Some(notice) = self.notice.filter(|_| !self.dirty) {
            ui.colored_label(TEAL, notice);
        } else if read_only && self.vault.is_remote() {
            ui.label(text(
                "未啟用寫回、缺少強 ETag 或資料庫格式無法安全寫回。",
                14.,
                GRAY,
            ));
        }
        if read_only && !self.vault.is_remote() {
            ui.label(text(
                "本機檔案為唯讀或資料格式無法完整保留，不能編輯或同步。",
                14.,
                GRAY,
            ));
        }
        if self.multiple_selected() {
            ui.heading(format!("已選取 {} 個項目", self.list.multiple.len()));
            ui.label("按右鍵或開啟「項目」選單使用批次工具。選取單一項目可檢視詳細資料。");
            return;
        }
        if read_only && self.selected.is_none() {
            ui.label(text("沒有符合的項目", 20., GRAY));
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                text(
                    if self.selected.is_some() {
                        "項目詳細資料"
                    } else {
                        "新增項目"
                    },
                    24.,
                    NAVY,
                )
                .strong(),
            );
            if self.dirty {
                ui.label(text("尚未儲存，鎖定會捨棄變更", 14., GRAY));
            }
        });
        self.destination_ui(ui, read_only);
        ui.add_space(6.);
        let title = self.draft_text(ui, CopyField::Title, read_only);
        if std::mem::take(&mut self.list.edit) {
            title.request_focus();
            title.scroll_to_me(Some(Align::Center));
        }
        self.draft_text(ui, CopyField::Username, read_only);
        ui.horizontal(|ui| {
            self.copy_button(ui, CopyField::Password);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !read_only && ui.button("產生密碼").clicked() {
                    self.draft.password.zeroize();
                    self.draft.password = Alphanumeric.sample_string(&mut rand::rng(), 24);
                    self.dirty = true;
                    self.visible = false;
                }
                ui.checkbox(&mut self.visible, "顯示");
            });
        });
        let password = field(&mut self.draft.password, "password", true);
        if read_only {
            ui.add(password.interactive(false));
        } else {
            self.dirty |= paste_field(ui, password).changed();
        }
        if self.visible {
            ui.add(Label::new(&self.draft.password).selectable(false).wrap());
        }
        if let Some(message) = self.copy_notice {
            ui.label(text(message, 14., TEAL));
        }
        self.draft_text(ui, CopyField::Url, read_only);
        self.extra_urls_ui(ui, read_only);
        self.draft_text(ui, CopyField::Notes, read_only);
        self.properties_ui(ui);
        self.extra_fields_ui(ui);
        if self.attachments_ui(ui) || self.history_ui(ui) {
            return;
        }
        if read_only {
            return;
        }
        ui.add_space(6.);
        if self.deleting
            && let Some(id) = self.selected
        {
            if std::mem::take(&mut self.list.reveal_delete) {
                ui.scroll_to_cursor(Some(Align::Center));
            }
            ui.colored_label(
                RED,
                if self.vault.recycles() {
                    "確定將此項目與其歷史紀錄移至資源回收筒？可在回收筒還原。"
                } else {
                    "確定永久刪除此項目與其歷史紀錄？不會移至資源回收筒，無法復原。"
                },
            );
            ui.horizontal(|ui| {
                if ui
                    .add(Button::new(text("確認刪除", 16., WHITE)).fill(RED))
                    .clicked()
                {
                    let result = self.vault.delete(id);
                    self.saved(result, ui.ctx());
                }
                if ui.button("取消").clicked() {
                    self.deleting = false;
                }
            });
        } else {
            ui.horizontal(|ui| {
                let label = if self.vault.is_remote() {
                    "寫回遠端"
                } else {
                    "儲存"
                };
                if ui
                    .add(action(label, 112., true))
                    .on_hover_text("Ctrl+S")
                    .clicked()
                {
                    self.save(ui.ctx());
                }
                if ui.add(action("取消", 90., false)).clicked() {
                    self.select(self.selected, ui.ctx());
                }
                if self.selected.is_some()
                    && !self.dirty
                    && ui.button(text("刪除", 16., RED)).clicked()
                {
                    self.deleting = true;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::text_edit::TextEditState;
    use keepass::{Database, DatabaseKey, db::fields::*};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
        time::Instant,
    };

    fn paste_buttons(output: &FullOutput) -> Vec<Pos2> {
        output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text() == "貼上" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .collect()
    }

    fn render_form(
        ctx: &Context,
        form: &mut RemoteForm,
        error: &mut Option<&'static str>,
        events: Vec<Event>,
    ) -> FullOutput {
        let mut output = ctx.run_ui(
            RawInput {
                events,
                ..Default::default()
            },
            |ui| {
                form.render(ui, error, "下載資料庫", &mut recent::Store::default());
            },
        );
        output.textures_delta.clear();
        output
    }

    #[test]
    fn webdav_tab_order_and_password_visibility() {
        let ctx = Context::default();
        let url = "https://localhost/v.kdbx?key=abc%3D";
        let secret = "  鎖🔐!@#%^&*  ";
        let mut form = RemoteForm::default();
        form.url.push_str(url);
        form.username.push_str("帳號");
        form.password.push_str(secret);
        let mut render = |events| render_form(&ctx, &mut form, &mut None, events);
        let mut press = |key, modifiers| {
            let event = |pressed| Event::Key {
                key,
                modifiers,
                physical_key: None,
                pressed,
                repeat: false,
            };
            render(vec![event(true)]);
            render(vec![event(false)])
        };
        let focus = || {
            ctx.read_response(ctx.memory(|m| m.focused()).unwrap())
                .unwrap()
        };
        let count = |output: &FullOutput, value: &str| {
            output
                .shapes
                .iter()
                .filter(|s| matches!(&s.shape, Shape::Text(t) if t.galley.text() == value))
                .count()
        };
        let mut order = Vec::new();
        for row in 0..3 {
            let output = press(Key::Tab, Modifiers::NONE);
            let input = focus();
            assert!(input.sense.senses_drag(), "第 {} 列應先聚焦輸入欄", row + 1);
            assert_eq!(count(&output, url), 1);
            assert_eq!(count(&output, secret), 0);
            let output = press(Key::Tab, Modifiers::NONE);
            let paste = focus();
            assert!(paste.rect.contains(paste_buttons(&output)[row]));
            assert!(input.rect.y_range().contains(paste.rect.center().y));
            order.extend([input.id, paste.id]);
        }
        press(Key::Tab, Modifiers::NONE);
        assert_eq!(count(&press(Key::Space, Modifiers::NONE), secret), 1);
        assert_eq!(count(&press(Key::Space, Modifiers::NONE), secret), 0);
        for id in order.into_iter().rev() {
            press(Key::Tab, Modifiers::SHIFT);
            assert_eq!(focus().id, id);
        }
        assert_eq!(form.password.as_str(), secret);
    }

    #[test]
    fn webdav_paste_targets_clicked_field_and_revokes_consent() {
        let ctx = Context::default();
        let mut form = RemoteForm::default();
        form.url.push_str("http://localhost/test.kdbx");
        form.allow_http = true;
        let mut error = Some("測試");
        let mut render = |events| render_form(&ctx, &mut form, &mut error, events);
        let output = render(vec![]);
        let buttons = paste_buttons(&output);
        assert_eq!(buttons.len(), 3);
        let click = |pos, pressed| Event::PointerButton {
            pos,
            pressed,
            button: PointerButton::Primary,
            modifiers: Modifiers::NONE,
        };
        let requested = |output: &FullOutput| {
            output.viewport_output[&ViewportId::ROOT]
                .commands
                .contains(&ViewportCommand::RequestPaste)
        };
        assert!(!requested(&output));
        let secret = "  鎖🔐!@#%^&*  ";
        for (pos, value) in [
            (buttons[0], "?key=abc%3D"),
            (buttons[1], "測試帳號"),
            (buttons[2], "舊值"),
            (buttons[2], secret),
        ] {
            assert!(!requested(&render(vec![
                Event::PointerMoved(pos),
                click(pos, true)
            ])));
            assert!(requested(&render(vec![click(pos, false)])));
            assert!(!requested(&render(vec![])));
            let output = render(vec![Event::Paste(value.into())]);
            if value == "舊值" {
                render(vec![Event::Key {
                    key: Key::A,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::COMMAND,
                }]);
            }
            assert!(!requested(&output));
            assert!(
                !output.shapes.iter().any(
                    |s| matches!(&s.shape, Shape::Text(t) if t.galley.text().contains(secret))
                )
            );
        }
        assert_eq!(form.url.as_str(), "http://localhost/test.kdbx?key=abc%3D");
        assert_eq!(form.username.as_str(), "測試帳號");
        assert_eq!(form.password.as_str(), secret);
        assert!(!form.allow_http && error.is_none());
    }

    pub(crate) struct TestFile {
        pub(crate) bytes: Vec<u8>,
        pub(crate) version: Option<u32>,
        pub(crate) conflict: bool,
        pub(crate) drop_etag: bool,
    }

    // 僅在隨機的本機連接埠回應虛構檔案，不會連上實際 WebDAV。
    pub(crate) fn download(
        ctx: &Context,
        bytes: Vec<u8>,
        version: Option<u32>,
    ) -> (App, Arc<Mutex<TestFile>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "webdav://{}/test.kdbx?test=only",
            listener.local_addr().unwrap()
        );
        listener.set_nonblocking(true).unwrap();
        let file = Arc::new(Mutex::new(TestFile {
            bytes,
            version,
            conflict: false,
            drop_etag: false,
        }));
        let weak = Arc::downgrade(&file);
        thread::spawn(move || {
            while weak.strong_count() != 0 {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                // Windows 會繼承 listener 的非阻塞模式，讀寫 HTTP 前須切回阻塞並限制等待時間。
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut headers).unwrap() > 0);
                }
                let headers = headers.to_ascii_lowercase();
                let header = |key: &str| headers.lines().find_map(|line| line.strip_prefix(key));
                let Some(file) = weak.upgrade() else { return };
                let mut file = file.lock().unwrap();
                let etag = file.version.map(|v| format!("\"v{v}\""));
                let condition = header("if-match: ");
                let put = headers.starts_with("put ");
                let mut body = vec![0; header("content-length: ").unwrap_or("0").parse().unwrap()];
                reader.read_exact(&mut body).unwrap();
                let status = if (put || condition.is_some()) && condition != etag.as_deref()
                    || put && file.conflict
                {
                    "412 Precondition Failed"
                } else if put {
                    assert!(condition.is_some());
                    file.bytes = body;
                    file.version = file.version.filter(|_| !file.drop_etag).map(|v| v + 1);
                    "204 No Content"
                } else {
                    "200 OK"
                };
                let version = file
                    .version
                    .map(|v| format!("ETag: \"v{v}\"\r\n"))
                    .unwrap_or_default();
                let data = if status == "200 OK" {
                    file.bytes.as_slice()
                } else {
                    &[]
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\n{version}Connection: close\r\nContent-Length: {}\r\n\r\n",
                    data.len()
                )
                .unwrap();
                stream.write_all(data).unwrap();
            }
        });
        let mut app = App {
            remote: Some(Remote::Form(RemoteForm {
                url: Zeroizing::new(url),
                ..Default::default()
            })),
            ..Default::default()
        };
        app.start_download(ctx);
        assert!(app.error.is_some());
        let Some(Remote::Form(form)) = &mut app.remote else {
            panic!()
        };
        form.allow_http = true;
        app.start_download(ctx);
        wait(|| {
            app.poll_download(ctx);
            !matches!(app.remote, Some(Remote::Downloading(_)))
        });
        assert!(
            matches!(app.remote, Some(Remote::Ready { write: false, .. })),
            "{:?}",
            app.error
        );
        (app, file)
    }

    pub(crate) fn wait(mut ready: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn finish(ws: &mut Workspace, ctx: &Context) {
        assert!(ws.vault.uploading(), "{:?}", ws.error);
        wait(|| {
            ws.poll_upload(ctx);
            !ws.vault.uploading()
        });
    }

    fn key() -> DatabaseKey {
        DatabaseKey::new().with_password("test")
    }

    #[test]
    fn workspace_layout_and_row_selection() {
        let mut db = Database::new();
        for i in 0..40 {
            let mut root = db.root_mut();
            root.add_group().name = format!("G{i}");
            let mut entry = root.add_entry();
            let repeats = if i == 0 { 200 } else { 1 };
            entry.set_unprotected(TITLE, format!("T{i}").repeat(repeats));
            entry.set_unprotected(USERNAME, format!("U{i}").repeat(repeats));
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        db.save(&mut fs::File::create(&path).unwrap(), key())
            .unwrap();
        for size in [vec2(800., 560.), vec2(960., 680.), vec2(2100., 1100.)] {
            let ctx = Context::default();
            let mut app = App {
                workspace: Some(Workspace::new(Vault::open(&path, "test").unwrap())),
                ..Default::default()
            };
            let render_at = |app: &mut App, size, events| {
                let mut entries = Rect::NOTHING;
                let mut output = ctx.run_ui(
                    RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        app.tab_bar(ui);
                        app.workspace
                            .as_mut()
                            .unwrap()
                            .show(ui, &[], &app.tabs, &mut app.idle);
                        entries = PanelState::load(&ctx, ui.make_persistent_id("entries"))
                            .unwrap()
                            .outer_rect;
                    },
                );
                output.textures_delta.clear();
                (output, entries)
            };
            let render = |app: &mut App, events| render_at(app, size, events);
            render(&mut app, vec![]);
            let (output, entries) = render(&mut app, vec![]);
            let larger = size + vec2(300., 400.);
            let (_, expanded) = render_at(&mut app, larger, vec![]);
            assert!((expanded.height() - entries.height() - 400. * 0.42).abs() < 2.);
            let (_, restored) = render(&mut app, vec![]);
            assert!((restored.height() - entries.height()).abs() < 2.);
            let position = |name: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        Shape::Text(t) if t.galley.text() == name => {
                            let rect = t.visual_bounding_rect();
                            assert!(rect.right() <= size.x);
                            Some(rect.center())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("未顯示 {name}"))
            };
            let bin = position("資源回收筒");
            assert!(bin.y > size.y - 50. && bin.x < 200.);
            let title = position("T1");
            let user = position("U1");
            let details = position("項目詳細資料");
            assert!(position(&"T0".repeat(200)).x < user.x);
            assert!(position(&"U0".repeat(200)).x > user.x);
            assert!(title.x > 260. && user.x > size.x * 0.5);
            assert!((title.y - user.y).abs() < 2.);
            assert!(details.x > 260. && details.y > title.y && details.y < size.y - 120.);
            let gesture = |app: &mut App, start: Pos2, delta: Vec2| {
                let button = |pos, pressed| Event::PointerButton {
                    pos,
                    pressed,
                    button: PointerButton::Primary,
                    modifiers: Modifiers::NONE,
                };
                render(app, vec![Event::PointerMoved(start), button(start, true)]);
                let (_, dragging) = render(app, vec![Event::PointerMoved(start + delta)]);
                if delta.y > 0. {
                    assert!((dragging.bottom() - start.y - delta.y).abs() < 2.);
                }
                render(app, vec![button(start + delta, false)]);
            };
            gesture(&mut app, pos2(size.x - 50., title.y), Vec2::ZERO);
            assert_eq!(app.workspace.as_ref().unwrap().draft.title, "T1");
            gesture(&mut app, entries.left_center(), vec2(30., 0.));
            gesture(&mut app, entries.center_bottom(), vec2(0., 30.));
            let (_, resized) = render(&mut app, vec![]);
            assert!(resized.left() > entries.left() + 25.);
            assert!(resized.bottom() > entries.bottom() + 25.);
            let (_, expanded) = render_at(&mut app, larger, vec![]);
            assert!(expanded.height() > resized.height() + 400. * 0.42);
            for _ in 0..3 {
                let (_, stable) = render_at(&mut app, larger, vec![]);
                assert!((stable.height() - expanded.height()).abs() < 1.);
            }
            render(&mut app, vec![Event::ModifiersChanged(Modifiers::CTRL)]);
            gesture(
                &mut app,
                pos2(size.x - 50., position(&"T0".repeat(200)).y),
                Vec2::ZERO,
            );
            let (_, multiple) = render(&mut app, vec![]);
            assert!(multiple.bottom() > size.y - 120.);
            let (_, expanded) = render_at(&mut app, larger, vec![]);
            assert!(expanded.bottom() > larger.y - 120.);
            render(&mut app, vec![Event::ModifiersChanged(Modifiers::NONE)]);
            gesture(&mut app, pos2(size.x - 50., title.y), Vec2::ZERO);
            let (_, single) = render(&mut app, vec![]);
            assert!((single.height() - resized.height()).abs() < 2.);
            app.workspace.as_mut().unwrap().dirty = true;
            render(&mut app, vec![]);
            let group = pos2(230., position("G0").y);
            gesture(&mut app, group, Vec2::ZERO);
            assert_eq!(app.workspace.as_ref().unwrap().draft.title, "T1");
            app.workspace.as_mut().unwrap().dirty = false;
            render(&mut app, vec![]);
            gesture(&mut app, group, Vec2::ZERO);
            assert!(app.workspace.as_ref().unwrap().group_filter().is_some());
        }
    }

    #[test]
    fn key_only_differs_from_empty_password_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.key");
        let path = dir.path().join("test.kdbx");
        fs::write(&file, [42; 32]).unwrap();
        let key_only = keys::Credentials {
            file: Some(&file),
            password: None,
        };
        let empty = keys::Credentials {
            password: Some(""),
            ..key_only
        };
        Vault::create(&path, key_only, "").unwrap();
        assert!(Vault::open(&path, empty).is_err());
        let ctx = Context::default();
        let mut app = App {
            path: Some(path),
            key_file: Some(file.clone()),
            key_only: true,
            ..Default::default()
        };
        app.unlock(&ctx);
        assert!(app.workspace.is_some() && app.key_file.is_none() && !app.key_only);
        app.lock(&ctx);
        assert!(app.workspace.is_none() && app.key_file.is_none() && !app.key_only);
        let path = dir.path().join("empty.kdbx");
        Vault::create(&path, empty, "").unwrap();
        assert!(Vault::open(&path, key_only).is_err());
        assert!(Vault::open(&path, empty).is_ok());
    }

    #[test]
    fn combined_key_unlocks_webdav_then_syncs_without_rereading_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.key");
        let path = dir.path().join("local.kdbx");
        fs::write(&file, hex::encode_upper([0xab; 32])).unwrap();
        let credentials = keys::Credentials {
            file: Some(&file),
            password: Some("test"),
        };
        let mut local = Vault::create(&path, credentials, "test").unwrap();
        assert!(Vault::open(&path, "test").is_err());
        let ctx = Context::default();
        let (mut app, server) = download(&ctx, fs::read(&path).unwrap(), Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        assert!(app.error.is_some() && app.workspace.is_none());
        app.password.push_str("test");
        app.key_file = Some(file.clone());
        app.unlock(&ctx);
        assert!(app.key_file.is_none() && app.password.is_empty());
        fs::remove_file(&file).unwrap();
        let ws = app.workspace.as_mut().unwrap();
        ws.draft.title = "from remote".into();
        ws.save(&ctx);
        finish(ws, &ctx);
        app.lock(&ctx);
        let data = server.lock().unwrap().bytes.clone();
        let (mut copy, _test_server) = download(&ctx, data, Some(2));
        let Some(Remote::Ready {
            bytes,
            session: Some(session),
            ..
        }) = copy.remote.take()
        else {
            panic!()
        };
        let preview = local
            .preview_sync(bytes.to_vec(), session)
            .unwrap()
            .unwrap();
        let mut upload = local.begin_sync(preview).unwrap();
        wait(|| local.poll_sync(&mut upload).is_some_and(|r| r.is_ok()));
        assert_eq!(local.search("from remote").len(), 1);
        let key = key().with_keyfile(&mut [0xab; 32].as_slice()).unwrap();
        assert_eq!(
            Database::parse(&fs::read(path).unwrap(), key)
                .unwrap()
                .iter_all_entries()
                .count(),
            1
        );
    }

    #[test]
    fn webdav_consent_matches_file_version() {
        let mut header = *b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x00\x00\x04\x00";
        assert_eq!(write_consent(&header), Some("允許寫回 WebDAV"));
        header[8] = 1;
        assert_eq!(write_consent(&header), Some("允許寫回 WebDAV"));
        header[8] = 2;
        assert_eq!(write_consent(&header), None);
        header[8] = 1;
        header[10] = 3;
        assert_eq!(write_consent(&header), None);
    }

    #[test]
    fn read_only_fields_allow_native_selection_copy_but_ignore_paste() {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(TITLE, "標題文字");
            e.set_unprotected(USERNAME, "帳號文字");
            e.set_protected(PASSWORD, "secret");
            e.set_unprotected(URL, "https://example.org");
            e.set_unprotected(NOTES, "備註\n兩行");
        });
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let mut ws = Workspace::new(Vault::open_remote(&bytes, "test", &mut None).unwrap());
        assert!(ws.vault.read_only());
        let ctx = Context::default();
        let mut original = ws.draft.clone();
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        for field in CopyField::ALL {
            let id = if field == CopyField::Password {
                "password"
            } else {
                field.name()
            };
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 1400.))),
                events: vec![
                    Event::ModifiersChanged(ctrl),
                    Event::Key {
                        key: Key::A,
                        modifiers: ctrl,
                        pressed: true,
                        physical_key: None,
                        repeat: false,
                    },
                    Event::Copy,
                    Event::Paste("不會寫入".into()),
                ],
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let id = ui.make_persistent_id(IdSalt::new(id));
                ui.memory_mut(|m| m.request_focus(id));
                ws.editor(ui);
            });
            out.textures_delta.clear();
            let copies = out
                .platform_output
                .commands
                .iter()
                .filter_map(|c| match c {
                    OutputCommand::CopyText(text) => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            if field == CopyField::Password {
                assert!(copies.is_empty());
            } else {
                assert_eq!(
                    copies,
                    [field.value_mut(&mut original).as_str()],
                    "{field:?}"
                );
            }
            assert!(!ws.dirty && ws.draft == original && ws.copy.is_none());
        }
    }

    #[test]
    fn webdav_native_file_becomes_read_only_after_verified_put_without_etag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        Vault::create(&path, "test", "test").unwrap();
        let ctx = Context::default();
        let original = fs::read(&path).unwrap();
        let (mut app, file) = download(&ctx, original.clone(), Some(1));
        file.lock().unwrap().drop_etag = true;
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        assert!(!ws.vault.read_only());
        ws.draft.title = "新增".into();
        ws.draft.url = "https://example.org".into();
        ws.save(&ctx);
        finish(ws, &ctx);
        assert!(ws.vault.read_only());
        assert!(ws.notice.unwrap().contains("已確認寫回"));
        let input = RawInput {
            events: vec![Event::Paste("不應寫入".into())],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            let id = ui.make_persistent_id("password");
            ui.memory_mut(|m| m.request_focus(id));
            ws.editor(ui);
        });
        output.textures_delta.clear();
        assert!(paste_buttons(&output).is_empty());
        assert!(ws.draft.password.is_empty() && !ws.dirty);
        assert_eq!(ws.vault.search("新增").len(), 1);
        assert!(ws.vault.save(ws.selected, &ws.draft).is_err());
        assert_eq!(fs::read(path).unwrap(), original);
        assert_ne!(file.lock().unwrap().bytes, original);
    }

    #[test]
    fn webdav_read_only_without_version_or_consent_and_back_clears_history() {
        let ctx = Context::default();
        let mut db = Database::new();
        db.root_mut().add_entry().set_unprotected(TITLE, "範例");
        for (version, consent, notes) in [
            (None, true, "範例"),
            (Some(1), false, "範例"),
            (Some(1), true, " 　\n"),
        ] {
            db.root_mut().add_entry().set_unprotected(NOTES, notes);
            let mut bytes = Vec::new();
            db.save(&mut bytes, key()).unwrap();
            let (mut app, _file) = download(&ctx, bytes, version);
            let Some(Remote::Ready { write, .. }) = &mut app.remote else {
                panic!()
            };
            *write = consent;
            app.password.push_str("test");
            app.unlock(&ctx);
            let ws = app.workspace.as_mut().unwrap();
            assert!(ws.vault.read_only());
            assert!(ws.vault.save(None, &ws.draft).is_err());
            assert!(ws.vault.delete(ws.selected.unwrap()).is_err());
            let id = Id::unique("webdav");
            TextEditState::default().store(&ctx, id);
            app.back(&ctx);
            assert!(app.workspace.is_none() && app.remote.is_none() && app.password.is_empty());
            assert!(TextEditState::load(&ctx, id).is_none());
        }
    }

    #[test]
    fn webdav_unlock_nested_edit_insert_delete_conflict_and_lock() {
        for minor in [0, 1] {
            webdav_edit(minor);
        }
    }

    fn webdav_edit(minor: u16) {
        let ctx = Context::default();
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(minor);
        db.meta.generator = Some("KeePass".into());
        db.root_mut().name = "根目錄".into();
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "子群組".into();
        let mut entry = group.add_entry();
        entry.set_unprotected(TITLE, "原始");
        entry.set_protected(USERNAME, "user");
        entry.set_protected(PASSWORD, "example");
        entry.set_protected("保留欄位", "keep");
        entry.tags.push("測試".into());
        let id = entry.id();
        let mut root = db.root_mut();
        let mut bin = root.add_group();
        let recycled = bin
            .add_entry()
            .edit(|e| e.set_unprotected(TITLE, "回收項目"))
            .id();
        db.meta.recyclebin_uuid = Some(bin.id().uuid());
        db.meta.recyclebin_enabled = Some(false);
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let (mut app, file) = download(&ctx, bytes, Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("wrong");
        app.unlock(&ctx);
        assert!(app.error.is_some() && app.password.is_empty() && app.workspace.is_none());
        app.password.push_str("test");
        app.unlock(&ctx);
        assert!(app.remote.is_none() && app.path.is_none());
        let ws = app.workspace.as_mut().unwrap();
        assert!(ws.vault.is_remote() && !ws.vault.read_only());
        assert_eq!(ws.vault.group_path(ws.selected), "根目錄 / 子群組");
        assert_eq!(ws.vault.search("USER").len(), 1);
        assert!(ws.vault.search("回收").is_empty());
        assert!(ws.vault.entry(recycled).is_none());
        assert!(ws.vault.delete(recycled).is_err());
        assert!(ws.vault.save(Some(recycled), &ws.draft).is_err());
        ws.draft.title = "修改".into();
        ws.draft.username = "changed".into();
        ws.dirty = true;
        ws.save(&ctx);
        assert_eq!(ws.vault.entry(id).unwrap().title, "原始");
        finish(ws, &ctx);
        assert_eq!(ws.vault.entry(id).unwrap().title, "修改");
        ws.select(None, &ctx);
        ws.draft.title = "新項目".into();
        ws.save(&ctx);
        finish(ws, &ctx);
        assert_eq!(ws.vault.search("").len(), 2);
        let added = ws.selected.unwrap();
        let deleted = ws.vault.delete(added);
        ws.saved(deleted, &ctx);
        finish(ws, &ctx);
        assert_eq!(ws.vault.search("").len(), 1);
        file.lock().unwrap().conflict = true;
        ws.select(Some(id), &ctx);
        ws.draft.title = "草稿".into();
        ws.dirty = true;
        ws.save(&ctx);
        finish(ws, &ctx);
        assert!(ws.error.is_some() && ws.dirty);
        assert_eq!(ws.draft.title, "草稿");
        assert_eq!(ws.vault.entry(id).unwrap().title, "修改");
        let file = file.lock().unwrap();
        assert_eq!(file.version, Some(4));
        let result = Database::parse(&file.bytes, key()).unwrap();
        assert_eq!(result.config, db.config);
        let entry = result.entry(id).unwrap();
        assert_eq!(entry.parent().name, "子群組");
        assert_eq!(entry.get("保留欄位"), Some("keep"));
        assert_eq!(entry.get_username(), Some("changed"));
        assert!(entry.fields[USERNAME].is_protected());
        assert_eq!(entry.tags, ["測試"]);
        assert!(result.entry(added).is_none());
        assert_eq!(
            result.entry(recycled).unwrap().get_title(),
            Some("回收項目")
        );
        app.lock(&ctx);
        assert!(app.workspace.is_none() && app.remote.is_none() && app.path.is_none());
    }

    #[test]
    fn lock_discards_workspace_credentials_and_editor_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("demo.kdbx");
        let mut workspace = Workspace::new(Vault::create(&path, "demo", "demo").unwrap());
        workspace.query = "find me".into();
        workspace.draft.password = "secret".into();
        workspace.visible = true;
        workspace.dirty = true;
        let mut app = App {
            path: Some(path.clone()),
            password: Zeroizing::new("demo".into()),
            confirmation: Zeroizing::new("demo".into()),
            workspace: Some(workspace),
            ..Default::default()
        };
        let ctx = Context::default();
        let id = Id::unique("draft");
        TextEditState::default().store(&ctx, id);
        assert!(TextEditState::load(&ctx, id).is_some());
        assert!(app.has_unsaved_changes());
        app.close_pending = Some(tabs::Close::Window);
        app.lock(&ctx);
        assert!(!app.has_unsaved_changes() && app.close_pending.is_none());
        assert_eq!(app.path, Some(path));
        assert!(app.workspace.is_none());
        assert!(app.password.is_empty() && app.confirmation.is_empty());
        assert!(TextEditState::load(&ctx, id).is_none());
    }
}
