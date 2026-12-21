use crate::egui::{CentralPanel, Context, Frame, Label, ScrollArea, Ui};
use crate::{
    EntryTimes, SelectedEntry, SelectionKind,
    selection::{Decision, Selection},
};
use crate::{GRAY, RED, Record, TEAL, Vault, Workspace, action, text};
use keepass::db::EntryId;
use std::time::{Duration, Instant};
use url::Url;
use zeroize::ZeroizeOnDrop;

#[derive(Clone, Copy)]
pub struct PluginDescriptor {
    pub name: &'static str,
    pub start: fn() -> Result<Box<dyn Plugin>, &'static str>,
}

/// 外掛在主執行緒執行，停用時應在 Drop 中終止背景作業。
pub trait Plugin {
    /// 寫入需主視窗另行開啟，且每次請求須獨立核准。
    fn login_writer(&mut self) -> Option<&mut dyn crate::LoginWriter> {
        None
    }

    /// 只有網址批次允許提出圖示更新。空圖示代表重設，None 代表略過該項目。
    fn take_icons(&mut self) -> Option<Vec<Option<Vec<u8>>>> {
        None
    }
    fn take_edits(&mut self) -> Option<crate::BatchEdit> {
        None
    }
    /// 提出另存副本的欄位前綴，僅在使用者預覽後收到統計數量。
    fn url_copy_prefix(&self) -> Option<&'static str> {
        None
    }
    fn url_copy_preview(&self, _ui: &mut Ui, _entries: usize, _fields: usize, _skipped: usize) {}
    /// 只有帳密匯出工具可額外要求群組與備註，使用者同意後才提供。
    fn supports_folder_export(&self) -> bool {
        false
    }
    fn folder_export_ui(&mut self, _ui: &mut Ui, _rows: &[SelectedEntry], _folders: &[String]) {}
    /// 支援批次時宣告所需欄位，必須另經明確授權。
    fn selection_kind(&self) -> Option<SelectionKind> {
        None
    }
    /// 撤銷分享後，在全新的工具實例還原批次模式，不沿用授權或項目資料。
    fn restore_selection_kind(&mut self, _kind: SelectionKind) {}
    /// 只傳入已儲存的選取項目。時間工具可依原順序提出變更，等候主視窗再次確認。
    fn selection_ui(&mut self, _ui: &mut Ui, _rows: &[SelectedEntry]) -> Option<Vec<EntryTimes>> {
        None
    }
    fn status(&self) -> &str;
    fn pairing_code(&self) -> Option<&str> {
        None
    }
    fn refresh_after(&self) -> Duration {
        Duration::from_millis(250)
    }
    fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
        None
    }
    fn uses_draft(&self) -> bool {
        false
    }
    fn uses_timestamps(&self) -> bool {
        false
    }
    /// 只分享所選項目的建立、修改與最後存取時間，其他欄位不會寫回。
    fn timestamps_ui(&mut self, _ui: &mut Ui, _times: Option<&mut crate::EntryTimes>) {}
    /// 僅在使用者授權後提供目前項目的草稿，修改時回傳 true。
    fn ui(&mut self, _ui: &mut Ui, _draft: Option<&mut Record>) -> bool {
        false
    }
    /// 額外資料須在單筆草稿授權後另行勾選。
    fn detail_kind(&self) -> Option<crate::DetailKind> {
        None
    }
    fn details_ui(
        &mut self,
        _ui: &mut Ui,
        _draft: &mut Record,
        _data: &mut crate::EntryDetails<'_>,
    ) {
    }
}

/// 來源限單一 HTTPS 來源，拒絕時回傳空集合。請求遭丟棄時視為取消。
pub trait LoginRequest {
    fn origin(&self) -> &str;
    /// BaseFirefox 手動跨站查詢的關鍵字。origin 仍是目前分頁的 HTTPS 來源。
    fn keyword(&self) -> Option<&str> {
        None
    }
    /// BaseFirefox 核對網站後提供所選識別碼。KeePassRPC 使用已分享的識別碼及原網站來源。
    fn search_id(&self) -> Option<&str> {
        None
    }
    fn expired(&self) -> bool;
    fn respond(self: Box<Self>, logins: Vec<Login>);
    /// BaseFirefox 使用每筆登入資料的布林值識別只能手動填入的項目。
    fn respond_with_fill_policy(self: Box<Self>, logins: Vec<(Login, bool)>) {
        self.respond(logins.into_iter().map(|(login, _)| login).collect());
    }
}

#[derive(ZeroizeOnDrop)]
pub struct Login {
    pub id: String,
    pub url: String,
    pub title: String,
    pub username: String,
    pub password: String,
}

pub(crate) fn https_origin(value: &str) -> Option<String> {
    Some(https_url(value)?.origin().ascii_serialization())
}

pub(crate) fn https_url(value: &str) -> Option<Url> {
    if !value.get(..8)?.eq_ignore_ascii_case("https://")
        || value.contains('\\')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let authority = value[8..].split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return None;
    }
    Url::parse(value).ok()
}

fn request_origin(value: &str) -> Option<String> {
    let value = value.strip_suffix('/').unwrap_or(value);
    if value.get(8..)?.contains(['/', '?', '#']) {
        return None;
    }
    https_origin(value)
}

#[derive(PartialEq)]
struct ReadScope {
    origin: String,
    ids: Vec<EntryId>,
    search_title: Option<String>,
}

enum ReadDecision {
    Deny,
    Once,
}

struct Pending {
    token: u64,
    scope: ReadScope,
    request: Box<dyn LoginRequest>,
    deadline: Instant,
    allow_after: Instant,
}

impl Pending {
    fn expired(&self) -> bool {
        self.request.expired() || Instant::now() >= self.deadline
    }
}

struct Active {
    descriptor: PluginDescriptor,
    pending: Option<Pending>,
    plugin: Box<dyn Plugin>,
}

impl Active {
    fn read_scope(
        &mut self,
        request: &dyn LoginRequest,
        vault: &Vault,
        writes: &mut crate::rpc_write::Writes,
    ) -> Option<ReadScope> {
        let origin = request_origin(request.origin())?;
        let mut ids = vault.login_ids(&origin);
        let mut search_title = None;
        if let Some(uuid) = request.search_id() {
            if self.descriptor.name != RPC
                || uuid.len() != 32
                || !uuid.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            writes.reset_after_disconnect(self.plugin.login_writer()?);
            ids.retain(|id| uuid.eq_ignore_ascii_case(&id.uuid().simple().to_string()));
            let [id] = ids.as_slice() else { return None };
            let summary = vault.rpc_summary(vault.rpc_root()?, *id)?;
            if summary.origin != origin || !writes.search.contains(&summary) {
                return None;
            }
            search_title = Some(summary.title);
        }
        // BaseFirefox 需要區分查無項目和主程式暫停提供查詢。
        (!ids.is_empty() || (self.descriptor.name == FIREFOX && vault.allows_plugins())).then_some(
            ReadScope {
                origin,
                ids,
                search_title,
            },
        )
    }

    fn poll(&mut self, vault: &Vault, writes: &mut crate::rpc_write::Writes) {
        if let Some(pending) = &self.pending {
            if pending.expired() {
                self.answer(pending.token, ReadDecision::Deny, vault, writes);
            }
            return;
        }
        let Some(request) = self.plugin.poll() else {
            return;
        };
        if let Some(keyword) = request.keyword() {
            if self.descriptor.name == FIREFOX
                && !request.expired()
                && https_origin(request.origin()).as_deref() == Some(request.origin())
                && let Some(results) = vault.firefox_search(keyword, request.search_id())
                && !request.expired()
            {
                request.respond_with_fill_policy(results);
            } else {
                request.respond(Vec::new());
            }
            return;
        }
        let Some(scope) = self.read_scope(request.as_ref(), vault, writes) else {
            request.respond(Vec::new());
            return;
        };
        if request.expired() {
            request.respond(Vec::new());
            return;
        }
        if self.descriptor.name == FIREFOX {
            let logins = scope
                .ids
                .into_iter()
                .map(|id| {
                    let login = vault.login(id, &scope.origin)?;
                    Some((login, vault.manual_only(id)))
                })
                .collect::<Option<Vec<_>>>();
            if let Some(logins) = logins
                && !request.expired()
            {
                request.respond_with_fill_policy(logins);
            } else {
                request.respond(Vec::new());
            }
            return;
        }
        self.pending = Some(Pending {
            token: rand::random(),
            scope,
            request,
            deadline: Instant::now() + Duration::from_secs(30),
            allow_after: Instant::now() + Duration::from_millis(400),
        });
    }

    fn answer(
        &mut self,
        token: u64,
        decision: ReadDecision,
        vault: &Vault,
        writes: &mut crate::rpc_write::Writes,
    ) {
        let Some(pending) = self.pending.take_if(|p| p.token == token) else {
            return;
        };
        let mut logins = Vec::new();
        if !matches!(decision, ReadDecision::Deny)
            && !pending.expired()
            && self
                .read_scope(pending.request.as_ref(), vault, writes)
                .as_ref()
                == Some(&pending.scope)
        {
            logins.extend(
                pending
                    .scope
                    .ids
                    .iter()
                    .filter_map(|id| vault.login(*id, &pending.scope.origin)),
            );
            if logins.len() != pending.scope.ids.len() || pending.expired() {
                logins.clear();
            }
        }
        pending.request.respond(logins);
    }
}

mod manager;

const RPC: &str = "KeePassRPC";
const FIREFOX: &str = "BaseFirefox";
const FIREFOX_NOTICE: &str = "啟用即授權 Firefox 連線助手查詢符合目前 HTTPS 網站的帳密。手動跨站搜尋會列出標題、帳號及網站，核對填入網站後才提供所選密碼。停用、鎖定或切庫後需重新啟用。";

fn browser(name: &str) -> bool {
    matches!(name, RPC | FIREFOX)
}

#[derive(Default)]
pub(crate) struct Host {
    #[cfg(windows)]
    remember_pairing: bool,
    pub(crate) writes: crate::rpc_write::Writes,
    pub expanded: bool,
    pub share: bool,
    selection: Selection,
    // 同時使用時 active 是唯一的登入請求通道，tool 只接收明確分享的草稿或選取項目。
    active: Option<Active>,
    tool: Option<Active>,
    manager: manager::Manager,
    url_copy: Option<crate::vault::url_copy::Preview>,
    error: Option<String>,
}

impl Host {
    fn start(&mut self, descriptor: &PluginDescriptor, vault: &Vault) {
        if !vault.allows_plugins()
            || self.tool.is_some()
            || self.active.as_ref().is_some_and(|a| {
                a.pending.is_some() || browser(a.descriptor.name) == browser(descriptor.name)
            })
        {
            return;
        }
        self.error = None;
        #[cfg(windows)]
        let remember = std::mem::take(&mut self.remember_pairing);
        match (descriptor.start)() {
            Ok(plugin)
                if vault.read_only()
                    && (plugin.uses_timestamps()
                        || plugin.selection_kind() == Some(SelectionKind::Timestamps)) =>
            {
                self.error = Some("唯讀資料庫無法啟用時間編輯。".into())
            }
            Ok(plugin) => {
                #[cfg(windows)]
                let mut plugin = plugin;
                #[cfg(windows)]
                if descriptor.name == RPC
                    && let Some(writer) = plugin.login_writer()
                    && let Err(error) = writer.bind_pairing(vault.pairing_scope(), remember)
                {
                    self.error = Some(error.into());
                    return;
                }
                let new = Active {
                    descriptor: *descriptor,
                    plugin,
                    pending: None,
                };
                if browser(descriptor.name) || self.active.is_none() {
                    self.tool = self.active.replace(new);
                } else {
                    self.tool = Some(new);
                }
                if self.tool.is_some() {
                    self.writes.pause_writes();
                    if let Some(writer) = self.active.as_mut().and_then(|a| a.plugin.login_writer())
                    {
                        writer.enable(false);
                        writer.poll_write();
                    }
                }
            }
            Err(error) => self.error = Some(error.into()),
        }
    }

    fn stop(&mut self, ctx: &Context) {
        self.stop_search();
        self.writes = Default::default();
        self.active = None;
        self.tool = None;
        #[cfg(windows)]
        {
            self.remember_pairing = false;
        }
        self.clear_tool_grants(ctx);
    }
    fn stop_search(&mut self) {
        if let Some(writer) = self.active.as_mut().and_then(|a| a.plugin.login_writer()) {
            self.writes.stop_search(writer);
        }
    }
    fn stop_tool(&mut self, ctx: &Context) {
        if self.tool.take().is_none() {
            self.stop(ctx);
            return;
        }
        self.clear_tool_grants(ctx);
    }
    fn clear_tool_grants(&mut self, ctx: &Context) {
        self.url_copy = None;
        self.error = None;
        self.share = false;
        self.selection = Selection::default();
        crate::clear_edits(ctx);
    }

    fn stop_shared_tool(&mut self, ctx: &Context) {
        self.manager.preselect = None;
        if self.share || self.selection.enabled {
            self.stop_tool(ctx);
        }
    }

    fn reset_tool(&mut self, ctx: &Context) {
        self.clear_tool_grants(ctx);
        let slot = if self.tool.is_some() {
            &mut self.tool
        } else {
            &mut self.active
        };
        let Some(old) = slot.take_if(|a| !browser(a.descriptor.name)) else {
            return;
        };
        let descriptor = old.descriptor;
        let kind = old.plugin.selection_kind();
        drop(old);
        // 只沿用已核准的載入函式，不能依同名套件重新查找 DLL。
        match (descriptor.start)() {
            Ok(mut plugin) => {
                if let Some(kind) = kind {
                    plugin.restore_selection_kind(kind);
                }
                if plugin.selection_kind() != kind {
                    self.error = Some("無法還原原有分享範圍，已停用此外掛。".into());
                    return;
                }
                *slot = Some(Active {
                    descriptor,
                    plugin,
                    pending: None,
                });
            }
            Err(error) => self.error = Some(error.into()),
        }
    }

    pub fn revoke(&mut self, ctx: &Context) {
        self.manager.preselect = None;
        if self.share || self.selection.shared() {
            self.reset_tool(ctx);
        } else {
            self.selection = Selection::default();
        }
    }

    fn reselect(&mut self, ctx: &Context, records: &[(EntryId, String, String)]) {
        let ids = self.selection.checked_ids(records);
        self.reset_tool(ctx);
        if self.error.is_none() {
            self.selection = Selection::preselect(ids);
        }
    }

    pub fn suspend_queries(&mut self, ctx: &Context) {
        self.revoke(ctx);
        let Some(active) = &mut self.active else {
            return;
        };
        self.writes.suspend(active.plugin.as_mut());
        if let Some(pending) = active.pending.take() {
            pending.request.respond(Vec::new());
        }
        // KeePassRPC 同一時間只等候一項查詢。異常外掛不得無限占用主執行緒。
        for _ in 0..32 {
            let Some(request) = active.plugin.poll() else {
                return;
            };
            request.respond(Vec::new());
        }
        self.stop(ctx);
    }
}

impl Workspace {
    fn plugin_controls(&mut self, ui: &mut Ui, name: &str) {
        if self.details.editing_folder() || self.details.confirming_attachment() {
            self.plugins.revoke(ui.ctx());
            self.details.grant = Default::default();
            ui.label("請先完成或取消主視窗的群組或附件操作，再使用外掛。");
            return;
        }
        let read_only = self.vault.read_only();
        let multiple = self.multiple_selected();
        let concurrent = self.plugins.tool.is_some();
        let Some(active) = &mut self.plugins.active else {
            return;
        };
        let preselect = self.plugins.manager.preselect.take();
        if active.descriptor.name == name {
            if name == FIREFOX {
                ui.label(FIREFOX_NOTICE);
                active.plugin.ui(ui, None);
                if let Some(writer) = active.plugin.login_writer() {
                    self.plugins.writes.reset_after_disconnect(writer);
                    self.plugins
                        .writes
                        .write_control(ui, writer, read_only || concurrent);
                }
                return;
            }
            if let Some(code) = active.plugin.pairing_code() {
                ui.horizontal(|ui| {
                    ui.label("配對碼");
                    ui.add(Label::new(text(code, 19., TEAL).strong()).selectable(false));
                });
            }
            if let Some(writer) = active.plugin.login_writer() {
                self.plugins
                    .writes
                    .controls(ui, writer, read_only || concurrent);
                if name == RPC {
                    self.plugins.writes.search_controls(ui, writer, &self.vault);
                }
            }
            if name == RPC {
                return;
            }
        }
        let Some(active) = self.plugins.tool.as_mut().or(self.plugins.active.as_mut()) else {
            return;
        };
        if let Some(prefix) = active.plugin.url_copy_prefix() {
            if read_only || self.dirty || self.deleting {
                self.plugins.url_copy = None;
                ui.label("請先開啟可寫入的資料庫，並完成或取消目前的編輯。");
            } else {
                self.vault.url_copy_ui(
                    ui,
                    active.plugin.as_ref(),
                    prefix,
                    &mut self.plugins.url_copy,
                );
            }
            return;
        }
        if !self.plugins.share
            && let Some(kind) = active.plugin.selection_kind()
        {
            let can_select = !self.dirty
                && !self.deleting
                && !self.in_recycle_bin()
                && !(read_only && kind == SelectionKind::Edit);
            let selection = &mut self.plugins.selection;
            if can_select
                && let Some(ids) = preselect
                && !(kind == SelectionKind::Edit && ids.len() == 1 && self.selected == Some(ids[0]))
            {
                *selection = Selection::preselect(ids);
            }
            if !selection.enabled {
                ui.add_enabled(
                    can_select,
                    crate::egui::Checkbox::new(&mut selection.enabled, "選擇多筆已儲存項目"),
                );
            }
            if selection.enabled {
                if !can_select {
                    self.plugins.revoke(ui.ctx());
                    return;
                }
                let records = self.filtered_records();
                let Some(active) = self.plugins.tool.as_mut().or(self.plugins.active.as_mut())
                else {
                    return;
                };
                let decision = self.plugins.selection.draw(
                    ui,
                    &self.vault,
                    &records,
                    kind,
                    active.plugin.as_mut(),
                );
                if matches!(decision, Decision::Wait) {
                    return;
                }
                self.plugins.reselect(ui.ctx(), &records);
                let result = match decision {
                    Decision::Wait | Decision::Cancel => return,
                    Decision::Edit(ids, edit) => self.vault.apply_edits(&ids, &edit, self.selected),
                    Decision::Apply(ids, times) => {
                        self.vault.apply_times(&ids, &times, self.selected)
                    }
                    Decision::Icons(ids, icons) => {
                        self.vault.apply_icons(&ids, &icons, self.selected)
                    }
                };
                self.saved(result, ui.ctx());
                return;
            }
        }
        let Some(active) = self.plugins.tool.as_mut().or(self.plugins.active.as_mut()) else {
            return;
        };
        let was_shared = self.plugins.share;
        let timestamps = active.plugin.uses_timestamps();
        let kind = active.plugin.detail_kind();
        if !was_shared {
            self.details.grant = Default::default();
        }
        if kind.is_some()
            && (self.details.recycled
                || self
                    .selected
                    .is_some_and(|id| !self.vault.eligible_detail(id, false)))
        {
            ui.label("隱藏、過期或回收筒內的項目不提供給此外掛。");
            if was_shared {
                self.details.grant = Default::default();
                self.plugins.revoke(ui.ctx());
            }
            return;
        }
        if timestamps && read_only {
            self.plugins.stop_tool(ui.ctx());
            return;
        }
        if multiple && kind == Some(crate::DetailKind::Template) {
            ui.label("範本僅適用單筆項目，請選取一筆或新增草稿。");
            return;
        }
        let new_template = kind == Some(crate::DetailKind::Template) && !read_only;
        if (timestamps || active.plugin.uses_draft()) && (self.selected.is_some() || new_template) {
            let label = if timestamps {
                "分享目前項目的建立、修改與最後存取時間"
            } else if read_only {
                "分享目前項目的唯讀副本（含標題、帳號、密碼、網址與備註）"
            } else {
                "分享目前項目（含標題、帳號、密碼、網址與備註）"
            };
            ui.add_enabled(
                ui.input(|i| i.focused),
                crate::egui::Checkbox::new(&mut self.plugins.share, label),
            );
        } else {
            self.plugins.share = false;
        }
        if was_shared && (!self.plugins.share || ui.button("撤銷分享").clicked()) {
            self.details.grant = Default::default();
            self.plugins.reset_tool(ui.ctx());
            return;
        }
        if timestamps {
            if self.plugins.share {
                if self.times.is_none() {
                    self.times = self.selected.and_then(|id| self.vault.entry_times(id));
                }
                let original = self.times.clone();
                active.plugin.timestamps_ui(ui, self.times.as_mut());
                self.dirty |= self.times != original;
            } else {
                active.plugin.timestamps_ui(ui, None);
            }
        } else if self.plugins.share && read_only {
            let mut copy = self.draft.clone();
            active.plugin.ui(ui, Some(&mut copy));
        } else if self.plugins.share {
            let original = self.draft.clone();
            self.dirty |= active.plugin.ui(ui, Some(&mut self.draft)) || self.draft != original;
        } else {
            active.plugin.ui(ui, None);
        }
        if self.plugins.share
            && let Some(kind) = kind
        {
            let granted = self.details.grant.enabled;
            self.dirty |= self.details.offer_details(
                ui,
                &self.vault,
                self.selected,
                &mut self.draft,
                active.plugin.as_mut(),
                kind,
            );
            if granted && !self.details.grant.enabled {
                self.plugins.reset_tool(ui.ctx());
            }
        }
    }

    pub(crate) fn show_plugin_requests(&mut self, ui: &mut Ui) -> bool {
        if self.vault.uploading() {
            return true;
        }
        let can_write = self.plugins.tool.is_none()
            && !self.unsaved()
            && !self.deleting
            && !self.details.recycled;
        let Some(active) = &mut self.plugins.active else {
            return false;
        };
        ui.ctx().request_repaint_after(
            active
                .plugin
                .refresh_after()
                .clamp(Duration::from_millis(16), Duration::from_secs(1)),
        );
        active.poll(&self.vault, &mut self.plugins.writes);
        if active.pending.is_none()
            && let Some(writer) = active.plugin.login_writer()
        {
            if let Some(result) = self.plugins.writes.prompt(
                ui,
                writer,
                active.descriptor.name,
                &mut self.vault,
                can_write,
            ) {
                if let Some(result) = result {
                    self.saved(result, ui.ctx());
                }
                return true;
            }
            return false;
        }
        self.show_login_prompt(ui)
    }

    fn show_login_prompt(&mut self, ui: &mut Ui) -> bool {
        let Some(active) = &mut self.plugins.active else {
            return false;
        };
        let Some(pending) = &active.pending else {
            return false;
        };
        let token = pending.token;
        if pending.scope.search_title.is_some()
            && let Some(writer) = active.plugin.login_writer()
        {
            self.plugins.writes.reset_after_disconnect(writer);
        }
        if pending.expired()
            || (pending.scope.search_title.is_some() && self.plugins.writes.search.is_empty())
        {
            active.answer(
                token,
                ReadDecision::Deny,
                &self.vault,
                &mut self.plugins.writes,
            );
            return false;
        }
        let now = Instant::now();
        let remaining = pending.deadline.saturating_duration_since(now);
        ui.ctx()
            .request_repaint_after(remaining.min(Duration::from_secs(1)));
        let mut decision = None;
        let mut stop = false;
        CentralPanel::default()
            .frame(Frame::NONE.fill(crate::WHITE).inner_margin(28))
            .show(ui, |ui| {
                ui.push_id((ui.ctx().viewport_id(), token), |ui| {
                    ScrollArea::vertical().show(ui, |ui| {
                        ui.heading(format!("{} 要求讀取登入資料", active.descriptor.name));
                        if let Some(title) = &pending.scope.search_title {
                            ui.colored_label(RED, "Kee 手動搜尋。瀏覽器未提供目前網頁，請確認是你剛才點選的項目才允許。");
                            ui.add(Label::new(format!("項目標題　{title}")).truncate());
                            ui.strong("儲存的網站來源");
                        }
                        ui.add(Label::new(text(&pending.scope.origin, 21., TEAL).strong()).wrap());
                        ui.label(text(
                            format!("共 {} 筆已儲存的項目，包含帳號與密碼。", pending.scope.ids.len()),
                            16.,
                            GRAY,
                        ));
                        ui.label(format!(
                            "請核對網站來源，最多還有 {} 秒可回覆。",
                            remaining.as_millis().div_ceil(1000)
                        ));
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(action("拒絕", 110., false)).clicked() {
                                decision = Some(ReadDecision::Deny);
                            }
                            let delay = pending.allow_after.saturating_duration_since(now);
                            if !delay.is_zero() {
                                ui.ctx().request_repaint_after(delay);
                            }
                            let ready = delay.is_zero() && ui.input(|i| i.focused);
                            if ui
                                .add_enabled(ready, action("允許這次", 130., true))
                                .clicked()
                            {
                                decision = Some(ReadDecision::Once);
                            }
                            stop = ui.button("停用全部外掛").clicked();
                        });
                        if active.descriptor.name == RPC {
                            ui.label("要重新連線，請先按「拒絕」，再到外掛管理選擇 KeePassRPC。");
                        }
                    });
                });
            });
        if stop {
            self.plugins.stop(ui.ctx());
            self.details.grant = Default::default();
        } else if let Some(decision) = decision {
            active.answer(token, decision, &self.vault, &mut self.plugins.writes);
            ui.ctx().request_repaint();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{TestFile, download, finish};
    use crate::{App, egui};
    use keepass::{Database, DatabaseKey, db::fields::*};
    use std::sync::{Arc, Mutex};
    use std::{collections::VecDeque, fs::File, sync::mpsc};

    struct Query(&'static str, mpsc::Sender<Vec<Login>>);
    impl LoginRequest for Query {
        fn origin(&self) -> &str {
            self.0
        }
        fn expired(&self) -> bool {
            false
        }
        fn respond(self: Box<Self>, result: Vec<Login>) {
            self.1.send(result).unwrap();
        }
    }

    #[derive(Default)]
    struct Mock(VecDeque<Query>);
    impl Plugin for Mock {
        fn status(&self) -> &str {
            "測試"
        }
        fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
            Some(Box::new(self.0.pop_front()?))
        }
        fn uses_draft(&self) -> bool {
            true
        }
        fn ui(&mut self, _: &mut Ui, draft: Option<&mut Record>) -> bool {
            if let Some(record) = draft {
                record.password = "草稿".into();
            }
            false
        }
    }

    const MOCK: PluginDescriptor = PluginDescriptor {
        name: "測試",
        start: || Ok(Box::<Mock>::default()),
    };

    struct TimeEditor;
    impl Plugin for TimeEditor {
        fn status(&self) -> &str {
            "時間編輯"
        }
        fn uses_timestamps(&self) -> bool {
            true
        }
        fn timestamps_ui(&mut self, _: &mut Ui, times: Option<&mut crate::EntryTimes>) {
            if let Some(times) = times {
                times.creation = Some(crate::EntryTimes::epoch());
            }
        }
    }
    const TIMES: PluginDescriptor = PluginDescriptor {
        name: "時間",
        start: || Ok(Box::new(TimeEditor)),
    };

    fn webdav(ctx: &Context, version: Option<u32>) -> (App, Arc<Mutex<TestFile>>) {
        let mut db = Database::new();
        db.root_mut().add_group().add_entry().edit(|entry| {
            entry.set_unprotected(TITLE, "子群組項目");
            entry.set_unprotected(USERNAME, "帳號");
            entry.set_unprotected(URL, "https://example.org/account");
            entry.set_protected(PASSWORD, "saved");
            entry.set_unprotected(NOTES, "私人備註");
        });
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let (mut app, file) = download(ctx, bytes, version);
        if let Some(crate::Remote::Ready { write, .. }) = &mut app.remote {
            *write = version.is_some();
        }
        app.password.push_str("test");
        app.unlock(ctx);
        assert_eq!(
            app.workspace.as_ref().unwrap().vault.read_only(),
            version.is_none()
        );
        (app, file)
    }

    #[test]
    fn webdav_read_only_shares_isolated_copy_and_rpc_still_requires_approval() {
        let ctx = Context::default();
        let (mut app, file) = webdav(&ctx, None);
        let ws = app.workspace.as_mut().unwrap();
        ws.plugins.start(&TIMES, &ws.vault);
        assert!(ws.plugins.active.is_none());
        ws.plugins.start(&MOCK, &ws.vault);
        assert!(ws.plugins.active.is_some());
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
        assert!(ws.plugins.share && !ws.dirty);
        assert_eq!(ws.draft.password, "saved");
        ws.save(&ctx);
        assert!(ws.error.is_some() && !ws.vault.uploading());
        assert!(ws.vault.delete(ws.selected.unwrap()).is_err());
        ws.plugins.stop(&ctx);
        let site = "https://example.org";
        let rx = mock_requests(ws, &[site, site, site]);
        let active = ws.plugins.active.as_mut().unwrap();
        active.poll(&ws.vault, &mut ws.plugins.writes);
        let old = active.pending.as_ref().unwrap().token;
        assert!(rx.try_recv().is_err());
        active.answer(old, ReadDecision::Deny, &ws.vault, &mut ws.plugins.writes);
        assert!(rx.try_recv().unwrap().is_empty());
        active.poll(&ws.vault, &mut ws.plugins.writes);
        active.answer(old, ReadDecision::Once, &ws.vault, &mut ws.plugins.writes);
        assert!(rx.try_recv().is_err());
        active.answer(
            active.pending.as_ref().unwrap().token,
            ReadDecision::Once,
            &ws.vault,
            &mut ws.plugins.writes,
        );
        let result = rx.try_recv().unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].password, "saved");
        active.poll(&ws.vault, &mut ws.plugins.writes);
        assert!(active.pending.is_some());
        app.lock(&ctx);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert!(file.lock().unwrap().version.is_none());
    }

    #[test]
    fn webdav_shared_edits_and_timestamps_need_save_and_survive_conflict() {
        let ctx = Context::default();
        let (mut app, file) = webdav(&ctx, Some(1));
        let ws = app.workspace.as_mut().unwrap();
        let id = ws.selected.unwrap();
        ws.plugins.start(&MOCK, &ws.vault);
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
        assert!(!ws.dirty);
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
        assert!(ws.dirty);
        assert_eq!(ws.draft.password, "草稿");
        assert_eq!(
            ws.vault.login(id, "https://example.org").unwrap().password,
            "saved"
        );
        ws.plugins.stop(&ctx);
        ws.plugins.start(&TIMES, &ws.vault);
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, TIMES.name));
        assert!(ws.times.is_none());
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, TIMES.name));
        let edited = ws.times.clone().unwrap();
        assert_ne!(ws.vault.entry_times(id).unwrap(), edited);
        assert_eq!(file.lock().unwrap().version, Some(1));
        file.lock().unwrap().conflict = true;
        ws.save(&ctx);
        assert!(!ws.plugins.share && ws.plugins.active.is_some());
        finish(ws, &ctx);
        assert!(ws.error.is_some() && ws.dirty);
        assert_eq!(ws.draft.password, "草稿");
        assert_eq!(ws.times.as_ref(), Some(&edited));
        assert_eq!(ws.vault.entry(id).unwrap().password, "saved");
        assert_eq!(file.lock().unwrap().version, Some(1));
        file.lock().unwrap().conflict = false;
        ws.save(&ctx);
        finish(ws, &ctx);
        assert!(!ws.dirty && ws.error.is_none());
        let saved = ws.vault.entry_times(id).unwrap();
        assert_eq!(saved.creation, edited.creation);
        assert_eq!(saved.last_access, edited.last_access);
        assert!(saved.last_modification > edited.last_modification);
        assert_eq!(ws.vault.entry(id).unwrap().password, "草稿");
        assert_eq!(file.lock().unwrap().version, Some(2));
    }

    struct Requests(mpsc::Receiver<Query>);
    impl Plugin for Requests {
        fn status(&self) -> &str {
            "已連線"
        }
        fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
            Some(Box::new(self.0.try_recv().ok()?))
        }
    }

    struct Browser {
        read: Option<Query>,
        write: Option<crate::WriteRequest>,
    }
    impl crate::LoginWriter for Browser {
        fn enable(&mut self, enabled: bool) {
            assert!(!enabled);
        }
        fn poll_write(&mut self) -> Option<crate::WriteRequest> {
            self.write.take()
        }
    }
    impl Plugin for Browser {
        fn status(&self) -> &str {
            "已配對"
        }
        fn login_writer(&mut self) -> Option<&mut dyn crate::LoginWriter> {
            Some(self)
        }
        fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
            Some(Box::new(self.read.take()?))
        }
        fn ui(&mut self, _: &mut Ui, _: Option<&mut Record>) -> bool {
            panic!("瀏覽器不應收到前景工具的草稿")
        }
    }

    #[test]
    fn folder_and_attachment_prompts_block_tools_and_discard_browser_writes() {
        use egui::{Event, Modifiers, PointerButton, RawInput, Shape};
        let (_dir, mut ws) = sample();
        let id = ws.selected.unwrap();
        ws.vault
            .put_attachment(id, "file", b"sample", false)
            .unwrap();
        for folder in [true, false] {
            let ctx = Context::default();
            ctx.global_style_mut(|style| style.animation_time = 0.);
            ws.select(Some(id), &ctx);
            let (reply, ack) = mpsc::channel();
            let origin = "https://example.org";
            let login = ws
                .vault
                .login(ws.vault.login_ids(origin)[0], origin)
                .unwrap();
            ws.plugins.active = Some(Active {
                descriptor: PluginDescriptor { name: RPC, ..MOCK },
                pending: None,
                plugin: Box::new(Browser {
                    read: None,
                    write: Some(crate::WriteRequest {
                        group: None,
                        login,
                        deadline: Instant::now() + Duration::from_secs(30),
                        reply,
                    }),
                }),
            });
            let mut render = |events| {
                let mut out = ctx.run_ui(
                    RawInput {
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        CentralPanel::default().show(ui, |ui| {
                            ws.plugin_controls(ui, RPC);
                            if folder {
                                ws.folder_tree(ui);
                            } else {
                                ws.attachments_ui(ui);
                            }
                        });
                    },
                );
                out.textures_delta.clear();
                out
            };
            let mut click = |label: &str| {
                let pos = render(vec![])
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        Shape::Text(t) if t.galley.text() == label => {
                            Some(t.visual_bounding_rect().center())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("未顯示 {label}"));
                let event = |pressed| Event::PointerButton {
                    pos,
                    pressed,
                    button: PointerButton::Primary,
                    modifiers: Modifiers::NONE,
                };
                render(vec![Event::PointerMoved(pos), event(true)]);
                render(vec![event(false)]);
            };
            click("允許瀏覽器提出新增或更新登入資料的要求，每次仍須核准");
            if folder {
                click("＋ 新增群組");
            } else {
                click("附件（1）");
                click("刪除附件");
            }
            assert!(ws.unsaved() && !ws.dirty);
            egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
            assert!(matches!(
                ack.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
            ws.plugins.stop(&ctx);
            ws.plugins.start(&MOCK, &ws.vault);
            ws.plugins.share = true;
            egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
            assert!(ws.unsaved() && !ws.dirty && !ws.plugins.share);
            assert_eq!(ws.draft.password, "saved");
        }
    }

    #[test]
    fn concurrent_tool_keeps_pairing_reads_only_saved_items_and_cancels_writes() {
        let ctx = Context::default();
        let (mut app, file) = webdav(&ctx, Some(1));
        let ws = app.workspace.as_mut().unwrap();
        let (read, rx) = mpsc::channel();
        let (write, ack) = mpsc::channel();
        let origin = "https://example.org";
        let login = ws.vault.login(ws.selected.unwrap(), origin).unwrap();
        ws.plugins.active = Some(Active {
            descriptor: PluginDescriptor { name: RPC, ..MOCK },
            pending: None,
            plugin: Box::new(Browser {
                read: Some(Query(origin, read)),
                write: Some(crate::WriteRequest {
                    group: None,
                    login,
                    deadline: Instant::now() + Duration::from_secs(30),
                    reply: write,
                }),
            }),
        });
        ws.plugins.start(&MOCK, &ws.vault);
        ws.plugins.start(&TIMES, &ws.vault);
        assert_eq!(ws.plugins.tool.as_ref().unwrap().descriptor.name, MOCK.name);
        assert!(matches!(
            ack.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        ws.plugins.expanded = true;
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| {
            ws.plugin_controls(ui, MOCK.name);
        });
        assert!(ws.dirty && ws.draft.password == "草稿");
        let rpc = ws.plugins.active.as_mut().unwrap();
        rpc.poll(&ws.vault, &mut ws.plugins.writes);
        assert!(rx.try_recv().is_err());
        let token = rpc.pending.as_ref().unwrap().token;
        rpc.answer(token, ReadDecision::Once, &ws.vault, &mut ws.plugins.writes);
        assert_eq!(rx.try_recv().unwrap()[0].password, "saved");
        ws.toggle_manager(&ctx);
        assert!(ws.plugins.tool.is_none() && !ws.plugins.share);
        assert_eq!(ws.plugins.active.as_ref().unwrap().descriptor.name, RPC);
        ws.plugins.start(&TIMES, &ws.vault);
        assert!(!ws.plugins.share && !ws.plugins.selection.enabled);
        ws.plugins.selection.enabled = true;
        ws.save(&ctx);
        assert!(ws.plugins.tool.is_some() && ws.plugins.active.is_some());
        finish(ws, &ctx);
        assert_eq!(file.lock().unwrap().version, Some(2));
        assert_eq!(ws.plugins.active.as_ref().unwrap().descriptor.name, RPC);
        ws.plugins.start(&MOCK, &ws.vault);
        app.lock(&ctx);
        assert!(app.workspace.is_none());
    }

    #[test]
    fn tool_first_and_rpc_first_are_stopped_on_sync_or_rekey() {
        let ctx = Context::default();
        const RPC_TEST: PluginDescriptor = PluginDescriptor {
            name: RPC,
            start: || {
                Ok(Box::new(Browser {
                    read: None,
                    write: None,
                }))
            },
        };
        for rekey in [false, true] {
            let (_dir, mut ws) = sample();
            ws.plugins.start(&MOCK, &ws.vault);
            ws.plugins.start(&TIMES, &ws.vault);
            assert!(ws.plugins.tool.is_none());
            ws.plugins.start(&RPC_TEST, &ws.vault);
            assert_eq!(ws.plugins.active.as_ref().unwrap().descriptor.name, RPC);
            assert_eq!(ws.plugins.tool.as_ref().unwrap().descriptor.name, MOCK.name);
            ws.plugins.stop_named(&ctx, RPC);
            assert_eq!(
                ws.plugins.active.as_ref().unwrap().descriptor.name,
                MOCK.name
            );
            assert!(ws.plugins.tool.is_none());
            ws.plugins.start(&RPC_TEST, &ws.vault);
            ws.plugins.share = true;
            ws.select(None, &ctx);
            assert!(ws.plugins.tool.is_some() && !ws.plugins.share);
            ws.plugins.start(&TIMES, &ws.vault);
            ws.plugins.stop(&ctx);
            assert!(ws.plugins.active.is_none() && ws.plugins.tool.is_none());
            ws.plugins.start(&RPC_TEST, &ws.vault);
            ws.plugins.start(&MOCK, &ws.vault);
            ws.plugins.share = true;
            if rekey {
                ws.begin_rekey(&ctx);
            } else {
                ws.begin_sync_ui(&ctx);
            }
            assert!(ws.plugins.active.is_none() && ws.plugins.tool.is_none() && !ws.plugins.share);
        }
    }

    #[test]
    fn webdav_rejects_inflight_requests_and_keeps_pairing_after_upload() {
        let ctx = Context::default();
        let (mut app, file) = webdav(&ctx, Some(1));
        let ws = app.workspace.as_mut().unwrap();
        let (tx, rx) = mpsc::channel();
        let (reply, answers) = mpsc::channel();
        ws.plugins.active = Some(Active {
            descriptor: PluginDescriptor {
                name: "連線",
                ..MOCK
            },
            pending: None,
            plugin: Box::new(Requests(rx)),
        });
        let site = "https://example.org";
        let ask = || tx.send(Query(site, reply.clone())).unwrap();
        for (conflict, drop_etag, value) in [
            (true, false, "saved"),
            (false, false, "更新"),
            (false, true, "最後"),
        ] {
            file.lock().unwrap().conflict = conflict;
            file.lock().unwrap().drop_etag = drop_etag;
            ask();
            let active = ws.plugins.active.as_mut().unwrap();
            active.poll(&ws.vault, &mut ws.plugins.writes);
            let previous = active.pending.as_ref().unwrap().token;
            ws.draft.password = if conflict {
                "未寫回".into()
            } else {
                value.into()
            };
            ws.dirty = true;
            ws.save(&ctx);
            assert!(answers.try_recv().unwrap().is_empty());
            assert!(ws.vault.login_ids(site).is_empty());
            assert!(ws.vault.login(ws.selected.unwrap(), site).is_none());
            ask();
            finish(ws, &ctx);
            assert!(answers.try_recv().unwrap().is_empty());
            assert_eq!(ws.vault.read_only(), drop_etag);
            let active = ws.plugins.active.as_mut().unwrap();
            ask();
            active.poll(&ws.vault, &mut ws.plugins.writes);
            active.answer(
                previous,
                ReadDecision::Once,
                &ws.vault,
                &mut ws.plugins.writes,
            );
            assert!(answers.try_recv().is_err());
            let token = active.pending.as_ref().unwrap().token;
            active.answer(token, ReadDecision::Once, &ws.vault, &mut ws.plugins.writes);
            let result = answers.try_recv().unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].password, value);
        }
    }

    fn sample() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("sample.kdbx"), "demo", "demo").unwrap();
        let mut record = Record::default();
        record.title = "網站".into();
        record.username = "user".into();
        record.password = "saved".into();
        record.notes = "內部備註".into();
        for url in [
            "https://EXAMPLE.org:443/login",
            "https://example.org:444",
            "https://sub.example.org",
            "http://example.org",
        ] {
            record.url = url.into();
            vault.save(None, &record).unwrap();
        }
        (dir, Workspace::new(vault))
    }

    fn mock_requests(ws: &mut Workspace, origins: &[&'static str]) -> mpsc::Receiver<Vec<Login>> {
        let (tx, rx) = mpsc::channel();
        let queue = origins.iter().map(|s| Query(s, tx.clone())).collect();
        ws.plugins.active = Some(Active {
            descriptor: MOCK,
            plugin: Box::new(Mock(queue)),
            pending: None,
        });
        rx
    }

    #[test]
    fn manager_and_main_share_one_read_only_login_decision() {
        use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape, vec2};
        let main = Context::default();
        let manager = Context::default();
        crate::configure_ui(&main);
        crate::configure_ui(&manager);
        let (mut app, _) = webdav(&main, None);
        let ws = app.workspace.as_mut().unwrap();
        let site = "https://example.org";
        let rx = mock_requests(ws, &[site; 5]);
        let browser = PluginDescriptor { name: RPC, ..MOCK };
        ws.plugins.active.as_mut().unwrap().descriptor = browser;
        ws.plugins.start(&MOCK, &ws.vault);
        let frame = |ws: &mut Workspace, ctx: &Context, events| {
            let mut out = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(680., 420.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    if ctx == &manager {
                        ws.manager_ui(ui, &[MOCK, browser]);
                    } else {
                        ws.show_plugin_requests(ui);
                    }
                },
            );
            out.textures_delta.clear();
            out
        };
        let visible = |output: &egui::FullOutput, label: &str| {
            output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    Shape::Text(t)
                        if t.galley.text().contains(label)
                            && s.clip_rect.contains_rect(t.visual_bounding_rect()) =>
                    {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("未顯示 {label}"))
        };
        let button = |ws: &mut Workspace, ctx: &Context, label: &str| {
            let output = frame(ws, ctx, vec![]);
            visible(&output, site);
            visible(&output, "共 1 筆");
            visible(&output, "秒");
            visible(&output, "重新連線");
            visible(&output, label)
        };
        let event = |pos, pressed| Event::PointerButton {
            pos,
            pressed,
            button: PointerButton::Primary,
            modifiers: Modifiers::NONE,
        };
        let click = |ws: &mut Workspace, ctx, label| {
            let pos = button(ws, ctx, label);
            frame(ws, ctx, vec![Event::PointerMoved(pos), event(pos, true)]);
            frame(ws, ctx, vec![event(pos, false)]);
        };
        frame(ws, &main, vec![]);
        fn pending(ws: &mut Workspace) -> &mut Pending {
            ws.plugins
                .active
                .as_mut()
                .unwrap()
                .pending
                .as_mut()
                .unwrap()
        }
        pending(ws).allow_after = Instant::now() + Duration::from_secs(5);
        click(ws, &manager, "允許這次");
        assert!(rx.try_recv().is_err());
        pending(ws).allow_after = Instant::now();
        let pos = button(ws, &main, "允許這次");
        frame(ws, &main, vec![Event::PointerMoved(pos), event(pos, true)]);
        click(ws, &manager, "拒絕");
        assert!(rx.try_recv().unwrap().is_empty());
        frame(ws, &main, vec![]);
        pending(ws).allow_after = Instant::now();
        frame(ws, &main, vec![event(pos, false)]);
        assert!(rx.try_recv().is_err());
        click(ws, &manager, "允許這次");
        assert_eq!(rx.try_recv().unwrap()[0].password, "saved");
        frame(ws, &main, vec![]);
        pending(ws).allow_after = Instant::now();
        let choice = "允許這次";
        let pos = button(ws, &manager, choice);
        frame(
            ws,
            &manager,
            vec![Event::PointerMoved(pos), event(pos, true)],
        );
        pending(ws).deadline = Instant::now();
        let output = frame(ws, &manager, vec![event(pos, false)]);
        visible(&output, "全部停用");
        assert!(rx.try_recv().unwrap().is_empty());
        frame(ws, &main, vec![]);
        pending(ws).allow_after = Instant::now();
        click(ws, &main, choice);
        assert_eq!(rx.try_recv().unwrap()[0].password, "saved");
        frame(ws, &main, vec![]);
        assert!(ws.plugins.active.as_ref().unwrap().pending.is_some());
        assert!(rx.try_recv().is_err());
        assert!(ws.plugins.tool.is_some() && ws.vault.read_only());
    }

    #[test]
    fn firefox_keyword_poll_separates_summaries_from_confirmed_credentials() {
        struct Search {
            origin: &'static str,
            id: Option<String>,
            reply: mpsc::Sender<Vec<(Login, bool)>>,
        }
        impl LoginRequest for Search {
            fn origin(&self) -> &str {
                self.origin
            }
            fn keyword(&self) -> Option<&str> {
                Some(" ExAmPlE ")
            }
            fn search_id(&self) -> Option<&str> {
                self.id.as_deref()
            }
            fn expired(&self) -> bool {
                false
            }
            fn respond(self: Box<Self>, result: Vec<Login>) {
                assert!(result.is_empty());
            }
            fn respond_with_fill_policy(self: Box<Self>, results: Vec<(Login, bool)>) {
                self.reply.send(results).unwrap();
            }
        }
        impl Plugin for Option<Search> {
            fn status(&self) -> &str {
                "測試搜尋"
            }
            fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
                Some(Box::new(self.take()?))
            }
        }
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(TITLE, "測試");
            entry.set_unprotected(USERNAME, "demo");
            entry.set_unprotected(URL, "http://www07.example.org/index.php?private=1");
            entry.set_protected(PASSWORD, "saved");
        });
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let mut ws = Workspace::new(Vault::open_remote(&bytes, "test", &mut None).unwrap());
        let site = "https://www53.example.org";
        assert!(ws.vault.login_ids(site).is_empty());
        let mut query = |name, origin, id| {
            let (reply, rx) = mpsc::channel();
            let mut active = Active {
                descriptor: PluginDescriptor { name, ..MOCK },
                plugin: Box::new(Some(Search { origin, id, reply })),
                pending: None,
            };
            active.poll(&ws.vault, &mut ws.plugins.writes);
            rx.try_recv().ok()
        };
        assert!(query(RPC, site, None).is_none());
        assert!(query(FIREFOX, "http://www53.example.org", None).is_none());
        assert!(query(FIREFOX, "https://www53.example.org/path", None).is_none());
        let list = query(FIREFOX, site, None).unwrap();
        assert_eq!(list.len(), 1);
        let (summary, manual) = &list[0];
        assert!(*manual && summary.password.is_empty());
        assert_eq!(summary.url, "http://www07.example.org");
        assert_eq!(summary.title, "測試");
        assert_eq!(summary.username, "demo");
        let id = Some(summary.id.clone());
        assert!(query(FIREFOX, "http://www53.example.org", id.clone()).is_none());
        let selected = query(FIREFOX, site, id).unwrap();
        assert_eq!(selected.len(), 1);
        assert!(selected[0].1);
        assert_eq!(selected[0].0.url, summary.url);
        assert_eq!(selected[0].0.password, "saved");
        assert!(ws.vault.login_ids(site).is_empty());
    }

    #[test]
    fn firefox_additional_url_only_returns_the_requested_origin() {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(URL, "https://primary.example/login");
            entry.set_protected(PASSWORD, "saved");
            entry.set_protected(
                "KPRPC JSON",
                r#"{"AltURLs":["nav.example","https://nav.example/login"]}"#,
            );
        });
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let mut ws = Workspace::new(Vault::open_remote(&bytes, "test", &mut None).unwrap());
        let rx = mock_requests(
            &mut ws,
            &["https://nav.example", "https://nav.example.other"],
        );
        ws.plugins.active.as_mut().unwrap().descriptor.name = FIREFOX;
        egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
        let results = rx.try_recv().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://nav.example");
        assert_eq!(results[0].password, "saved");
        egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
        assert!(rx.try_recv().unwrap().is_empty());
    }

    #[test]
    fn firefox_direct_reads_check_each_origin_and_current_saved_items() {
        let (_dir, mut ws) = sample();
        let site = "https://example.org";
        let port = "https://example.org:444";
        let sub = "https://sub.example.org";
        let rx = mock_requests(
            &mut ws,
            &[
                site,
                port,
                sub,
                "http://example.org",
                "https://example.org/path",
                site,
                port,
                sub,
            ],
        );
        ws.plugins.active.as_mut().unwrap().descriptor.name = FIREFOX;
        ws.draft.password = "未儲存".into();
        for url in ["https://EXAMPLE.org:443/login", port, sub] {
            egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
            let result = rx.try_recv().unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].url, url);
            assert_eq!(result[0].password, "saved");
        }
        ws.vault.delete(ws.vault.login_ids(site)[0]).unwrap();
        for _ in 0..3 {
            egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
            assert!(rx.try_recv().unwrap().is_empty());
        }
        egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
        assert_eq!(rx.try_recv().unwrap()[0].url, port);
        ws.plugins.stop(&Context::default());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn webdav_firefox_reads_while_another_tool_runs_until_lock() {
        let ctx = Context::default();
        let (mut app, _) = webdav(&ctx, None);
        let ws = app.workspace.as_mut().unwrap();
        let rx = mock_requests(ws, &["https://example.org"; 3]);
        ws.plugins.active.as_mut().unwrap().descriptor.name = FIREFOX;
        ws.plugins.start(&MOCK, &ws.vault);
        for _ in 0..2 {
            egui::__run_test_ui(|ui| assert!(!ws.show_plugin_requests(ui)));
            assert_eq!(rx.try_recv().unwrap()[0].password, "saved");
            assert!(ws.plugins.active.as_ref().unwrap().pending.is_none());
        }
        assert!(ws.plugins.tool.is_some() && ws.vault.read_only());
        app.lock(&ctx);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn consent_only_applies_once_to_matching_saved_items() {
        let (_dir, mut ws) = sample();
        ws.draft.password = "unsaved".into();
        let site = "https://example.org";
        let rx = mock_requests(
            &mut ws,
            &[
                "https://no-match.test",
                "http://example.org",
                site,
                site,
                site,
            ],
        );
        let active = ws.plugins.active.as_mut().unwrap();
        for _ in 0..2 {
            active.poll(&ws.vault, &mut ws.plugins.writes);
            assert!(rx.try_recv().unwrap().is_empty());
        }
        active.poll(&ws.vault, &mut ws.plugins.writes);
        let denied = active.pending.as_ref().unwrap().token;
        assert!(rx.try_recv().is_err());
        active.answer(
            denied,
            ReadDecision::Deny,
            &ws.vault,
            &mut ws.plugins.writes,
        );
        assert!(rx.try_recv().unwrap().is_empty());
        active.poll(&ws.vault, &mut ws.plugins.writes);
        active.answer(
            denied,
            ReadDecision::Once,
            &ws.vault,
            &mut ws.plugins.writes,
        );
        assert!(rx.try_recv().is_err());
        let next = active.pending.as_ref().unwrap();
        assert_eq!(next.scope.ids.len(), 1);
        active.answer(
            next.token,
            ReadDecision::Once,
            &ws.vault,
            &mut ws.plugins.writes,
        );
        let allowed = rx.try_recv().unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].password, "saved");
        assert_eq!(allowed[0].url, "https://EXAMPLE.org:443/login");
        active.poll(&ws.vault, &mut ws.plugins.writes);
        let expired = active.pending.as_mut().unwrap();
        expired.deadline = Instant::now();
        let token = expired.token;
        active.answer(token, ReadDecision::Once, &ws.vault, &mut ws.plugins.writes);
        assert!(rx.try_recv().unwrap().is_empty());
    }

    #[test]
    fn draft_is_opt_in_and_not_saved_automatically() {
        let (_dir, mut ws) = sample();
        ws.plugins.start(&MOCK, &ws.vault);
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
        assert_eq!(ws.draft.password, "saved");
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| ws.plugin_controls(ui, MOCK.name));
        assert!(ws.dirty);
        assert_eq!(ws.draft.password, "草稿");
        assert_eq!(
            ws.vault.entry(ws.selected.unwrap()).unwrap().password,
            "saved"
        );
        ws.select(None, &egui::Context::default());
        assert!(!ws.plugins.share);
        assert!(ws.plugins.active.is_some());
        ws.plugins.share = true;
        egui::__run_test_ui(|ui| {
            let id = egui::Id::unique("plugin_draft");
            egui::text_edit::TextEditState::default().store(ui.ctx(), id);
            ws.plugin_controls(ui, MOCK.name);
            assert!(egui::text_edit::TextEditState::load(ui.ctx(), id).is_none());
        });
        assert!(ws.draft.password.is_empty());
        assert!(!ws.plugins.share);
        ws.plugins.stop(&egui::Context::default());
        assert!(ws.plugins.active.is_none());
    }

    #[test]
    fn revoked_tool_drops_cached_data_and_stays_off_if_restart_fails() {
        let (_dir, mut ws) = sample();
        let ctx = Context::default();
        for failure in [false, true] {
            let rx = mock_requests(&mut ws, &["https://example.org"]);
            if failure {
                ws.plugins.active.as_mut().unwrap().descriptor.start = || Err("工具無法重建");
            }
            ws.plugins.share = true;
            ws.details.grant.enabled = true;
            ws.select(Some(ws.filtered_records()[1].0), &ctx);
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
            assert!(!ws.plugins.share && !ws.details.grant.enabled);
            assert_eq!(ws.plugins.active.is_none(), failure);
            assert_eq!(ws.plugins.error.is_some(), failure);
        }
    }

    #[test]
    fn collapsing_shared_panel_drops_plugin_and_clears_editor_history() {
        let (_dir, mut ws) = sample();
        let ctx = egui::Context::default();
        let id = egui::Id::unique("shared");
        egui::text_edit::TextEditState::default().store(&ctx, id);
        let rx = mock_requests(&mut ws, &["https://example.org"]);
        ws.plugins.expanded = true;
        ws.plugins.share = true;
        ws.toggle_manager(&ctx);
        assert!(!ws.plugins.expanded && !ws.plugins.share);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert!(egui::text_edit::TextEditState::load(&ctx, id).is_none());
    }

    #[test]
    fn lock_and_stop_drop_requests_and_local_read_only_uses_isolated_copy() {
        let (dir, mut ws) = sample();
        for lock in [false, true] {
            let rx = mock_requests(&mut ws, &["https://example.org", "https://example.org"]);
            let active = ws.plugins.active.as_mut().unwrap();
            active.poll(&ws.vault, &mut ws.plugins.writes);
            assert!(active.pending.is_some());
            let ctx = egui::Context::default();
            let id = egui::Id::unique("pending");
            egui::text_edit::TextEditState::default().store(&ctx, id);
            if lock {
                let path = ws.vault.path.clone();
                let mut app = App {
                    workspace: Some(ws),
                    ..Default::default()
                };
                app.lock(&ctx);
                assert!(app.workspace.is_none());
                ws = Workspace::new(Vault::open(&path, "demo").unwrap());
            } else {
                ws.plugins.stop(&ctx);
            }
            assert!(egui::text_edit::TextEditState::load(&ctx, id).is_none());
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
            assert!(ws.plugins.active.is_none());
        }
        let path = dir.path().join("foreign.kdbx");
        keepass::Database::new()
            .save(
                &mut File::create(&path).unwrap(),
                keepass::DatabaseKey::new().with_password("demo"),
            )
            .unwrap();
        let permissions = std::fs::metadata(&path).unwrap().permissions();
        let mut read_only = permissions.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&path, read_only).unwrap();
        let mut foreign = Vault::open(&path, "demo").unwrap();
        std::fs::set_permissions(&path, permissions).unwrap();
        assert!(foreign.read_only());
        ws.plugins.start(&MOCK, &foreign);
        assert!(ws.plugins.active.is_some());
        ws.plugins.stop(&Context::default());
        foreign.invalidate();
        ws.plugins.start(&MOCK, &foreign);
        assert!(ws.plugins.active.is_none());
    }

    #[test]
    fn only_an_unambiguous_https_origin_is_valid() {
        assert_eq!(
            request_origin("https://EXAMPLE.org:443/").as_deref(),
            Some("https://example.org")
        );
        for invalid in [
            "",
            "https://example.org/path",
            "https://example.org?x",
            "https://x@example.org",
            "https://example.org\\@evil.test",
            "http://example.org",
            "https:///example.org",
            "https://exam\nple.org",
        ] {
            assert!(request_origin(invalid).is_none());
        }
    }
}
