use crate::{Commit, Login, Record, TEAL, Vault, action, egui, plugins::https_origin};
use keepass::db::{EntryId, GroupId};
use std::{
    sync::mpsc::Sender,
    time::{Duration, Instant},
};

pub trait LoginWriter {
    /// 僅供目前連線搜尋，傳入 None 時撤銷分享。
    fn set_search_index(
        &mut self,
        _entries: Option<Vec<crate::RpcSummary>>,
    ) -> Result<(), &'static str> {
        Err("此外掛不支援 Kee 搜尋。")
    }
    #[cfg(windows)]
    fn bind_pairing(
        &mut self,
        _scope: Option<([u8; 32], i64)>,
        _remember: bool,
    ) -> Result<(), &'static str> {
        Ok(())
    }
    /// 重新配對時清除重連授權。永久配對自行提供撤銷控制項時回傳 true。
    fn pairing_ui(&mut self, _ui: &mut egui::Ui, _reconnect: &mut bool) -> bool {
        false
    }
    fn reset_grants(&mut self) -> bool {
        false
    }
    fn enable(&mut self, enabled: bool);
    fn poll_write(&mut self) -> Option<WriteRequest>;
    fn allow_reconnect(&mut self, _allow: bool) {}
    fn allow_groups(&mut self, _allow: bool) {}
    fn poll_groups(&mut self) -> Option<Sender<Option<RpcGroup>>> {
        None
    }
    fn poll_generator(&mut self) -> Option<GenerateRequest> {
        None
    }
}

#[derive(Clone, PartialEq)]
pub struct RpcSummary {
    pub id: String,
    pub title: String,
    pub origin: String,
}

pub struct RpcGroup {
    pub uuid: String,
    pub title: String,
    pub children: Vec<Self>,
}

pub struct GenerateRequest {
    pub origin: String,
    pub deadline: Instant,
    pub reply: Sender<bool>,
}

struct Generation {
    request: GenerateRequest,
    token: u64,
    allow_after: Instant,
}

/// 新增時 id 為空，更新時為 32 個十六進位字元。取消會直接關閉回覆通道。
pub struct WriteRequest {
    pub group: Option<String>,
    pub login: Login,
    pub deadline: Instant,
    pub reply: Sender<WriteStatus>,
}

pub enum WriteStatus {
    Approved,
    Saved(Login),
}

#[derive(Default)]
pub(crate) struct Writes {
    pub(crate) search: Vec<RpcSummary>,
    search_error: Option<&'static str>,
    enabled: bool,
    groups: bool,
    reconnect: bool,
    generating: Option<Generation>,
    pending: Option<Pending>,
    saving: Option<(String, Sender<WriteStatus>)>,
}

struct Pending {
    token: u64,
    allow_after: Instant,
    request: WriteRequest,
    origin: String,
    target: Target,
}

#[derive(PartialEq)]
enum Target {
    New(GroupId),
    Update(EntryId),
}

impl Target {
    fn check(vault: &Vault, request: &WriteRequest, origin: &str, groups: bool) -> Option<Self> {
        let login = &request.login;
        if vault.read_only()
            || !vault.allows_plugins()
            || login.password.is_empty()
            || https_origin(&login.url).as_deref() != Some(origin)
        {
            return None;
        }
        if login.id.is_empty() {
            if let Some(uuid) = &request.group {
                return groups
                    .then(|| vault.rpc_destination(uuid).map(Self::New))
                    .flatten();
            }
            return Some(Self::New(vault.rpc_root()?));
        }
        if request.group.is_some() {
            return None;
        }
        let id = vault.login_ids(origin).into_iter().find(|id| {
            login
                .id
                .eq_ignore_ascii_case(&id.uuid().simple().to_string())
        })?;
        vault.rpc_simple(id).then_some(Self::Update(id))
    }

    fn save(&self, vault: &mut Vault, login: &Login) -> Result<Commit, &'static str> {
        let (id, group, mut record) = match *self {
            Self::New(group) => {
                let mut record = Record::default();
                record.title.clone_from(&login.title);
                record.url.clone_from(&login.url);
                (None, Some(group), record)
            }
            Self::Update(id) => (Some(id), None, vault.entry(id).ok_or("找不到更新目標。")?),
        };
        use zeroize::Zeroize;
        if !login.username.is_empty() {
            record.username.zeroize();
            record.username.clone_from(&login.username);
        }
        record.password.zeroize();
        record.password.clone_from(&login.password);
        vault.save_details(id, &record, None, group, None)
    }
}

impl Writes {
    pub(crate) fn pause_writes(&mut self) {
        self.enabled = false;
        self.pending = None;
    }

    pub(crate) fn reset_after_disconnect(&mut self, writer: &mut dyn LoginWriter) {
        if writer.reset_grants() {
            self.stop_search(writer);
            self.pause_writes();
            self.groups = false;
            self.generating = None;
            self.saving = None;
        }
    }

    pub(crate) fn stop_search(&mut self, writer: &mut dyn LoginWriter) {
        self.search_error = None;
        if !self.search.is_empty() {
            self.search.clear();
            self.search_error = writer.set_search_index(None).err();
        }
    }

    pub(crate) fn search_controls(
        &mut self,
        ui: &mut egui::Ui,
        writer: &mut dyn LoginWriter,
        vault: &Vault,
    ) {
        ui.separator();
        ui.strong("Kee 搜尋");
        ui.label("連線後可分享可見且已儲存的 HTTPS 項目標題、網站來源和識別碼。不分享網址路徑、帳號或密碼。讀取登入資料仍須逐次核准。");
        let enabled = !self.search.is_empty();
        if enabled {
            ui.label(format!(
                "本次連線已分享 {} 筆。資料變更後請更新清單。",
                self.search.len()
            ));
        }
        let label = if enabled {
            "更新搜尋清單"
        } else {
            "啟用 Kee 搜尋"
        };
        ui.horizontal_wrapped(|ui| {
            if ui.push_id(label, |ui| ui.button(label).clicked()).inner {
                let entries = vault.rpc_index();
                self.search_error = if entries.is_empty() {
                    self.stop_search(writer);
                    Some("目前的查詢範圍內沒有可分享的 HTTPS 項目。")
                } else if let Err(error) = writer.set_search_index(Some(entries.clone())) {
                    self.stop_search(writer);
                    Some(error)
                } else {
                    self.search = entries;
                    None
                };
            }
            if enabled && ui.button("停止分享搜尋清單").clicked() {
                self.stop_search(writer);
            }
        });
        if let Some(error) = self.search_error {
            ui.colored_label(crate::RED, error);
        }
    }

    pub fn controls(&mut self, ui: &mut egui::Ui, writer: &mut dyn LoginWriter, read_only: bool) {
        let persistent = writer.pairing_ui(ui, &mut self.reconnect);
        self.reset_after_disconnect(writer);
        if !persistent {
            ui.checkbox(
                &mut self.reconnect,
                "允許已配對的 Kee 在本次解鎖期間重連（取消會斷線）",
            );
        }
        ui.checkbox(
            &mut self.groups,
            "分享可見群組名稱及識別碼，供 Kee 選擇儲存位置",
        );
        writer.allow_reconnect(self.reconnect);
        writer.allow_groups(self.groups);
        self.write_control(ui, writer, read_only);
    }

    pub(crate) fn write_control(
        &mut self,
        ui: &mut egui::Ui,
        writer: &mut dyn LoginWriter,
        read_only: bool,
    ) {
        if read_only {
            self.enabled = false;
        }
        ui.add_enabled(
            !read_only,
            egui::Checkbox::new(
                &mut self.enabled,
                "允許瀏覽器提出新增或更新登入資料的要求，每次仍須核准",
            ),
        );
        if !self.enabled {
            writer.enable(false);
            self.pending = None;
        }
    }

    pub fn suspend(&mut self, plugin: &mut dyn crate::Plugin) {
        self.pending = None;
        self.generating = None;
        if let Some(writer) = plugin.login_writer() {
            self.stop_search(writer);
            writer.enable(false);
            writer.allow_groups(false);
            writer.poll_groups();
            writer.poll_generator();
            writer.poll_write();
        }
    }

    pub fn finish(&mut self, vault: &Vault, result: &Result<Commit, &'static str>) {
        if !matches!(result, Ok(Commit::Uploading))
            && let Some((origin, reply)) = self.saving.take()
            && let Ok(Commit::Saved(Some(id))) = result
            && let Some(login) = vault.login(*id, &origin)
        {
            let _ = reply.send(WriteStatus::Saved(login));
        }
    }

    fn poll(&mut self, writer: &mut dyn LoginWriter, vault: &Vault, can_write: bool) {
        self.reset_after_disconnect(writer);
        writer.allow_reconnect(self.reconnect);
        writer.allow_groups(self.groups && vault.allows_plugins());
        if let Some(reply) = writer.poll_groups()
            && self.groups
        {
            let _ = reply.send(vault.rpc_groups());
        }
        let enabled = self.enabled && can_write && !vault.read_only() && vault.allows_plugins();
        writer.enable(enabled);
        let now = Instant::now();
        if self
            .generating
            .as_ref()
            .is_some_and(|g| g.request.deadline <= now)
            || !vault.allows_plugins()
        {
            self.generating = None;
        }
        if self.generating.is_none()
            && self.pending.is_none()
            && let Some(mut request) = writer.poll_generator()
            && vault.allows_plugins()
            && request.deadline > now
            && https_origin(&request.origin).as_deref() == Some(&request.origin)
        {
            request.deadline = request.deadline.min(now + Duration::from_secs(30));
            self.generating = Some(Generation {
                request,
                token: rand::random(),
                allow_after: now + Duration::from_millis(500),
            });
        }
        if !enabled
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.request.deadline <= now)
        {
            self.pending = None;
            writer.poll_write();
            return;
        }
        if self.pending.is_none()
            && self.generating.is_none()
            && let Some(mut request) = writer.poll_write()
            && request.deadline > now
            && let Some(origin) = https_origin(&request.login.url)
            && let Some(target) = Target::check(vault, &request, &origin, self.groups)
        {
            request.deadline = request.deadline.min(now + Duration::from_secs(30));
            self.pending = Some(Pending {
                token: rand::random(),
                allow_after: now + Duration::from_millis(500),
                request,
                origin,
                target,
            });
        }
    }

    fn decide(
        &mut self,
        token: u64,
        allow: bool,
        vault: &mut Vault,
    ) -> Option<Result<Commit, &'static str>> {
        let pending = self.pending.take_if(|p| p.token == token)?;
        let request = pending.request;
        if !allow
            || !self.enabled
            || Instant::now() < pending.allow_after
            || Target::check(vault, &request, &pending.origin, self.groups)? != pending.target
            || Instant::now() >= request.deadline
            || request.reply.send(WriteStatus::Approved).is_err()
        {
            return None;
        }
        self.saving = Some((pending.origin, request.reply));
        Some(pending.target.save(vault, &request.login))
    }

    fn generate(&mut self, token: u64, allow: bool) {
        if let Some(g) = self.generating.take_if(|g| g.token == token) {
            let now = Instant::now();
            let _ = g
                .request
                .reply
                .send(allow && now >= g.allow_after && now < g.request.deadline);
        }
    }

    pub fn prompt(
        &mut self,
        ui: &mut egui::Ui,
        writer: &mut dyn LoginWriter,
        name: &str,
        vault: &mut Vault,
        can_write: bool,
    ) -> Option<Option<Result<Commit, &'static str>>> {
        self.poll(writer, vault, can_write);
        if let Some(g) = &self.generating {
            let token = g.token;
            let mut decision = None;
            egui::CentralPanel::default().show(ui, |ui| {
                ui.push_id(token, |ui| {
                    ui.heading(format!("{name} 要求產生密碼"));
                    ui.colored_label(
                        TEAL,
                        egui::RichText::new(&g.request.origin).strong().size(21.),
                    );
                    ui.label("產生隨機密碼並交給瀏覽器，不會自動儲存。");
                    ui.horizontal(|ui| {
                        if ui.add(action("拒絕", 110., false)).clicked() {
                            decision = Some(false);
                        }
                        let ready = Instant::now() >= g.allow_after;
                        if ui
                            .add_enabled(ready, action("允許這次", 130., true))
                            .clicked()
                        {
                            decision = Some(true);
                        }
                    });
                });
            });
            if let Some(allow) = decision {
                self.generate(token, allow);
            }
            return Some(None);
        }
        let pending = self.pending.as_ref()?;
        let token = pending.token;
        let mut decision = None;
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.push_id(token, |ui| {
                    let add = matches!(pending.target, Target::New(_));
                    let operation = if add {
                        "新增登入資料"
                    } else if pending.request.login.username.is_empty() {
                        "只更新密碼"
                    } else {
                        "更新帳號及密碼"
                    };
                    ui.heading(format!("{name} 要求{operation}"));
                    ui.colored_label(
                        TEAL,
                        egui::RichText::new(&pending.origin).strong().size(21.),
                    );
                    if let Target::Update(id) = pending.target {
                        if let Some(existing) = vault.entry(id) {
                            ui.label(format!(
                                "原項目　{}　原帳號　{}",
                                existing.title, existing.username
                            ));
                        }
                        ui.label("沿用原標題、網址及群組。");
                    } else {
                        if let Target::New(group) = pending.target {
                            ui.label(format!("儲存群組　{}", vault.folder_path(group)));
                        }
                        ui.label(format!("新增項目　{}", pending.request.login.title));
                    }
                    if pending.request.login.username.is_empty() {
                        ui.label(if add {
                            "瀏覽器沒有提供帳號，將以空白帳號新增。"
                        } else {
                            "瀏覽器沒有提供帳號，會保留原帳號。"
                        });
                    } else {
                        ui.label(format!("新帳號　{}", pending.request.login.username));
                    }
                    ui.label("核准後會立即儲存，並將這筆登入資料回傳給瀏覽器。");
                    ui.horizontal(|ui| {
                        if ui.add(action("拒絕", 110., false)).clicked() {
                            decision = Some(false);
                        }
                        let delay = pending
                            .allow_after
                            .saturating_duration_since(Instant::now());
                        ui.ctx()
                            .request_repaint_after(delay.max(Duration::from_millis(100)));
                        if ui
                            .add_enabled(delay.is_zero(), action("核准並儲存", 148., true))
                            .clicked()
                        {
                            decision = Some(true);
                        }
                    });
                });
            });
        });
        Some(decision.and_then(|allow| self.decide(token, allow, vault)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{download, finish};
    use keepass::{Database, DatabaseKey};
    use std::sync::mpsc::{Receiver, channel};

    struct Mock(Option<WriteRequest>);
    impl LoginWriter for Mock {
        fn enable(&mut self, _: bool) {}
        fn poll_write(&mut self) -> Option<WriteRequest> {
            self.0.take()
        }
    }

    fn submission(id: &str) -> (Mock, Receiver<WriteStatus>) {
        let (reply, rx) = channel();
        let login = Login {
            id: id.into(),
            title: "新增".into(),
            url: "https://example.org/signin".into(),
            username: "新帳號".into(),
            password: "fake".into(),
        };
        (
            Mock(Some(WriteRequest {
                group: None,
                login,
                deadline: Instant::now() + Duration::from_secs(30),
                reply,
            })),
            rx,
        )
    }

    #[test]
    fn additional_url_lookup_does_not_authorize_updating_the_primary_login() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aliases.kdbx");
        let mut db = Database::new();
        let id = db
            .root_mut()
            .add_entry()
            .edit(|entry| {
                entry.set_unprotected("URL", "https://primary.example");
                entry.set_protected("KPRPC JSON", r#"{"AltURLs":["example.org"]}"#);
            })
            .id();
        db.save(
            &mut std::fs::File::create(&path).unwrap(),
            DatabaseKey::new().with_password("test"),
        )
        .unwrap();
        let vault = Vault::open(&path, "test").unwrap();
        assert!(!vault.read_only());
        let origin = "https://example.org";
        let login = vault.login(id, origin).unwrap();
        let (mut writer, _rx) = submission(&login.id);
        let request = writer.poll_write().unwrap();
        assert!(Target::check(&vault, &request, origin, false).is_none());
    }

    #[test]
    fn approval_commit_and_conflict_on_webdav() {
        let ctx = egui::Context::default();
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let id = db.group_mut(group).unwrap().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_unprotected("Title", "原標題");
        entry.set_unprotected("URL", "https://example.org/home");
        entry.set_unprotected("Notes", "備註");
        entry.set_protected("Code", "其他欄位");
        entry.set_protected("Password", "previous");
        let hidden = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(hidden).unwrap();
        entry.set_unprotected("URL", "https://example.org/home");
        entry.set_unprotected("KPRPC Hide", "1");
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let (mut app, file) = download(&ctx, bytes, Some(1));
        if let Some(crate::Remote::Ready { write, .. }) = &mut app.remote {
            *write = true;
        }
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        let requests = &mut ws.plugins.writes;
        let key = id.uuid().simple().to_string();
        requests.poll(&mut submission(&key).0, &ws.vault, true);
        assert!(requests.pending.is_none());
        requests.enabled = true;
        let (mut targeted, _rx) = submission("");
        targeted.0.as_mut().unwrap().group = Some(group.uuid().simple().to_string());
        requests.poll(&mut targeted, &ws.vault, true);
        assert!(requests.pending.is_none());
        requests.groups = true;
        requests.poll(&mut submission(&key).0, &ws.vault, false);
        assert!(requests.pending.is_none());
        requests.poll(
            &mut submission(&hidden.uuid().simple().to_string()).0,
            &ws.vault,
            true,
        );
        assert!(requests.pending.is_none());
        let (mut cross, _rx) = submission(&key);
        cross.0.as_mut().unwrap().login.url = "https://other.example.org".into();
        requests.poll(&mut cross, &ws.vault, true);
        assert!(requests.pending.is_none());
        let (mut expired, _rx) = submission(&key);
        expired.0.as_mut().unwrap().deadline = Instant::now();
        requests.poll(&mut expired, &ws.vault, true);
        assert!(requests.pending.is_none());
        for (uuid, conflict, blank) in [
            (key.as_str(), false, false),
            (key.as_str(), false, true),
            ("", false, true),
            ("", true, false),
        ] {
            file.lock().unwrap().conflict = conflict;
            let (mut writer, rx) = submission(uuid);
            if uuid.is_empty() {
                writer.0.as_mut().unwrap().group = Some(group.uuid().simple().to_string());
            }
            if blank {
                let login = &mut writer.0.as_mut().unwrap().login;
                login.username.clear();
                login.password = "changed".into();
            }
            let requests = &mut ws.plugins.writes;
            egui::__run_test_ui(|ui| {
                requests.prompt(ui, &mut writer, "測試", &mut ws.vault, true);
            });
            let pending = requests.pending.as_mut().unwrap();
            pending.allow_after = Instant::now();
            let token = pending.token;
            let result = requests.decide(token, true, &mut ws.vault).unwrap();
            assert!(matches!(rx.try_recv(), Ok(WriteStatus::Approved)));
            assert!(rx.try_recv().is_err());
            ws.saved(result, &ctx);
            finish(ws, &ctx);
            if conflict {
                assert!(ws.error.is_some() && rx.try_recv().is_err());
            } else {
                let Ok(WriteStatus::Saved(saved)) = rx.try_recv() else {
                    panic!()
                };
                assert_eq!(
                    saved.username,
                    if uuid.is_empty() && blank {
                        ""
                    } else {
                        "新帳號"
                    }
                );
                assert_eq!(saved.password, if blank { "changed" } else { "fake" });
                if !uuid.is_empty() {
                    assert_eq!(saved.title, "原標題");
                    assert_eq!(saved.url, "https://example.org/home");
                    assert_eq!(saved.id, key);
                } else {
                    assert_eq!(ws.vault.parent_id(ws.selected.unwrap()), Some(group));
                }
            }
        }
        assert_eq!(file.lock().unwrap().version, Some(4));
        assert_eq!(ws.vault.parent_id(id), Some(group));
        assert_eq!(ws.vault.versions(id).len(), 2);
        assert_eq!(ws.vault.entry(id).unwrap().notes, "備註");
        assert!(
            ws.vault
                .entry_fields(id)
                .iter()
                .any(|f| f.name == "Code" && f.value == "其他欄位" && f.protected)
        );
    }

    #[test]
    fn re_pair_clears_grants_before_controls_can_forward_them() {
        #[derive(Default)]
        struct Restart(bool);
        impl LoginWriter for Restart {
            fn pairing_ui(&mut self, _: &mut egui::Ui, reconnect: &mut bool) -> bool {
                *reconnect = false;
                self.0 = true;
                false
            }
            fn reset_grants(&mut self) -> bool {
                std::mem::take(&mut self.0)
            }
            fn allow_groups(&mut self, allow: bool) {
                assert!(!allow);
            }
            fn allow_reconnect(&mut self, allow: bool) {
                assert!(!allow);
            }
            fn enable(&mut self, enabled: bool) {
                assert!(!enabled);
            }
            fn poll_write(&mut self) -> Option<WriteRequest> {
                None
            }
        }
        let (reply, rx) = channel();
        let mut writes = Writes {
            enabled: true,
            groups: true,
            reconnect: true,
            saving: Some(("https://example.org".into(), reply)),
            ..Default::default()
        };
        egui::__run_test_ui(|ui| writes.controls(ui, &mut Restart::default(), false));
        assert!(!writes.enabled && !writes.groups && !writes.reconnect);
        assert!(matches!(
            rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn generator_consent_and_reconnect_clears_grants() {
        struct Reset;
        impl LoginWriter for Reset {
            fn enable(&mut self, _: bool) {}
            fn poll_write(&mut self) -> Option<WriteRequest> {
                None
            }
            fn reset_grants(&mut self) -> bool {
                true
            }
        }
        let mut writes = Writes {
            enabled: true,
            groups: true,
            reconnect: true,
            ..Default::default()
        };
        for (allow, expired) in [(false, false), (true, false), (true, true)] {
            let (reply, rx) = channel();
            let now = Instant::now();
            writes.generating = Some(Generation {
                request: GenerateRequest {
                    origin: "https://example.org".into(),
                    deadline: if expired {
                        now
                    } else {
                        now + Duration::from_secs(3)
                    },
                    reply,
                },
                token: 42,
                allow_after: now,
            });
            writes.generate(41, true);
            assert!(rx.try_recv().is_err());
            writes.generate(42, allow);
            assert_eq!(rx.try_recv().unwrap(), allow && !expired);
        }
        writes.reset_after_disconnect(&mut Reset);
        assert!(writes.reconnect && !writes.enabled && !writes.groups);
    }
}
