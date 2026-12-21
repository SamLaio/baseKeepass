use super::*;
use crate::vault::details::Field;
use crate::vault::properties::Properties;
use keepass::db::GroupId;

#[derive(Default)]
pub(super) struct Details {
    attachment: Option<AttachmentChange>,
    pub properties: PropertyForm,
    folder_action: Option<FolderAction>,
    pub grant: crate::plugin_details::Grant,
    filter: Option<GroupId>,
    creating: bool,
    name: Zeroizing<String>,
    pub pending_group: Option<GroupId>,
    pub destination: Option<GroupId>,
    pub fields: Vec<Field>,
    pub custom_changed: bool,
    reveal: Option<usize>,
    pub recycled: bool,
    deleted_id: Option<EntryId>,
    version: Option<usize>,
    reveal_snapshot: Option<usize>,
    confirm_restore: bool,
}

struct AttachmentChange {
    name: String,
    data: Option<Zeroizing<Vec<u8>>>,
    replace: bool,
}

#[derive(Default)]
pub(super) struct PropertyForm {
    original: Properties,
    tags: String,
    expiry: String,
    override_url: Zeroizing<String>,
    extra_urls: Option<Zeroizing<Vec<String>>>,
    autotype: Option<keepass::db::AutoType>,
    expires: bool,
    changed: bool,
}

impl PropertyForm {
    fn from(original: Properties) -> Self {
        Self {
            tags: original.tags.join("; "),
            expiry: original.expiry.to_string(),
            override_url: Zeroizing::new(original.override_url.clone().unwrap_or_default()),
            extra_urls: original.extra_urls.clone(),
            autotype: original.autotype.clone(),
            expires: original.expires == Some(true),
            original,
            changed: false,
        }
    }

    pub(super) fn values(&self) -> Result<Option<Properties>, &'static str> {
        if !self.changed {
            return Ok(None);
        }
        let mut values = self.original.clone();
        values.extra_urls.clone_from(&self.extra_urls);
        values.autotype.clone_from(&self.autotype);
        if self.override_url.as_str() != self.original.override_url.as_deref().unwrap_or_default() {
            values.override_url =
                (!self.override_url.is_empty()).then(|| self.override_url.to_string());
        }
        if self.tags != self.original.tags.join("; ") {
            let mut seen = std::collections::HashSet::new();
            values.tags = self
                .tags
                .split([',', ';', '；', '，'])
                .map(str::trim)
                .filter(|s| !s.is_empty() && seen.insert(s.to_lowercase()))
                .map(str::to_owned)
                .collect();
        }
        if self.expires != (self.original.expires == Some(true)) {
            values.expires = Some(self.expires);
        }
        if self.expires {
            values.expiry =
                chrono::NaiveDateTime::parse_from_str(&self.expiry, "%Y-%m-%d %H:%M:%S")
                    .map_err(|_| "請以 YYYY-MM-DD HH:MM:SS 輸入有效的 UTC 到期時間。")?;
        }
        Ok((values != self.original).then_some(values))
    }

    fn autotype_ui(&mut self, ui: &mut Ui) {
        if self
            .original
            .autotype
            .as_ref()
            .is_some_and(|a| !crate::auto_type::editable(a))
        {
            ui.label("此項目使用進階設定。已保留原有規則，請用原版 KeePass 編輯。");
            return;
        }
        ui.label("以下是一般文字欄位，請勿填入實際密碼。可用 {USERNAME}、{PASSWORD}、{TAB}、{ENTER} 和 {S:欄名}。");
        let mut auto = self
            .autotype
            .take()
            .unwrap_or_else(|| keepass::db::AutoType {
                enabled: true,
                ..Default::default()
            });
        let mut changed = ui
            .checkbox(&mut auto.enabled, "允許此項目自動輸入")
            .changed();
        ui.label("預設序列（留空沿用群組設定）");
        let mut seq = auto.default_sequence.take().unwrap_or_default();
        changed |= ui
            .add(
                field(&mut seq, "autotype-default", false)
                    .hint_text("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
            )
            .changed();
        auto.default_sequence = (!seq.is_empty()
            || self
                .original
                .autotype
                .as_ref()
                .is_some_and(|a| a.default_sequence.as_deref() == Some("")))
        .then_some(seq);
        ui.label("視窗關聯依順序比對，星號可代表任意文字。序列留空時使用預設序列。");
        let mut remove = None;
        let mut promote = None;
        for (n, assoc) in auto.associations.iter_mut().enumerate() {
            ui.push_id(("autotype", n), |ui| {
                ui.horizontal(|ui| {
                    ui.label(format!("視窗 {}", n + 1));
                    if n > 0 && ui.button("上移").clicked() {
                        promote = Some(n);
                    }
                    if ui.button("移除").clicked() {
                        remove = Some(n);
                    }
                });
                changed |= ui
                    .add(field(&mut assoc.window, "window", false).hint_text("*登入*"))
                    .changed();
                changed |= ui
                    .add(field(&mut assoc.sequence, "sequence", false).hint_text("輸入序列"))
                    .changed();
            });
        }
        if let Some(n) = remove {
            auto.associations.remove(n);
            changed = true;
        } else if let Some(n) = promote {
            auto.associations.swap(n - 1, n);
            changed = true;
        }
        if auto.associations.len() < 128 && ui.button("新增視窗關聯").clicked() {
            auto.associations.push(Default::default());
            changed = true;
        }
        if !crate::auto_type::editable(&auto) {
            ui.colored_label(RED, "請確認視窗名稱和序列，進階指令不支援。");
        }
        self.changed |= changed;
        self.autotype = (changed
            || self.original.autotype.is_some()
            || !auto.enabled
            || auto.default_sequence.is_some()
            || !auto.associations.is_empty())
        .then_some(auto);
    }

    fn expiry_ui(&mut self, ui: &mut Ui) -> bool {
        let mut changed = ui.checkbox(&mut self.expires, "啟用到期時間").changed();
        if self.expires {
            ui.label("到期時間（UTC，YYYY-MM-DD HH:MM:SS）");
            changed |= ui.add(field(&mut self.expiry, "expiry", false)).changed();
        }
        self.changed |= changed;
        changed
    }

    pub(super) fn template_ui(&mut self, ui: &mut Ui, expiry: bool, override_url: bool) -> bool {
        let mut changed = expiry && self.expiry_ui(ui);
        if override_url {
            if self
                .original
                .override_url
                .as_deref()
                .is_none_or(Properties::editable_override)
            {
                ui.label("覆寫網址（僅限 HTTPS，留空清除，不會開啟）");
                changed |= ui
                    .add(field(&mut self.override_url, "override-url", true))
                    .changed();
            } else {
                ui.label("已保留原版的特殊覆寫設定，這裡無法修改。");
            }
        }
        self.changed |= changed;
        changed
    }
}

enum FolderAction {
    Edit {
        id: GroupId,
        name: String,
        parent: Option<GroupId>,
        searching: Option<bool>,
    },
    Delete(GroupId),
    Restore(GroupId, Option<GroupId>),
    Template(Option<GroupId>),
    RpcRoot {
        old: GroupId,
        target: GroupId,
    },
}

impl Details {
    pub(super) fn hide(&mut self) {
        self.grant = Default::default();
        self.reveal = None;
        self.reveal_snapshot = None;
        self.confirm_restore = false;
    }

    pub(super) fn confirming_attachment(&self) -> bool {
        self.attachment.is_some()
    }

    pub(super) fn editing_folder(&self) -> bool {
        self.creating || self.folder_action.is_some()
    }
    pub(super) fn new(vault: &Vault, selected: Option<EntryId>, filter: Option<GroupId>) -> Self {
        Self {
            properties: PropertyForm::from(
                selected
                    .and_then(|id| vault.properties(id))
                    .unwrap_or_default(),
            ),
            destination: selected.and_then(|id| vault.parent_id(id)).or(filter),
            fields: selected
                .map(|id| vault.entry_fields(id))
                .unwrap_or_default(),
            filter,
            ..Default::default()
        }
    }
}

fn folder_row(ui: &mut Ui, active: bool, depth: usize, title: &str) -> Response {
    let indent = Atom::default().atom_size(vec2(depth.min(10) as f32 * 12., 0.));
    let title = text(title, 16., if active { WHITE } else { NAVY });
    ui.add(
        Button::selectable(active, (indent, title, Atom::grow()))
            .gap(0.)
            .min_size(vec2(ui.available_width(), 28.))
            .truncate(),
    )
}

fn choose_folder(ui: &mut Ui, vault: &Vault, destination: &mut Option<GroupId>) -> bool {
    let current = destination.unwrap_or_else(|| vault.root_id());
    ComboBox::from_id_salt("target_folder")
        .width(ui.available_width().min(370.))
        .truncate()
        .selected_text(vault.folder_path(current))
        .show_ui(ui, |ui| {
            for group in vault.folders() {
                if ui
                    .selectable_label(group.id == current, vault.folder_path(group.id))
                    .clicked()
                {
                    *destination = Some(group.id);
                }
            }
        });
    destination.is_some_and(|id| id != current)
}

fn snapshot(ui: &mut Ui, fields: &[Field], reveal: &mut Option<usize>) {
    for (i, field) in fields.iter().enumerate() {
        ui.horizontal_wrapped(|ui| {
            ui.strong(match field.name.as_str() {
                "Title" => "標題",
                "UserName" => "帳號",
                "Password" => "密碼",
                "URL" => "網址",
                "Notes" => "備註",
                other => other,
            });
            if field.protected {
                let mut visible = *reveal == Some(i);
                if ui.checkbox(&mut visible, "顯示").changed() {
                    *reveal = visible.then_some(i);
                }
            }
        });
        let value = if field.protected && *reveal != Some(i) {
            "••••••••"
        } else {
            &field.value
        };
        ui.add(Label::new(value).selectable(!field.protected).wrap());
    }
}

impl Workspace {
    pub(crate) fn group_filter(&self) -> Option<GroupId> {
        self.details.filter
    }

    pub(crate) fn in_recycle_bin(&self) -> bool {
        self.details.recycled
    }

    pub(crate) fn filtered_records(&self) -> Vec<(EntryId, String, String)> {
        if self.in_recycle_bin() {
            return Vec::new();
        }
        let mut records = self.vault.search(&self.query);
        if let Some(group) = self.group_filter() {
            records.retain(|(id, _, _)| self.vault.parent_id(*id) == Some(group));
        }
        records
    }

    pub(super) fn reset_details(&mut self, id: Option<EntryId>) {
        let mut filter = self.details.pending_group.or(self.group_filter());
        if filter.is_some() || self.in_recycle_bin() {
            filter = id.and_then(|id| self.vault.parent_id(id)).or(filter);
        }
        if filter.is_some_and(|group| !self.vault.folders().iter().any(|g| g.id == group)) {
            filter = None;
        }
        self.details = Details::new(&self.vault, id, filter);
    }

    fn choose_group(&mut self, filter: Option<GroupId>, ctx: &Context) {
        if self.dirty || self.vault.uploading() {
            return;
        }
        self.query.clear();
        self.details.recycled = false;
        self.details.filter = filter;
        let first = self.filtered_records().first().map(|e| e.0);
        self.select(first, ctx);
    }

    fn open_bin(&mut self, ctx: &Context) {
        if self.dirty || self.vault.uploading() {
            return;
        }
        self.query.clear();
        // 回收筒的選取狀態獨立保存，外掛只能接觸一般項目的 selected 和 draft。
        self.select(None, ctx);
        self.details = Details {
            recycled: true,
            ..Default::default()
        };
        if let Some((id, _)) = self.vault.recycled().first() {
            self.select_deleted(*id);
        }
    }

    fn select_deleted(&mut self, id: EntryId) {
        self.details.deleted_id = Some(id);
        self.details.destination = self.vault.restore_target(id);
        self.details.reveal_snapshot = None;
        self.details.confirm_restore = false;
        self.error = None;
    }

    fn folder_actions(&mut self, ui: &mut Ui, id: GroupId, menu: bool) {
        let mut action = None;
        let mut manage = |ui: &mut Ui| {
            if ui.small_button("管理群組").clicked()
                && let Some((name, parent, searching)) = self.vault.folder_settings(id)
            {
                action = Some(FolderAction::Edit {
                    id,
                    name,
                    parent,
                    searching,
                });
            }
            if id != self.vault.root_id() && ui.small_button("刪除群組").clicked() {
                action = Some(FolderAction::Delete(id));
            }
        };
        if menu {
            manage(ui);
        } else {
            ui.horizontal_wrapped(manage);
        }
        if id != self.vault.root_id() {
            let active = self.vault.template_group() == Some(id);
            let result = if active {
                Ok(())
            } else {
                self.vault.check_template_group(id)
            };
            let label = if active {
                "解除範本群組"
            } else {
                "設為範本群組"
            };
            if ui
                .add_enabled(result.is_ok(), Button::new(label).small())
                .on_disabled_hover_text(result.err().unwrap_or_default())
                .clicked()
            {
                action = Some(FolderAction::Template((!active).then_some(id)));
            }
        }
        if let Some(action) = action {
            self.plugins.revoke(ui.ctx());
            self.details.folder_action = Some(action);
            if menu {
                ui.close();
            }
        }
    }

    pub(super) fn folder_tree(&mut self, ui: &mut Ui) {
        ui.add_enabled_ui(
            !self.dirty && !self.details.confirming_attachment() && !self.deleting,
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(text("群組", 16., NAVY).strong());
                    if !self.vault.read_only()
                        && !self.in_recycle_bin()
                        && !self.details.editing_folder()
                        && ui.small_button("＋ 新增群組").clicked()
                    {
                        self.plugins.revoke(ui.ctx());
                        self.details.creating = true;
                    }
                });
                if self.details.creating {
                    let parent = self.group_filter().unwrap_or_else(|| self.vault.root_id());
                    ui.add(
                        Label::new(format!("上層  {}", self.vault.folder_path(parent))).truncate(),
                    );
                    ui.add(
                        field(&mut self.details.name, "group_name", false).hint_text("群組名稱"),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("確認建立").clicked() {
                            match self.vault.add_folder(parent, &self.details.name) {
                                Ok((commit, group)) => {
                                    self.details.pending_group = Some(group);
                                    self.query.clear();
                                    self.saved(Ok(commit), ui.ctx());
                                }
                                Err(error) => self.error = Some(error),
                            }
                        }
                        if ui.button("取消").clicked() {
                            self.details.creating = false;
                            self.details.name.zeroize();
                        }
                    });
                }
                if let Some(id) = self.group_filter()
                    && !self.in_recycle_bin()
                    && !self.vault.read_only()
                    && !self.details.editing_folder()
                {
                    self.folder_actions(ui, id, false);
                }
                if self.details.editing_folder() || self.vault.uploading() {
                    ui.disable();
                }
                ui.spacing_mut().button_padding = vec2(6., 3.);
                ui.spacing_mut().item_spacing.y = 2.;
                ScrollArea::vertical()
                    .id_salt("folder_tree")
                    .auto_shrink([false, false])
                    .min_scrolled_height(0.)
                    .max_height((ui.available_height() - 32.).max(0.))
                    .show(ui, |ui| {
                        let all = !self.in_recycle_bin() && self.group_filter().is_none();
                        if folder_row(ui, all, 0, "所有項目").clicked() {
                            self.choose_group(None, ui.ctx());
                        }
                        for folder in self.vault.folders() {
                            let mut title = folder.name;
                            if title.is_empty() {
                                title.push_str("未命名群組");
                            }
                            if self.vault.template_group() == Some(folder.id) {
                                title.insert_str(0, "範本 · ");
                            }
                            let active =
                                !self.in_recycle_bin() && self.group_filter() == Some(folder.id);
                            let row =
                                folder_row(ui, active, folder.depth, &title).on_hover_text(title);
                            if row.clicked() || row.secondary_clicked() {
                                self.choose_group(Some(folder.id), ui.ctx());
                            }
                            if ui.is_enabled() && self.group_filter() == Some(folder.id) {
                                Popup::context_menu(&row)
                                    .id(ui.make_persistent_id(("group-menu", folder.id)))
                                    .show(|ui| {
                                        if !self.vault.read_only() {
                                            if ui.button("新增項目").clicked() {
                                                self.new_entry(ui.ctx());
                                                ui.close();
                                            }
                                            if ui.button("新增子群組").clicked() {
                                                self.details.creating = true;
                                                ui.close();
                                            }
                                            self.folder_actions(ui, folder.id, true);
                                            ui.separator();
                                        }
                                        self.plugin_menu(ui, "group");
                                    });
                            }
                        }
                    });
                if folder_row(ui, self.in_recycle_bin(), 0, "資源回收筒").clicked() {
                    self.open_bin(ui.ctx());
                }
            },
        );
    }

    pub(super) fn recycled_list(&mut self, ui: &mut Ui) {
        let records = self.vault.recycled();
        ui.label(format!("已刪除 {} 筆", records.len()));
        ui.spacing_mut().button_padding = vec2(8., 3.);
        ui.spacing_mut().item_spacing.y = 2.;
        ScrollArea::vertical()
            .id_salt("deleted")
            .auto_shrink([false, false])
            .min_scrolled_height(0.)
            .show(ui, |ui| {
                if !self.vault.read_only() {
                    for (id, name, parent) in self.vault.recycled_folders() {
                        if folder_row(ui, false, 0, &format!("還原群組　{name}")).clicked() {
                            self.details.folder_action =
                                Some(FolderAction::Restore(id, Some(parent)));
                        }
                    }
                }
                for (id, title) in records {
                    let title = if title.is_empty() {
                        "無標題"
                    } else {
                        &title
                    };
                    if folder_row(ui, self.details.deleted_id == Some(id), 0, title).clicked() {
                        self.details.folder_action = None;
                        self.select_deleted(id);
                    }
                }
            });
    }

    pub(crate) fn begin_rpc_root(&mut self, ctx: &Context) {
        if self.unsaved() || self.sync.is_some() || self.rekey.is_some() {
            self.error = Some("請先完成目前的變更，再設定瀏覽器查詢範圍。");
            return;
        }
        let Some(target) = self.group_filter().filter(|_| !self.in_recycle_bin()) else {
            self.error = Some("請先選擇資源回收筒以外的群組。");
            return;
        };
        match self.vault.check_rpc_root(target) {
            Ok(old) => {
                self.plugins.revoke(ctx);
                self.details.folder_action = Some(FolderAction::RpcRoot { old, target });
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }

    fn apply_group_scope(&mut self, ctx: &Context) {
        if self.dirty
            || self.deleting
            || self.vault.uploading()
            || self.sync.is_some()
            || self.rekey.is_some()
        {
            self.error = Some("請先完成目前的變更，再設定群組。");
            return;
        }
        self.plugins = Host::default();
        self.details.grant = Default::default();
        self.visible = false;
        clear_edits(ctx);
        let result = match self.details.folder_action {
            Some(FolderAction::Template(target)) => self.vault.set_template_group(target),
            Some(FolderAction::RpcRoot { old, target }) if self.vault.rpc_root() == Some(old) => {
                self.vault.set_rpc_root(target)
            }
            _ => Err("原有設定已變更，請重新確認。"),
        };
        self.saved(result, ctx);
    }

    pub(super) fn folder_editor(&mut self, ui: &mut Ui) -> bool {
        let Some(action) = self.details.folder_action.as_mut() else {
            return false;
        };
        let mut commit = None;
        let mut selected = None;
        match action {
            FolderAction::Template(target) => {
                ui.heading(if target.is_some() {
                    "指定範本群組"
                } else {
                    "解除範本群組"
                });
                if let Some(old) = self.vault.template_group() {
                    ui.label(format!("原範本群組　{}", self.vault.folder_path(old)));
                    ui.colored_label(
                        RED,
                        "原範本群組和子群組中不再屬於範本的項目，可能重新出現在瀏覽器登入查詢中。",
                    );
                }
                if let Some(id) = *target {
                    ui.label(format!("新範本群組　{}", self.vault.folder_path(id)));
                    ui.label("此群組和所有子群組將從瀏覽器登入查詢中排除。可在 KPEntryTemplates 中選擇符合條件的範本。");
                }
                ui.label("群組與項目會保留。確認後將停用所有外掛，並撤銷連線與分享授權。");
                ui.label(
                    "若另一份副本已指定不同的範本群組，請先在兩端核對並套用相同設定，再同步。",
                );
            }
            FolderAction::RpcRoot { old, target } => {
                ui.heading("設為瀏覽器根群組");
                for (label, id) in [("原查詢範圍", *old), ("新查詢範圍", *target)] {
                    ui.label(format!("{label}　{}", self.vault.folder_path(id)));
                    ui.small(format!("{:X}", id.uuid().simple()));
                }
                ui.colored_label(RED, "瀏覽器將能查詢新群組及其子群組中符合條件的項目，可能包含原本無法查詢的登入資料。");
                ui.label("確認後會停用所有外掛，並撤銷連線與分享授權。再次使用時須重新授權。");
                ui.label("同步前請確認兩份資料庫的瀏覽器查詢範圍設定一致。");
            }
            FolderAction::Edit {
                id,
                name,
                parent,
                searching,
            } => {
                ui.heading("管理群組");
                ui.label("群組名稱");
                ui.add(field(name, "folder_rename", false));
                if parent.is_some() {
                    ui.label("上層群組");
                    choose_folder(ui, &self.vault, parent);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label("允許搜尋");
                    ui.radio_value(searching, None, "繼承上層");
                    ui.radio_value(searching, Some(true), "啟用");
                    ui.radio_value(searching, Some(false), "停用");
                });
                ui.label("移動群組或變更搜尋設定可能影響子項目與瀏覽器外掛的可見範圍。");
                if ui.button("確認儲存群組").clicked() {
                    selected = Some(*id);
                    commit = Some(self.vault.update_folder(*id, name, *parent, *searching));
                }
            }
            FolderAction::Delete(id) => {
                ui.heading("刪除群組");
                ui.label(self.vault.folder_path(*id));
                let prompt = if self.vault.recycles() {
                    "此群組和所有子群組、項目都將移至資源回收筒。"
                } else {
                    "已停用資源回收筒，此群組和所有子群組、項目及歷史將永久刪除。"
                };
                ui.colored_label(RED, prompt);
                if ui.button("確認刪除整個群組").clicked() {
                    commit = Some(self.vault.delete_folder(*id));
                }
            }
            FolderAction::Restore(id, parent) => {
                ui.heading("還原群組");
                ui.label(self.vault.folder_path(*id));
                ui.label("選擇還原目的地。此群組、下層群組和項目將恢復原本的搜尋設定。");
                choose_folder(ui, &self.vault, parent);
                if ui.button("確認還原整個群組").clicked()
                    && let Some(destination) = parent
                {
                    selected = Some(*id);
                    commit = Some(self.vault.restore_folder(*id, *destination));
                }
            }
        }
        if matches!(
            action,
            FolderAction::Template(_) | FolderAction::RpcRoot { .. }
        ) {
            let label = if self.vault.is_remote() {
                "確認變更並寫回 WebDAV"
            } else {
                "確認變更並儲存"
            };
            if ui.button(label).clicked() {
                self.apply_group_scope(ui.ctx());
                return true;
            }
        }
        if let Some(result) = commit {
            self.details.pending_group = selected;
            self.saved(result, ui.ctx());
        } else if ui.button("取消").clicked() {
            self.details.folder_action = None;
            self.error = None;
            clear_edits(ui.ctx());
        }
        true
    }

    pub(super) fn recycled_editor(&mut self, ui: &mut Ui) {
        ui.heading("資源回收筒");
        let Some(id) = self.details.deleted_id else {
            ui.label("回收筒是空的。");
            return;
        };
        if let Ok(values) = self.vault.recycled_fields(id) {
            snapshot(ui, &values, &mut self.details.reveal_snapshot);
        }
        if self.vault.read_only() {
            ui.label("此資料庫為唯讀，無法還原。");
            return;
        }
        ui.separator();
        ui.label("還原到群組");
        if choose_folder(ui, &self.vault, &mut self.details.destination) {
            self.details.confirm_restore = false;
        }
        if self.details.confirm_restore {
            ui.label("還原後，此項目會重新出現在搜尋結果，並依原有規則提供給外掛查詢。");
            ui.horizontal(|ui| {
                if ui.button("確認還原並儲存").clicked()
                    && let Some(group) = self.details.destination
                {
                    let result = self.vault.restore_deleted(id, group);
                    self.saved(result, ui.ctx());
                }
                if ui.button("取消").clicked() {
                    self.details.confirm_restore = false;
                }
            });
        } else if ui.button("還原項目").clicked() {
            self.details.confirm_restore = true;
        }
    }

    pub(super) fn destination_changed(&self) -> bool {
        let original = self
            .selected
            .and_then(|id| self.vault.parent_id(id))
            .unwrap_or_else(|| self.vault.root_id());
        self.details
            .destination
            .is_some_and(|group| group != original)
    }

    pub(super) fn destination_ui(&mut self, ui: &mut Ui, read_only: bool) {
        if read_only {
            ui.label(text(
                format!("群組  {}", self.vault.group_path(self.selected)),
                14.,
                TEAL,
            ));
        } else {
            ui.horizontal(|ui| {
                ui.label("群組");
                self.dirty |= choose_folder(ui, &self.vault, &mut self.details.destination);
            });
        }
    }

    pub(super) fn extra_urls_ui(&mut self, ui: &mut Ui, read_only: bool) {
        let form = &mut self.details.properties;
        let Some(urls) = &mut form.extra_urls else {
            ui.label("額外網址的設定衝突或格式不支援，已保留原始設定。");
            return;
        };
        egui::CollapsingHeader::new(format!("額外網址（{}）", urls.len()))
            .id_salt("extra_urls")
            .show(ui, |ui| {
                ui.label("沒有通訊協定的主機或 IP 預設為 HTTPS。HTTP 網址只供手動搜尋，不會觸發自動填入。");
                let mut remove = None;
                for (index, url) in urls.iter_mut().enumerate() {
                    if read_only {
                        ui.add(Label::new(url.as_str()).wrap());
                        continue;
                    }
                    ui.push_id(index, |ui| {
                        ui.horizontal(|ui| {
                            let width = ui.available_width() - ui.spacing().item_spacing.x - 64.;
                            ui.allocate_ui_with_layout(vec2(width, 0.), Layout::top_down(Align::Min), |ui| {
                                let edit = field(url, "alias", false).hint_text("https://login.example.org");
                                form.changed |= paste_field(ui, edit).changed();
                            });
                            if ui.button("移除").clicked() {
                                remove = Some(index);
                            }
                        });
                    });
                }
                if let Some(index) = remove {
                    urls.remove(index).zeroize();
                    clear_edits(ui.ctx());
                    form.changed = true;
                }
                if !read_only && ui.button("＋ 新增網址").clicked() {
                    urls.push(String::new());
                    form.changed = true;
                }
            });
        self.dirty |= form.changed;
    }

    pub(super) fn extra_fields_ui(&mut self, ui: &mut Ui) {
        let read_only = self.vault.read_only();
        let state = &mut self.details;
        ui.collapsing(format!("自訂欄位（{}）", state.fields.len()), |ui| {
            if read_only {
                snapshot(ui, &state.fields, &mut state.reveal);
                return;
            }
            let mut remove = None;
            for (index, item) in state.fields.iter_mut().enumerate() {
                ui.push_id(index, |ui| {
                    state.custom_changed |= ui
                        .add(field(&mut item.name, "name", false).hint_text("名稱"))
                        .changed();
                    state.custom_changed |= ui
                        .add(
                            TextEdit::multiline(&mut item.value)
                                .password(item.protected)
                                .desired_width(f32::INFINITY)
                                .desired_rows(1)
                                .hint_text("值"),
                        )
                        .changed();
                    ui.horizontal_wrapped(|ui| {
                        if ui.checkbox(&mut item.protected, "保護欄位").changed() {
                            state.reveal = None;
                            state.custom_changed = true;
                        }
                        if item.protected {
                            let mut visible = state.reveal == Some(index);
                            if ui.checkbox(&mut visible, "顯示").changed() {
                                state.reveal = visible.then_some(index);
                            }
                        }
                        if ui.small_button("移除").clicked() {
                            remove = Some(index);
                        }
                    });
                    if state.reveal == Some(index) {
                        ui.add(Label::new(&item.value).selectable(false).wrap());
                    }
                    ui.separator();
                });
            }
            if let Some(index) = remove {
                state.fields.remove(index);
                state.reveal = None;
                state.custom_changed = true;
                clear_edits(ui.ctx());
            }
            if ui.button("＋ 新增欄位").clicked() {
                state.fields.push(Field {
                    name: String::new(),
                    value: String::new(),
                    protected: true,
                });
                state.custom_changed = true;
            }
            self.dirty |= state.custom_changed;
        });
    }

    pub(super) fn properties_ui(&mut self, ui: &mut Ui) {
        let form = &mut self.details.properties;
        let expired = form.expires && form.original.expiry <= EntryTimes::now() && !form.changed;
        if expired {
            ui.colored_label(RED, "此項目已到期。");
        }
        ui.collapsing("標籤與到期時間", |ui| {
            ui.add_enabled_ui(!self.vault.read_only(), |ui| {
                ui.label("標籤（多個標籤請用分號分隔）");
                form.changed |= ui.add(field(&mut form.tags, "tags", false)).changed();
                form.expiry_ui(ui);
            });
        });
        ui.collapsing("自動輸入與視窗關聯", |ui| {
            ui.add_enabled_ui(!self.vault.read_only(), |ui| form.autotype_ui(ui));
        });
        self.dirty |= form.changed;
    }

    pub(super) fn attachments_ui(&mut self, ui: &mut Ui) -> bool {
        let Some(id) = self.selected else {
            return false;
        };
        let files = self.vault.attachments(id);
        if files.is_empty() && self.vault.read_only() {
            return false;
        }
        let mut committed = false;
        ui.collapsing(format!("附件（{}）", files.len()), |ui| {
            let editable = !self.vault.read_only() && !self.dirty && !self.deleting;
            let mut import = None;
            if !self.vault.read_only() {
                if ui
                    .add_enabled(editable, Button::new("＋ 新增附件（上限 16 MiB）"))
                    .clicked()
                {
                    import = Some(None);
                }
                if !editable {
                    ui.label("請先儲存或取消目前的變更，再修改附件。");
                }
            }
            if !files.is_empty() {
                ui.label("另存的附件未加密。請選擇可信位置，確認檔案來源後再自行開啟。");
            }
            for (name, size) in files {
                ui.push_id(&name, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("{name}（{size} 位元組）"));
                        if ui.button("另存新檔").clicked()
                            && let Some(path) =
                                rfd::FileDialog::new().set_file_name("附件.bin").save_file()
                        {
                            match self.vault.export_attachment(id, &name, &path) {
                                Ok(()) => {
                                    self.error = None;
                                    self.notice = Some("已另存附件。");
                                }
                                Err(message) => self.error = Some(message),
                            }
                        }
                        if editable {
                            if ui.button("取代").clicked() {
                                import = Some(Some(name.clone()));
                            }
                            if ui.button("刪除附件").clicked() {
                                self.details.attachment = Some(AttachmentChange {
                                    name: name.clone(),
                                    data: None,
                                    replace: true,
                                });
                            }
                        }
                    })
                });
            }
            if let Some(replacing) = import
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("選擇要加入的附件")
                    .pick_file()
            {
                self.details.attachment = None;
                match crate::vault::files::import_bytes(&path) {
                    Ok(bytes) => {
                        let replace = replacing.is_some();
                        let name = replacing.unwrap_or_else(|| {
                            path.file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into_owned()
                        });
                        self.details.attachment = Some(AttachmentChange {
                            name,
                            data: Some(bytes),
                            replace,
                        });
                        self.error = None;
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            if editable && let Some(change) = self.details.attachment.as_ref() {
                let verb = if change.data.is_none() {
                    "刪除"
                } else if change.replace {
                    "取代"
                } else {
                    "新增"
                };
                ui.colored_label(
                    RED,
                    format!(
                        "將{verb}附件「{}」並立即儲存。舊版依資料庫歷史上限保留。",
                        change.name
                    ),
                );
                if let Some(data) = &change.data {
                    ui.label(format!("新附件大小 {} 位元組", data.len()));
                }
                if ui
                    .button(if self.vault.is_remote() {
                        "確認寫回 WebDAV"
                    } else {
                        "確認儲存附件變更"
                    })
                    .clicked()
                {
                    let result = if let Some(data) = &change.data {
                        self.vault
                            .put_attachment(id, &change.name, data, change.replace)
                    } else {
                        self.vault.delete_attachment(id, &change.name)
                    };
                    self.saved(result, ui.ctx());
                    committed = true;
                } else if ui.button("取消附件變更").clicked() {
                    self.details.attachment = None;
                }
            }
        });
        committed
    }

    pub(super) fn history_ui(&mut self, ui: &mut Ui) -> bool {
        let Some(id) = self.selected else {
            return false;
        };
        let versions = self.vault.versions(id);
        if versions.is_empty() {
            return false;
        }
        let mut restored = false;
        ui.collapsing(format!("歷史版本（{}）", versions.len()), |ui| {
            for (index, label) in versions {
                if ui
                    .selectable_label(
                        self.details.version == Some(index),
                        format!("第 {} 版　{label}", index + 1),
                    )
                    .clicked()
                {
                    self.details.version = Some(index);
                    self.details.confirm_restore = false;
                    self.details.reveal_snapshot = None;
                }
            }
            let Some(index) = self.details.version else {
                return;
            };
            if let Ok(values) = self.vault.version_fields(id, index) {
                snapshot(ui, &values, &mut self.details.reveal_snapshot);
            }
            for (name,size) in self.vault.version_files(id,index) {
                ui.label(format!("歷史附件　{name}（{size} 位元組）"));
            }
            if self.vault.read_only() || self.dirty || self.deleting {
                return;
            }
            if self.details.confirm_restore {
                ui.label("將依歷史保留設定備份目前內容，再以此版本的欄位、標籤、到期設定及附件取代目前內容並儲存。");
                ui.horizontal(|ui| {
                    if ui.button("確認還原並儲存").clicked() {
                        let result = self.vault.restore_version(id, index);
                        self.saved(result, ui.ctx());
                        restored = true;
                    }
                    if ui.button("取消").clicked() {
                        self.details.confirm_restore = false;
                    }
                });
            } else if ui.button("還原此版本").clicked() {
                self.details.confirm_restore = true;
            }
        });
        restored
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{download, finish};
    use keepass::{Database, DatabaseKey};

    #[test]
    fn folder_rows_fill_the_sidebar_without_growing_for_long_names() {
        egui::__run_test_ui(|ui| {
            ui.set_width(256.);
            let left = ui.next_widget_position().x;
            for (depth, title) in [
                (0, "所有項目"),
                (1, "短"),
                (12, "長名稱".repeat(100).as_str()),
            ] {
                let row = folder_row(ui, false, depth, title);
                assert_eq!(row.rect.left(), left);
                assert_eq!(row.rect.width(), 256.);
                assert_eq!(row.rect.height(), 28.);
            }
        });
    }

    #[test]
    fn aliases_click_add_paste_remove() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.kdbx");
        let ctx = Context::default();
        ctx.global_style_mut(|s| s.animation_time = 0.);
        let mut ws = Workspace::new(Vault::create(&path, "test", "test").unwrap());
        let mut frame = |events| {
            let mut output = ctx.run_ui(
                RawInput {
                    events,
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(420., 400.))),
                    ..Default::default()
                },
                |ui| ws.extra_urls_ui(ui, false),
            );
            output.textures_delta.clear();
            output
                .shapes
                .into_iter()
                .filter_map(|s| match s.shape {
                    Shape::Text(t) => Some((
                        t.galley.text().to_owned(),
                        t.visual_bounding_rect().center(),
                    )),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        for label in ["額外網址（0）", "＋ 新增網址", "貼上", "移除"] {
            let labels = frame(vec![]);
            if label == "移除" {
                assert!(labels.iter().any(|(s, _)| s == "nav.example"));
            }
            let pos = labels.iter().find(|(s, _)| s == label).unwrap().1;
            assert!(pos.x < 420.);
            let button = |pressed| Event::PointerButton {
                pos,
                pressed,
                button: PointerButton::Primary,
                modifiers: Modifiers::NONE,
            };
            frame(vec![Event::PointerMoved(pos), button(true)]);
            frame(vec![button(false)]);
            if label == "貼上" {
                frame(vec![Event::Paste("nav.example".into())]);
            }
        }
        assert!(ws.dirty && ws.details.properties.extra_urls.unwrap().is_empty());
    }

    #[test]
    fn aliases_draft_cancel_save_edit_remove_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aliases.kdbx");
        let ctx = Context::default();
        let mut ws = Workspace::new(Vault::create(&path, "test", "test").unwrap());
        let edit = |ws: &mut Workspace, urls: &[&str]| {
            let form = &mut ws.details.properties;
            **form.extra_urls.as_mut().unwrap() = urls.iter().map(|s| (*s).to_owned()).collect();
            form.changed = true;
            ws.dirty = true;
        };
        ws.draft.title = "Demo".into();
        ws.draft.url = "https://primary.example".into();
        let original = ["nav.example", "http://demo.example:5001", "192.0.2.1"];
        edit(&mut ws, &original);
        ws.save(&ctx);
        let id = ws.selected.unwrap();
        let mut ws = Workspace::new(Vault::open(&path, "test").unwrap());
        assert_eq!(
            ws.details.properties.extra_urls.as_deref().unwrap(),
            &original
        );
        let raw = &ws.details.fields[0];
        assert!(raw.protected && raw.name == "KPRPC JSON" && raw.value.contains("altURLs"));
        let before = std::fs::read(&path).unwrap();
        for bad in ["https://user:pass@foo.example", "", "cmd://bad"] {
            edit(&mut ws, &[bad]);
            ws.save(&ctx);
            assert!(ws.error.is_some() && ws.dirty);
        }
        edit(&mut ws, &["other.example"]);
        assert!(ws.vault.search("other.example").is_empty());
        ws.details.fields[0].value = "{}".into();
        ws.details.custom_changed = true;
        ws.save(&ctx);
        assert!(ws.error.is_some() && std::fs::read(&path).unwrap() == before);
        ws.select(Some(id), &ctx);
        assert_eq!(
            ws.details.properties.extra_urls.as_deref().unwrap(),
            &original
        );
        edit(&mut ws, &["other.example"]);
        ws.details.fields.push(Field {
            name: "應用".into(),
            value: "範例".into(),
            protected: false,
        });
        ws.details.custom_changed = true;
        ws.save(&ctx);
        assert_eq!(ws.vault.login_ids("https://other.example"), [id]);
        assert!(ws.vault.login_ids("https://nav.example").is_empty());
        assert_eq!(ws.draft.url, "https://primary.example");
        edit(&mut ws, &[]);
        ws.save(&ctx);
        let mut reopened = Vault::open(&path, "test").unwrap();
        assert!(reopened.login_ids("https://other.example").is_empty());
        assert_eq!(reopened.versions(id).len(), 2);
        reopened.restore_version(id, 0).unwrap();
        assert_eq!(reopened.login_ids("https://nav.example"), [id]);
    }

    #[test]
    fn aliases_webdav_preserves_v2_custom_data_and_read_only_state() {
        use keepass::db::CustomDataValue;
        let ctx = Context::default();
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let json = r#"{"version":2,"altUrls":["old.example"],"matcherConfigs":[{"matcherType":"Url"}],"fields":[]}"#;
        let config = |s: &str| Some(CustomDataValue::String(s.to_owned()));
        {
            let mut entry = db.entry_mut(id).unwrap();
            entry.set_unprotected("Title", "Demo");
            entry
                .custom_data
                .entry("KPRPC JSON".into())
                .or_default()
                .value = config(json);
        }
        let key = || DatabaseKey::new().with_password("test");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let edit = |ws: &mut Workspace| {
            let form = &mut ws.details.properties;
            form.extra_urls.as_mut().unwrap()[0] = "new.example".into();
            form.changed = true;
            ws.dirty = true;
            ws.save(&ctx);
        };
        let mut ro = Workspace::new(Vault::open_remote(&bytes, "test", &mut None).unwrap());
        edit(&mut ro);
        assert!(ro.error.is_some() && ro.vault.search("new.example").is_empty());
        let (mut app, file) = download(&ctx, bytes, Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        edit(ws);
        assert_eq!(ws.vault.search("old.example").len(), 1);
        finish(ws, &ctx);
        let saved = Database::parse(&file.lock().unwrap().bytes, key()).unwrap();
        let entry = saved.entry(id).unwrap();
        assert_eq!(
            entry.custom_data["KPRPC JSON"].value,
            config(&json.replace("old.example", "new.example"))
        );
        assert!(entry.get("KPRPC JSON").is_none());
        assert_eq!(ws.vault.login_ids("https://new.example"), [id]);
    }

    fn auto_fixture() -> keepass::db::AutoType {
        keepass::db::AutoType {
            enabled: true,
            default_sequence: Some("{PASSWORD}".into()),
            associations: vec![keepass::db::AutoTypeAssociation {
                window: "*Demo*".into(),
                sequence: "{USERNAME}{TAB}{PASSWORD}".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn autotype_edit_save_reopen_cancel_history_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("autotype.kdbx");
        let ctx = Context::default();
        let mut ws = Workspace::new(Vault::create(&path, "test", "test").unwrap());
        ws.draft.title = "Demo".into();
        ws.details.properties.autotype = Some(auto_fixture());
        ws.details.properties.changed = true;
        ws.dirty = true;
        ws.save(&ctx);
        let id = ws.selected.unwrap();
        let mut ws = Workspace::new(Vault::open(&path, "test").unwrap());
        assert_eq!(ws.details.properties.autotype, Some(auto_fixture()));
        ws.details.properties.autotype.as_mut().unwrap().enabled = false;
        ws.details.properties.changed = true;
        ws.dirty = true;
        ws.select(Some(id), &ctx);
        assert_eq!(ws.details.properties.autotype, Some(auto_fixture()));
        let before = std::fs::read(&path).unwrap();
        let mut changed = auto_fixture();
        changed.enabled = false;
        changed.associations[0].sequence = "{CMD:bad}".into();
        ws.details.properties.autotype = Some(changed.clone());
        ws.details.properties.changed = true;
        ws.dirty = true;
        ws.save(&ctx);
        assert!(ws.error.is_some() && ws.dirty && std::fs::read(&path).unwrap() == before);
        changed.associations[0].sequence.clear();
        changed.associations[0].window = "Other*".into();
        changed.default_sequence = None;
        ws.details.properties.autotype = Some(changed.clone());
        ws.save(&ctx);
        let mut v = Vault::open(&path, "test").unwrap();
        assert_eq!(v.properties(id).unwrap().autotype, Some(changed));
        assert_eq!(v.versions(id).len(), 1);
        v.restore_version(id, 0).unwrap();
        assert_eq!(
            Vault::open(&path, "test")
                .unwrap()
                .properties(id)
                .unwrap()
                .autotype,
            Some(auto_fixture())
        );
    }

    #[test]
    fn autotype_preserves_advanced_settings_and_respects_webdav_writes() {
        let ctx = Context::default();
        let mut db = Database::new();
        let mut special = auto_fixture();
        special.default_sequence = Some("{TOTP}".into());
        let first = db.root_mut().add_entry().id();
        let second = db.root_mut().add_entry().id();
        db.entry_mut(first)
            .unwrap()
            .set_unprotected("Title", "Legacy");
        db.entry_mut(first).unwrap().autotype = Some(special.clone());
        db.entry_mut(second)
            .unwrap()
            .set_unprotected("Title", "New");
        let key = || DatabaseKey::new().with_password("test");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let mut ro = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        let mut props = ro.properties(second).unwrap();
        props.autotype = Some(auto_fixture());
        assert!(
            ro.save_edit(
                Some(second),
                &ro.entry(second).unwrap(),
                None,
                None,
                None,
                Some(&props)
            )
            .is_err()
        );
        let (mut app, file) = download(&ctx, bytes, Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        ws.select(Some(first), &ctx);
        egui::__run_test_ui(|ui| ws.details.properties.autotype_ui(ui));
        assert!(!ws.details.properties.changed);
        ws.details.properties.changed = true;
        ws.details.properties.tags = "KeePass".into();
        ws.dirty = true;
        ws.save(&ctx);
        finish(ws, &ctx);
        ws.select(Some(second), &ctx);
        ws.details.properties.autotype = Some(auto_fixture());
        ws.details.properties.changed = true;
        ws.dirty = true;
        ws.save(&ctx);
        finish(ws, &ctx);
        let refreshed = Database::parse(&file.lock().unwrap().bytes, key()).unwrap();
        assert_eq!(refreshed.entry(first).unwrap().autotype, Some(special));
        assert_eq!(refreshed.entry(first).unwrap().tags, ["KeePass"]);
        assert_eq!(
            refreshed.entry(second).unwrap().autotype,
            Some(auto_fixture())
        );
    }

    #[test]
    fn rpc_root_requires_confirmation_revokes_grants_and_limits_reopened_logins() {
        let ctx = Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scope.kdbx");
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let inside = db.group_mut(group).unwrap().add_entry().id();
        let outside = db.root_mut().add_entry().id();
        let origin = "https://example.org";
        for id in [inside, outside] {
            db.entry_mut(id).unwrap().set_unprotected("URL", origin);
        }
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        fs::write(&path, &bytes).unwrap();
        let mut ws = Workspace::new(Vault::open(&path, "test").unwrap());
        ws.choose_group(Some(group), &ctx);
        ws.dirty = true;
        ws.begin_rpc_root(&ctx);
        assert!(ws.error.is_some() && !ws.details.editing_folder());
        ws.dirty = false;
        ws.begin_rpc_root(&ctx);
        egui::__run_test_ui(|ui| assert!(ws.folder_editor(ui)));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(ws.vault.login_ids(origin).len(), 2);
        ws.plugins.expanded = true;
        ws.plugins.share = true;
        ws.details.grant.enabled = true;
        ws.apply_group_scope(&ctx);
        assert_eq!(ws.error, None);
        assert!(!ws.plugins.expanded && !ws.plugins.share && !ws.details.grant.enabled);
        let vault = Vault::open(&path, "test").unwrap();
        assert_eq!(vault.rpc_root(), Some(group));
        assert_eq!(vault.login_ids(origin), [inside]);
        assert!(vault.login(outside, origin).is_none());
    }

    #[test]
    fn webdav_template_group_revokes_grants_and_commits_only_after_verified_write() {
        let ctx = Context::default();
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let key = || DatabaseKey::new().with_password("test");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let (mut app, file) = download(&ctx, bytes.clone(), Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        ws.choose_group(Some(group), &ctx);
        for (target, conflict) in [(Some(group), true), (Some(group), false), (None, false)] {
            file.lock().unwrap().conflict = conflict;
            let old = ws.vault.template_group();
            ws.details.folder_action = Some(FolderAction::Template(target));
            egui::__run_test_ui(|ui| assert!(ws.folder_editor(ui)));
            assert!(!ws.vault.uploading());
            ws.plugins.expanded = true;
            ws.plugins.share = true;
            ws.details.grant.enabled = true;
            ws.apply_group_scope(&ctx);
            assert!(!ws.plugins.expanded && !ws.plugins.share && !ws.details.grant.enabled);
            assert!(ws.vault.uploading());
            assert_eq!(ws.vault.template_group(), old);
            finish(ws, &ctx);
            let server = file.lock().unwrap();
            if conflict {
                assert!(ws.error.is_some());
                assert_eq!(ws.vault.template_group(), old);
                assert_eq!(server.bytes, bytes);
            } else {
                assert!(ws.error.is_none());
                assert_eq!(ws.vault.template_group(), target);
                let reopened = Database::parse(&server.bytes, key()).unwrap();
                assert_eq!(
                    reopened.meta.entry_templates_group,
                    Some(target.map(|g| g.uuid()).unwrap_or_default())
                );
            }
        }
    }

    #[test]
    fn webdav_conflicting_file_change_requires_a_successful_retry() {
        let ctx = Context::default();
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        db.entry_mut(id).unwrap().set_unprotected("Title", "demo");
        let key = || DatabaseKey::new().with_password("test");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let (mut app, file) = download(&ctx, bytes.clone(), Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        ws.begin_rekey(&ctx);
        assert!(ws.rekey.is_none());
        for conflict in [true, false] {
            file.lock().unwrap().conflict = conflict;
            let commit = ws.vault.put_attachment(id, "sample", b"abc", false);
            ws.saved(commit, &ctx);
            assert!(ws.vault.attachments(id).is_empty());
            finish(ws, &ctx);
            if conflict {
                assert!(ws.error.is_some() && ws.vault.attachments(id).is_empty());
                assert_eq!(file.lock().unwrap().bytes, bytes);
            }
        }
        let server = file.lock().unwrap();
        assert_eq!(server.version, Some(2));
        let reopened = Database::parse(&server.bytes, key()).unwrap();
        assert_eq!(
            reopened
                .entry(id)
                .unwrap()
                .attachment_by_name("sample")
                .unwrap()
                .data
                .get(),
            b"abc"
        );
    }

    #[test]
    fn webdav_folder_creation_edit_move_and_restore_go_through_commit() {
        let ctx = Context::default();
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let key = || DatabaseKey::new().with_password("test");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let (mut app, file) = download(&ctx, bytes, Some(1));
        let Some(Remote::Ready { write, .. }) = &mut app.remote else {
            panic!()
        };
        *write = true;
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        assert!(!ws.vault.read_only());
        let (commit, nested) = ws.vault.add_folder(group, "細項").unwrap();
        ws.details.pending_group = Some(nested);
        ws.saved(Ok(commit), &ctx);
        assert!(!ws.vault.folders().iter().any(|g| g.id == nested));
        finish(ws, &ctx);
        assert_eq!(ws.group_filter(), Some(nested));
        ws.draft.title = "測試".into();
        ws.draft.password = "fixture".into();
        ws.details.fields.push(Field {
            name: "附加".into(),
            value: "mock".into(),
            protected: true,
        });
        ws.details.custom_changed = true;
        ws.dirty = true;
        ws.save(&ctx);
        finish(ws, &ctx);
        let id = ws.selected.unwrap();
        assert_eq!(ws.vault.parent_id(id), Some(nested));
        assert!(ws.details.reveal.is_none() && ws.details.fields[0].protected);
        ws.details.destination = Some(group);
        ws.dirty = true;
        ws.choose_group(None, &ctx);
        assert_eq!(ws.group_filter(), Some(nested));
        ws.save(&ctx);
        finish(ws, &ctx);
        assert_eq!(ws.group_filter(), Some(group));
        ws.choose_group(Some(nested), &ctx);
        assert!(ws.filtered_records().is_empty());
        ws.choose_group(Some(group), &ctx);
        assert_eq!(ws.filtered_records().len(), 1);
        egui::__run_test_ui(|ui| {
            ws.folder_tree(ui);
            ws.editor(ui);
        });
        let result = ws.vault.delete(id);
        ws.saved(result, &ctx);
        finish(ws, &ctx);
        ws.open_bin(&ctx);
        assert!(ws.selected.is_none() && ws.filtered_records().is_empty());
        assert!(ws.draft == Record::default() && ws.details.fields.is_empty());
        assert_eq!(ws.details.deleted_id, Some(id));
        egui::__run_test_ui(|ui| {
            ws.recycled_list(ui);
            ws.editor(ui);
        });
        let result = ws
            .vault
            .restore_deleted(id, ws.details.destination.unwrap());
        ws.saved(result, &ctx);
        finish(ws, &ctx);
        assert!(!ws.in_recycle_bin());
        let updated = file.lock().unwrap();
        assert_eq!(updated.version, Some(6));
        let reopened = Database::parse(&updated.bytes, key()).unwrap();
        let entry = reopened.entry(id).unwrap();
        assert_eq!(entry.parent().id(), group);
        assert!(entry.get("附加") == Some("mock") && entry.fields["附加"].is_protected());
    }
}
