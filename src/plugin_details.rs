use super::*;
use crate::details_ui::Details;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetailKind {
    Template,
    FieldsAndAttachments,
}

/// 僅含使用者指定範本的結構定義，沒有範本本身的密碼或一般欄位。
pub struct TemplateDefinition {
    pub uuid: String,
    pub fields: Vec<CustomField>,
}

pub struct EntryDetails<'a> {
    pub fields: &'a mut Vec<CustomField>,
    pub read_only: bool,
    pub template: Option<&'a TemplateDefinition>,
    pub attachments: &'a [(String, usize)],
    /// 外掛只能指定附件編號。主程式仍須請使用者確認另存位置。
    pub export: Option<usize>,
}

#[derive(Default)]
pub(super) struct Grant {
    pub enabled: bool,
    template: Option<EntryId>,
    export: Option<usize>,
    message: Option<&'static str>,
}

impl Details {
    pub(super) fn offer_details(
        &mut self,
        ui: &mut Ui,
        vault: &Vault,
        id: Option<EntryId>,
        draft: &mut Record,
        plugin: &mut dyn Plugin,
        kind: DetailKind,
    ) -> bool {
        if self.recycled
            || !vault.allows_plugins()
            || !ui.input(|i| i.focused)
            || id.is_some_and(|id| !vault.eligible_detail(id, false))
            || (id.is_none() && (kind != DetailKind::Template || vault.read_only()))
        {
            self.grant = Grant::default();
            return false;
        }
        let label = match kind {
            DetailKind::Template => "另行分享自訂欄位（含保護值），可指定一份範本",
            DetailKind::FieldsAndAttachments => "另行分享自訂欄位（含保護值）、附件名稱和大小",
        };
        ui.checkbox(&mut self.grant.enabled, label);
        if !self.grant.enabled {
            self.grant = Grant::default();
            return false;
        }
        let mut files = Vec::new();
        let mut definition = None;
        match kind {
            DetailKind::Template => {
                let choices = vault.templates();
                let current = self.fields.iter().find(|f| f.name == "_etm_template_uuid");
                let selected = choices
                    .iter()
                    .find(|(candidate, _)| Some(*candidate) == self.grant.template);
                ComboBox::from_id_salt("share_template")
                    .selected_text(selected.map_or("選擇要分享的範本定義", |(_, name)| name))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.grant.template, None, "不分享範本");
                        for (candidate, name) in choices {
                            if Some(candidate) == id {
                                continue;
                            }
                            let uuid = candidate.uuid().simple().to_string();
                            let linked =
                                current.is_some_and(|f| f.value.eq_ignore_ascii_case(&uuid));
                            let suffix = if linked { "（目前連結）" } else { "" };
                            ui.selectable_value(
                                &mut self.grant.template,
                                Some(candidate),
                                format!("{name} · {}{suffix}", &uuid[..8]),
                            );
                        }
                    });
                if let Some(candidate) = self.grant.template.filter(|&value| Some(value) != id) {
                    definition = vault.template_definition(candidate);
                    if definition.is_none() {
                        self.grant.template = None;
                        ui.label("範本無法讀取，或結構定義含受保護的資料。");
                    }
                }
            }
            DetailKind::FieldsAndAttachments => {
                if let Some(id) = id {
                    files = vault.attachments(id);
                }
            }
        }
        // 所有修改先寫入隔離副本，唯讀模式不採用任何修改。
        let mut fields = self.fields.clone();
        let mut record = draft.clone();
        let mut data = EntryDetails {
            fields: &mut fields,
            read_only: vault.read_only(),
            template: definition.as_ref(),
            attachments: &files,
            export: None,
        };
        plugin.details_ui(ui, &mut record, &mut data);
        if let Some(index) = data.export {
            self.grant.export = Some(index);
            self.grant.message = None;
        }
        if let Some((name, _)) = self.grant.export.and_then(|i| files.get(i))
            && let Some(id) = id
        {
            ui.label(format!(
                "附件「{name}」將以未加密檔案另存。請選擇可信位置。"
            ));
            ui.horizontal(|ui| {
                if ui.button("選擇另存位置").clicked() {
                    if let Some(path) = rfd::FileDialog::new().set_file_name("附件.bin").save_file()
                    {
                        self.grant.message = Some(match vault.export_attachment(id, name, &path) {
                            Ok(()) => "已另存附件。",
                            Err(message) => message,
                        });
                    }
                    self.grant.export = None;
                }
                if ui.button("取消").clicked() {
                    self.grant.export = None;
                }
            });
        }
        if let Some(message) = self.grant.message {
            ui.label(message);
        }
        if vault.read_only() {
            return false;
        }
        let mut changed = self.fields != fields || *draft != record;
        // 到期與覆寫設定由主程式繪製，不把原設定交給外掛。
        if kind == DetailKind::Template
            && let Some(parent) = definition.as_ref()
            && fields.iter().any(|f| {
                f.name == "_etm_template_uuid" && f.value.eq_ignore_ascii_case(&parent.uuid)
            })
        {
            let defined = |key: &str| parent.fields.iter().any(|f| f.name == key);
            changed |= self.properties.template_ui(
                ui,
                defined("_etm_title_@exp_date"),
                defined("_etm_title_@override"),
            );
        }
        if self.fields != fields {
            self.fields = fields;
            self.custom_changed = true;
        }
        if *draft != record {
            *draft = record;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::{Database, DatabaseKey, db::fields::*};
    use std::cell::Cell;

    struct Inspect(Cell<usize>);
    impl Plugin for Inspect {
        fn status(&self) -> &str {
            "測試"
        }
        fn details_ui(&mut self, _: &mut Ui, draft: &mut Record, details: &mut EntryDetails<'_>) {
            self.0.set(self.0.get() + 1);
            let template = details.template.unwrap();
            assert_eq!(template.fields.len(), 2);
            assert!(template.fields.iter().all(|f| f.name.starts_with("_etm_")));
            assert!(details.attachments.is_empty());
            assert!(
                details
                    .fields
                    .iter()
                    .any(|f| f.name == "代碼" && f.protected)
            );
            draft.title = "更新".into();
            if !details
                .fields
                .iter()
                .any(|f| f.name == "_etm_template_uuid")
            {
                details.fields.push(CustomField {
                    name: "_etm_template_uuid".into(),
                    value: template.uuid.clone(),
                    protected: false,
                });
            }
        }
    }

    #[test]
    fn explicit_grant_limits_scope_and_read_only_discards_changes() {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let mut source = root.add_group();
        let group = source.id();
        let mut template = source.add_entry();
        let parent = template.id();
        template.set_unprotected(TITLE, "範本");
        template.set_protected(PASSWORD, "template-only");
        template.set_protected("不應分享", "template-only");
        template.set_unprotected("_etm_template", "1");
        template.set_unprotected("_etm_type_代碼", "Protected Inline");
        template.set_unprotected("_etm_title_代碼", "代碼");
        let mut hidden = source.add_entry();
        hidden.set_unprotected("_etm_template", "1");
        hidden.set_protected("KPRPC JSON", r#"{"Hide":true}"#);
        let hidden_id = hidden.id();
        let mut expired = source.add_entry();
        expired.set_unprotected("_etm_template", "1");
        expired.times.expires = Some(true);
        expired.times.expiry = EntryTimes::epoch();
        let expired_id = expired.id();
        let mut outside = root.add_entry();
        outside.set_unprotected("_etm_template", "1");
        let mut target = root.add_entry();
        target.set_unprotected(TITLE, "原始");
        target.set_protected("代碼", "fixture");
        let id = target.id();
        db.meta.entry_templates_group = Some(group.uuid());
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.kdbx");
        fs::write(&path, &bytes).unwrap();
        for read_only in [true, false] {
            let vault = if read_only {
                Vault::open_remote(&bytes, "test", &mut None).unwrap()
            } else {
                Vault::open(&path, "test").unwrap()
            };
            assert_eq!(vault.read_only(), read_only);
            assert_eq!(vault.templates().len(), 1);
            assert!(!vault.eligible_detail(hidden_id, false));
            assert!(!vault.eligible_detail(expired_id, false));
            let mut ws = Workspace::new(vault);
            let ctx = Context::default();
            ws.select(Some(id), &ctx);
            let mut probe = Inspect(Cell::new(0));
            let mut draw = |ws: &mut Workspace| {
                egui::__run_test_ui(|ui| {
                    ui.ctx().input_mut(|input| input.focused = true);
                    ws.dirty |= ws.details.offer_details(
                        ui,
                        &ws.vault,
                        ws.selected,
                        &mut ws.draft,
                        &mut probe,
                        DetailKind::Template,
                    );
                });
            };
            draw(&mut ws);
            assert!(!ws.dirty);
            ws.details.grant.enabled = true;
            ws.details.grant.template = Some(parent);
            draw(&mut ws);
            assert!(probe.0.get() > 0);
            assert_eq!(ws.dirty, !read_only);
            assert_eq!(ws.draft.title == "原始", read_only);
            assert_eq!(ws.details.fields.len(), if read_only { 1 } else { 2 });
            if !read_only {
                ws.save(&ctx);
                assert!(ws.error.is_none());
                let reopened = Vault::open(&path, "test").unwrap();
                assert!(reopened.entry_fields(id).iter().any(|f| {
                    f.name == "_etm_template_uuid"
                        && f.value
                            .eq_ignore_ascii_case(&parent.uuid().simple().to_string())
                }));
            }
            ws.select(None, &ctx);
            assert!(!ws.details.grant.enabled && ws.details.grant.template.is_none());
        }
    }
}
