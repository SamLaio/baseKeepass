use crate::{EntryTimes, Plugin, Record, Vault, egui::*};
use keepass::db::{EntryId, GroupId};
use std::collections::HashSet;

/// 取工具列排版後的剩餘高度，為清單下方的按鈕列與間距留位。
pub fn list_height(ui: &Ui, button_rows: usize) -> f32 {
    let spacing = ui.spacing();
    let button = (ui.text_style_height(&TextStyle::Button) + 2. * spacing.button_padding.y)
        .max(spacing.interact_size.y)
        .ceil();
    (ui.available_height() - button_rows as f32 * (button + spacing.item_spacing.y)).max(0.)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionKind {
    Edit,
    Export,
    Credentials,
    Passwords,
    Timestamps,
    Urls,
}

impl SelectionKind {
    fn scope(self) -> &'static str {
        match self {
            Self::Edit => "標題。批次編輯不會交出原本的帳密、網址及備註",
            Self::Export => "標題、帳號、密碼、網址、備註",
            Self::Credentials => "標題、帳號、密碼",
            Self::Passwords => "標題、密碼",
            Self::Timestamps => "標題、建立時間、修改時間、最後存取時間",
            Self::Urls => "標題、網址",
        }
    }
}

pub struct SelectedEntry {
    pub record: Record,
    pub times: Option<EntryTimes>,
}

/// None 保留原值，Some("") 明確清空。外掛無法指定要修改的項目。
#[derive(Default, zeroize::ZeroizeOnDrop)]
pub struct BatchEdit {
    pub title: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
}

impl BatchEdit {
    pub(crate) fn values(&self) -> [Option<&str>; 5] {
        [
            self.title.as_deref(),
            self.username.as_deref(),
            self.password.as_deref(),
            self.url.as_deref(),
            self.notes.as_deref(),
        ]
    }
}

#[derive(Default)]
pub(crate) struct Selection {
    pub enabled: bool,
    checked: HashSet<EntryId>,
    shared: Option<(SelectionKind, Vec<EntryId>)>,
    pending: Option<Vec<EntryTimes>>,
    icons: Option<Vec<Option<Vec<u8>>>>,
    edits: Option<BatchEdit>,
    folders: bool,
}

pub(crate) enum Decision {
    Wait,
    Cancel,
    Apply(Vec<EntryId>, Vec<EntryTimes>),
    Icons(Vec<EntryId>, Vec<Option<Vec<u8>>>),
    Edit(Vec<EntryId>, BatchEdit),
}

impl Selection {
    pub(crate) fn preselect(ids: Vec<EntryId>) -> Self {
        Self {
            enabled: true,
            checked: ids.into_iter().collect(),
            ..Default::default()
        }
    }

    pub(crate) fn shared(&self) -> bool {
        self.shared.is_some()
    }

    pub(crate) fn checked_ids(&self, records: &[(EntryId, String, String)]) -> Vec<EntryId> {
        records
            .iter()
            .map(|r| r.0)
            .filter(|id| self.checked.contains(id))
            .collect()
    }

    fn choose_branch(&mut self, vault: &Vault, records: &[(EntryId, String, String)], id: GroupId) {
        let folders = vault.folders();
        let Some(start) = folders.iter().position(|f| f.id == id) else {
            self.checked.clear();
            return;
        };
        let depth = folders[start].depth;
        let mut branch = HashSet::from([id]);
        branch.extend(
            folders[start + 1..]
                .iter()
                .take_while(|f| f.depth > depth)
                .map(|f| f.id),
        );
        self.checked = records
            .iter()
            .filter_map(|(entry, _, _)| {
                branch.contains(&vault.parent_id(*entry)?).then_some(*entry)
            })
            .collect();
    }
    fn remove_expired(&mut self, vault: &Vault) {
        let now = EntryTimes::now();
        self.checked.retain(|id| {
            vault
                .properties(*id)
                .is_some_and(|p| p.expires != Some(true) || p.expiry > now)
        });
    }
    pub fn draw(
        &mut self,
        ui: &mut Ui,
        vault: &Vault,
        records: &[(EntryId, String, String)],
        kind: SelectionKind,
        plugin: &mut dyn Plugin,
    ) -> Decision {
        let shared = self.shared.is_some();
        let cancel = ui
            .horizontal_wrapped(|ui| {
                let button = if shared {
                    "返回重選"
                } else {
                    "取消多選"
                };
                let cancel = ui.button(button).clicked();
                ui.label(format!("分享欄位包含{}。", kind.scope()));
                cancel
            })
            .inner;
        if cancel {
            if shared {
                return Decision::Cancel;
            }
            *self = Self::default();
            return Decision::Wait;
        }
        if !shared {
            if kind == SelectionKind::Credentials && plugin.supports_folder_export() {
                ui.checkbox(
                    &mut self.folders,
                    "另行分享直屬群組名稱和備註（theVault 2.7 五欄匯出）",
                );
            }
            ui.horizontal_wrapped(|ui| {
                ui.menu_button("依群組勾選目前清單", |ui| {
                    ui.label("包含子群組。只從目前清單選取，會取代原勾選。");
                    ScrollArea::vertical().max_height(200.).show(ui, |ui| {
                        for group in vault.folders() {
                            if ui
                                .button(format!(
                                    "{}{}",
                                    "　".repeat(group.depth.min(20)),
                                    group.name
                                ))
                                .clicked()
                            {
                                self.choose_branch(vault, records, group.id);
                                ui.close();
                            }
                        }
                    });
                });
                if ui.button("全選目前清單").clicked() {
                    self.checked = records.iter().map(|r| r.0).collect();
                }
                if kind == SelectionKind::Passwords && ui.button("排除已到期項目").clicked()
                {
                    self.remove_expired(vault);
                }
                if ui.button("取消全選").clicked() {
                    self.checked.clear();
                }
            });
            let row_height = ui
                .spacing()
                .interact_size
                .y
                .max(ui.text_style_height(&TextStyle::Body))
                .max(26.)
                .ceil();
            ScrollArea::vertical()
                .id_salt("multi_select")
                .auto_shrink([false, true])
                .max_height(list_height(ui, 1))
                .min_scrolled_height(row_height)
                .show_rows(ui, row_height, records.len(), |ui, range| {
                    ui.style_mut().wrap_mode = Some(TextWrapMode::Truncate);
                    for (id, title, username) in &records[range] {
                        let mut checked = self.checked.contains(id);
                        ui.push_id(id, |ui| {
                            let label =
                                format!("{title}  ·  {username}").replace(['\r', '\n'], " ");
                            if ui
                                .add_sized(
                                    [ui.available_width(), row_height],
                                    Checkbox::new(&mut checked, (label.as_str(), Atom::grow())),
                                )
                                .on_hover_text(label)
                                .changed()
                            {
                                if checked {
                                    self.checked.insert(*id);
                                } else {
                                    self.checked.remove(id);
                                }
                            }
                        });
                    }
                });
            let ids = self.checked_ids(records);
            let can_share = kind != SelectionKind::Edit
                || !vault.read_only() && ids.iter().all(|&id| vault.eligible_detail(id, false));
            if !can_share {
                ui.label("批次編輯限可寫入的資料庫。請取消勾選隱藏、禁止搜尋或已到期的項目。");
            }
            if ui
                .add_enabled(
                    can_share && !ids.is_empty() && ui.input(|i| i.focused),
                    Button::new(format!("分享選取的 {} 筆已儲存項目", ids.len())),
                )
                .clicked()
            {
                self.shared = Some((kind, ids));
            }
            return Decision::Wait;
        }
        let Some((authorized, ids)) = &self.shared else {
            return Decision::Cancel;
        };
        if *authorized != kind
            || !records
                .iter()
                .map(|r| r.0)
                .filter(|id| self.checked.contains(id))
                .eq(ids.iter().copied())
        {
            return Decision::Cancel;
        }
        ui.strong(format!("已分享 {} 筆已儲存項目", ids.len()));
        if self.folders {
            if kind != SelectionKind::Credentials || !plugin.supports_folder_export() {
                return Decision::Cancel;
            }
            let Ok((rows, folders)) = vault.folder_export(ids) else {
                return Decision::Cancel;
            };
            ui.label("已額外分享直屬群組名稱與備註。");
            plugin.folder_export_ui(ui, &rows, &folders);
            return Decision::Wait;
        }
        if let Some(edit) = &self.edits {
            if vault.read_only() || kind != SelectionKind::Edit {
                return Decision::Cancel;
            }
            ui.strong("以下變更會套用至所有勾選的項目，未列出的欄位保持原值。");
            let preview_rows = edit.values().into_iter().flatten().count();
            ScrollArea::vertical()
                .id_salt("confirm-batch-titles")
                .auto_shrink([false, true])
                .max_height(list_height(ui, 2 + preview_rows))
                .show(ui, |ui| {
                    for (_, title, user) in records.iter().filter(|r| self.checked.contains(&r.0)) {
                        ui.label(format!("{title}　{user}"));
                    }
                });
            for (label, value) in ["標題", "帳號", "密碼", "網址", "備註"]
                .into_iter()
                .zip(edit.values())
            {
                if let Some(value) = value {
                    let preview = if value.is_empty() {
                        "（清空）"
                    } else if label == "密碼" {
                        "（取代密碼）"
                    } else {
                        value
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(label);
                        ui.label(preview);
                    });
                }
            }
            if ui
                .button(if vault.is_remote() {
                    "確認將批次變更寫回 WebDAV"
                } else {
                    "確認儲存批次變更"
                })
                .clicked()
                && let Some(edit) = self.edits.take()
            {
                return Decision::Edit(ids.clone(), edit);
            }
            if ui.button("返回編輯").clicked() {
                self.edits = None;
            }
        } else if let Some(icons) = &self.icons {
            if kind != SelectionKind::Urls || vault.read_only() || icons.len() != ids.len() {
                return Decision::Cancel;
            }
            let reset = icons
                .iter()
                .flatten()
                .filter(|icon| icon.is_empty())
                .count();
            let replace = icons.iter().flatten().count() - reset;
            ui.label(format!("將更新 {replace} 筆圖示，重設 {reset} 筆圖示。"));
            if ui
                .button(if vault.is_remote() {
                    "確認將圖示寫回 WebDAV"
                } else {
                    "確認儲存圖示"
                })
                .clicked()
            {
                return Decision::Icons(ids.clone(), self.icons.take().unwrap_or_default());
            }
            if ui.button("取消圖示變更").clicked() {
                self.icons = None;
            }
        } else if let Some(values) = &self.pending {
            ui.label("請核對各筆建立、最後修改、最後存取時間（UTC）。");
            ScrollArea::vertical()
                .id_salt("verify_times")
                .auto_shrink([false, true])
                .max_height(list_height(ui, 2))
                .show(ui, |ui| {
                    for ((_, title, _), value) in records
                        .iter()
                        .filter(|r| self.checked.contains(&r.0))
                        .zip(values)
                    {
                        let fields = [value.creation, value.last_modification, value.last_access]
                            .map(|v| v.map_or_else(|| "未設定".to_owned(), |v| v.to_string()));
                        ui.label(format!("{title}　{}", fields.join("  /  ")));
                    }
                });
            if ui
                .button(if vault.is_remote() {
                    "確認寫回 WebDAV"
                } else {
                    "確認儲存時間"
                })
                .clicked()
            {
                return Decision::Apply(ids.clone(), values.clone());
            }
            if ui.button("取消變更").clicked() {
                self.pending = None;
            }
        } else {
            let Ok(rows) = vault.selected_rows(ids, kind) else {
                return Decision::Cancel;
            };
            if let Some(values) = plugin.selection_ui(ui, &rows)
                && kind == SelectionKind::Timestamps
                && values.len() == ids.len()
            {
                self.pending = Some(values);
            }
            if kind == SelectionKind::Edit {
                self.edits = plugin.take_edits();
            }
            if kind == SelectionKind::Urls
                && let Some(icons) = plugin.take_icons()
            {
                if vault.read_only()
                    || icons.len() != ids.len()
                    || icons.iter().all(Option::is_none)
                {
                    ui.colored_label(crate::RED, "唯讀或圖示資料不符，無法儲存。");
                } else {
                    self.icons = Some(icons);
                }
            }
        }
        Decision::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Remote, egui,
        tests::{download, finish},
    };
    use keepass::{Database, DatabaseKey, db::fields::*};

    fn example() -> Vec<u8> {
        let mut db = Database::new();
        for title in ["first", "second", "unselected"] {
            db.root_mut().add_entry().edit(|e| {
                e.set_unprotected(TITLE, title);
                e.set_protected(PASSWORD, "saved");
                e.set_unprotected(USERNAME, "account");
                e.set_unprotected(URL, "https://example.org/");
                e.set_unprotected(NOTES, "private");
            });
        }
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        bytes
    }

    #[derive(Default)]
    struct Counter(usize);

    impl Plugin for Counter {
        fn status(&self) -> &str {
            "測試"
        }
        fn selection_ui(&mut self, _: &mut Ui, rows: &[SelectedEntry]) -> Option<Vec<EntryTimes>> {
            assert_eq!(rows.len(), 2);
            for row in rows {
                assert_eq!(row.record.password, "saved");
                assert!(
                    row.times.is_none() && row.record.notes.is_empty() && row.record.url.is_empty()
                );
            }
            self.0 += 1;
            None
        }
    }

    #[test]
    fn preselection_rows_fill_width_and_keep_long_names_on_one_line() {
        let vault = Vault::open_remote(&example(), "test", &mut None).unwrap();
        let mut records = vault.search("");
        records[1].1 = "long\n".repeat(80);
        let mut selection = Selection::default();
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let mut render = |events| {
            let mut out = ctx.run_ui(
                RawInput {
                    events,
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(580., 520.))),
                    ..Default::default()
                },
                |ui| {
                    CentralPanel::default().show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 30.;
                        selection.draw(
                            ui,
                            &vault,
                            &records,
                            SelectionKind::Export,
                            &mut Counter::default(),
                        );
                    });
                },
            );
            out.textures_delta.clear();
            out
        };
        render(vec![]);
        let out = render(vec![]);
        let rows: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text().contains("  ·  ") => {
                    assert_eq!(t.galley.rows.len(), 1);
                    assert!(t.visual_bounding_rect().left() < 60.);
                    Some(t.pos.y)
                }
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 3);
        assert!(
            rows.windows(2)
                .all(|pair| (pair[1] - pair[0] - 56.).abs() < 1.)
        );
        let pos = pos2(528., rows[0] + 10.);
        let event = |pressed| Event::PointerButton {
            pos,
            pressed,
            button: PointerButton::Primary,
            modifiers: Modifiers::NONE,
        };
        render(vec![Event::PointerMoved(pos), event(true)]);
        render(vec![event(false)]);
        assert_eq!(selection.checked, HashSet::from([records[0].0]));
    }

    #[test]
    fn branch_selection_keeps_search_scope_and_expired_items_can_be_removed() {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let mut first = root.add_group();
        first.name = "重名".into();
        let branch = first.id();
        let one = first.add_entry().id();
        let mut child = first.add_group();
        child.name = "inner".into();
        let mut expired = child.add_entry();
        expired.times.expires = Some(true);
        expired.times.expiry = EntryTimes::epoch();
        let two = expired.id();
        let mut other = root.add_group();
        other.name = "重名".into();
        let outside = other.add_entry().id();
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("fixture"))
            .unwrap();
        let vault = Vault::open_remote(&bytes, "fixture", &mut None).unwrap();
        let mut rows = vault.search("");
        let mut s = Selection::default();
        s.choose_branch(&vault, &rows, branch);
        assert_eq!(s.checked, HashSet::from([one, two]));
        s.remove_expired(&vault);
        assert_eq!(s.checked, HashSet::from([one]));
        rows.retain(|r| r.0 != one);
        s.choose_branch(&vault, &rows, branch);
        assert!(!s.checked.contains(&outside));
        assert_eq!(s.checked, HashSet::from([two]));
    }
    #[test]
    fn batch_consent_binds_scope_and_visible_saved_rows() {
        let vault = Vault::open_remote(&example(), "test", &mut None).unwrap();
        let records = vault.search("");
        let ids = [records[0].0, records[1].0];
        let mut selection = Selection {
            enabled: true,
            checked: ids.into_iter().collect(),
            ..Default::default()
        };
        let mut counter = Counter::default();
        egui::__run_test_ui(|ui| {
            let kind = SelectionKind::Passwords;
            assert!(matches!(
                selection.draw(ui, &vault, &records, kind, &mut counter),
                Decision::Wait
            ));
            assert_eq!(counter.0, 0);
            selection.shared = Some((kind, ids.to_vec()));
            assert!(matches!(
                selection.draw(ui, &vault, &records, kind, &mut counter),
                Decision::Wait
            ));
            assert!(matches!(
                selection.draw(ui, &vault, &records, SelectionKind::Export, &mut counter),
                Decision::Cancel
            ));
            assert!(matches!(
                selection.draw(ui, &vault, &records[1..], kind, &mut counter),
                Decision::Cancel
            ));
            assert_eq!(counter.0, 1);
            selection.shared = None;
            counter.0 = 0;
        });
        assert!(
            vault
                .selected_rows(&ids, SelectionKind::Timestamps)
                .is_err()
        );
        assert!(
            vault
                .selected_rows(&[ids[0], ids[0]], SelectionKind::Export)
                .is_err()
        );
        let rows = vault.selected_rows(&ids, SelectionKind::Urls).unwrap();
        assert!(rows.iter().all(|r| !r.record.url.is_empty()
            && r.record.password.is_empty()
            && r.record.username.is_empty()));
        let standard = vault
            .selected_rows(&ids, SelectionKind::Credentials)
            .unwrap();
        assert!(
            standard
                .iter()
                .all(|r| r.record.notes.is_empty() && r.record.url.is_empty())
        );
        let (extended, folders) = vault.folder_export(&ids).unwrap();
        assert_eq!(folders.len(), ids.len());
        assert!(
            extended
                .iter()
                .all(|r| r.record.notes == "private" && r.record.url.is_empty())
        );
    }

    #[test]
    fn edit_selected_once_keep_password_and_history_and_handle_conflict() {
        let ctx = Context::default();
        let original = example();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("edit.kdbx");
        std::fs::write(&path, &original).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        let items = vault.search("");
        let ids = [items[0].0, items[1].0];
        let mut edit = BatchEdit::default();
        edit.username = Some("new user".into());
        edit.notes = Some("".into());
        let rows = vault.selected_rows(&ids, SelectionKind::Edit).unwrap();
        assert!(rows.iter().all(|r| r.times.is_none()
            && !r.record.title.is_empty()
            && r.record.password.is_empty()
            && r.record.username.is_empty()
            && r.record.notes.is_empty()
            && r.record.url.is_empty()));
        let mut invalid = BatchEdit::default();
        invalid.title = Some(" ".into());
        assert!(vault.apply_edits(&ids, &invalid, None).is_err());
        assert!(vault.apply_edits(&[ids[1]; 2], &edit, None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        vault.apply_edits(&ids, &edit, None).unwrap();
        assert!(vault.apply_edits(&ids, &edit, None).is_err());
        let verify = |v: &Vault| {
            for id in ids {
                let record = v.entry(id).unwrap();
                assert!(
                    record.username == "new user"
                        && record.password == "saved"
                        && record.notes.is_empty()
                );
                assert_eq!(v.versions(id).len(), 1);
                let fields = v.version_fields(id, 0).unwrap();
                assert!(
                    fields
                        .iter()
                        .any(|f| f.name == USERNAME && f.value == "account")
                );
                assert!(
                    fields
                        .iter()
                        .any(|f| f.name == PASSWORD && f.value == "saved" && f.protected)
                );
            }
            assert_eq!(v.entry(items[2].0).unwrap().username, "account");
            assert!(v.versions(items[2].0).is_empty());
        };
        verify(&Vault::open(&path, "test").unwrap());
        let mut readonly = Vault::open_remote(&original, "test", &mut None).unwrap();
        assert!(readonly.selected_rows(&ids, SelectionKind::Edit).is_err());
        assert!(readonly.apply_edits(&ids, &edit, None).is_err());
        let (mut app, server) = download(&ctx, original.clone(), Some(1));
        if let Some(Remote::Ready { write, .. }) = &mut app.remote {
            *write = true;
        }
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        for conflict in [true, false] {
            server.lock().unwrap().conflict = conflict;
            let result = ws.vault.apply_edits(&ids, &edit, ws.selected);
            ws.saved(result, &ctx);
            finish(ws, &ctx);
            assert_eq!(ws.error.is_some(), conflict);
            if conflict {
                assert_eq!(server.lock().unwrap().bytes, original);
                assert!(ws.vault.versions(ids[0]).is_empty());
            }
        }
        let remote = server.lock().unwrap();
        assert_eq!(remote.version, Some(2));
        verify(&Vault::open_remote(&remote.bytes, "test", &mut None).unwrap());
    }

    #[test]
    fn batch_time_changes_commit_together_and_reject_bad_rows_or_conflicts() {
        let ctx = Context::default();
        let original = example();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch.kdbx");
        std::fs::write(&path, &original).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        let items = vault.search("");
        let ids = [items[0].0, items[1].0];
        let unchanged = vault.entry_times(items[2].0);
        let mut times = vault
            .selected_rows(&ids, SelectionKind::Timestamps)
            .unwrap()
            .into_iter()
            .map(|r| {
                assert!(
                    r.record.password.is_empty()
                        && r.record.url.is_empty()
                        && r.record.notes.is_empty()
                );
                let mut times = r.times.unwrap();
                times.creation = Some(EntryTimes::epoch());
                times
            })
            .collect::<Vec<_>>();
        times[1].usage_count = Some(100);
        assert!(vault.apply_times(&ids, &times, None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        times[1].usage_count = None;
        vault.apply_times(&ids, &times, None).unwrap();
        let reopened = Vault::open(&path, "test").unwrap();
        for id in ids {
            assert_eq!(
                reopened.entry_times(id).unwrap().creation,
                Some(EntryTimes::epoch())
            );
        }
        assert_eq!(reopened.entry_times(items[2].0), unchanged);
        let (mut app, server) = download(&ctx, original, Some(1));
        if let Some(Remote::Ready { write, .. }) = &mut app.remote {
            *write = true;
        }
        app.password.push_str("test");
        app.unlock(&ctx);
        let ws = app.workspace.as_mut().unwrap();
        for conflict in [true, false] {
            server.lock().unwrap().conflict = conflict;
            let result = ws.vault.apply_times(&ids, &times, ws.selected);
            ws.saved(result, &ctx);
            finish(ws, &ctx);
            assert_eq!(ws.error.is_some(), conflict);
            for id in ids {
                assert_eq!(
                    ws.vault.entry_times(id).unwrap().creation == Some(EntryTimes::epoch()),
                    !conflict
                );
            }
        }
        assert_eq!(server.lock().unwrap().version, Some(2));
    }
}
