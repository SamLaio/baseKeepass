use super::*;
use std::collections::HashSet;

#[derive(Default)]
pub(super) struct EntryList {
    // 多選時清空單筆編輯器與授權，避免把批次操作套到其中一筆。
    pub multiple: HashSet<EntryId>,
    anchor: Option<EntryId>,
    pub focus: Option<Id>,
    pub edit: bool,
    pub reveal_delete: bool,
}

type Row = (EntryId, String, String);

impl Workspace {
    pub(crate) fn multiple_selected(&self) -> bool {
        !self.list.multiple.is_empty()
    }

    fn is_selected(&self, id: EntryId) -> bool {
        self.selected == Some(id) || self.list.multiple.contains(&id)
    }

    pub(crate) fn selected_entries(&self) -> Vec<EntryId> {
        self.filtered_records()
            .into_iter()
            .map(|row| row.0)
            .filter(|&id| self.is_selected(id))
            .collect()
    }

    fn select_rows(&mut self, ids: HashSet<EntryId>, anchor: Option<EntryId>, ctx: &Context) {
        let focus = self.list.focus;
        if ids.len() > 1 {
            self.select(None, ctx);
            self.list.multiple = ids;
        } else {
            self.select(ids.into_iter().next(), ctx);
        }
        self.list.focus = focus;
        self.list.anchor = anchor;
    }

    fn select_all(&mut self, records: &[Row], ctx: &Context) {
        let anchor = self
            .list
            .anchor
            .or(self.selected)
            .or_else(|| records.first().map(|r| r.0));
        self.select_rows(records.iter().map(|r| r.0).collect(), anchor, ctx);
    }

    fn click_row(&mut self, records: &[Row], index: usize, modifiers: Modifiers, ctx: &Context) {
        let id = records[index].0;
        let mut ids = if modifiers.ctrl {
            let mut ids = std::mem::take(&mut self.list.multiple);
            ids.extend(self.selected);
            ids
        } else {
            HashSet::new()
        };
        let anchor = self.list.anchor.or(self.selected);
        if modifiers.shift
            && let Some(start) = records.iter().position(|r| Some(r.0) == anchor)
        {
            ids.extend(
                records[start.min(index)..=start.max(index)]
                    .iter()
                    .map(|r| r.0),
            );
            self.select_rows(ids, anchor, ctx);
        } else {
            if !ids.insert(id) {
                ids.remove(&id);
            }
            self.select_rows(ids, Some(id), ctx);
        }
    }

    pub(super) fn new_entry(&mut self, ctx: &Context) {
        self.select(None, ctx);
        self.query.clear();
        self.list.edit = true;
    }

    fn entry_menu(&mut self, ui: &mut Ui) {
        let writable = !self.vault.read_only();
        if self.selected.is_some() {
            if cfg!(windows) {
                for field in clipboard::CopyField::ALL {
                    let button =
                        Button::new(format!("複製{}", field.name())).shortcut_text(field.hint());
                    if ui.add(button).clicked() {
                        self.copy = Some(field);
                        ui.close();
                    }
                }
                ui.separator();
            }
            if writable && ui.button("編輯項目").clicked() {
                self.list.edit = true;
                ui.close();
            }
            if writable && ui.button("刪除項目…").clicked() {
                self.deleting = true;
                self.list.reveal_delete = true;
                ui.close();
            }
        } else if self.multiple_selected() {
            ui.label(format!("已選取 {} 個項目", self.list.multiple.len()));
        }
        if writable && ui.button("新增項目").clicked() {
            self.new_entry(ui.ctx());
            ui.close();
        }
        if ui.button("全選目前清單").clicked() {
            self.select_all(&self.filtered_records(), ui.ctx());
            ui.close();
        }
        ui.separator();
        self.plugin_menu(ui, "entry");
    }

    pub(super) fn main_menu(&mut self, ui: &mut Ui, lock: &mut bool, sync: &mut bool) {
        let ready = !self.unsaved() && !self.deleting && !self.in_recycle_bin();
        Panel::top("main-menu").show(ui, |ui| {
            MenuBar::new().ui(ui, |ui| {
                ui.menu_button("檔案", |ui| {
                    if ready && !self.vault.is_remote() && !self.vault.read_only() {
                        if ui.button("與網址同步").clicked() {
                            *sync = true;
                            ui.close();
                        }
                        if ui.button("變更主金鑰").clicked() {
                            self.begin_rekey(ui.ctx());
                            ui.close();
                        }
                    }
                    ui.add_enabled_ui(ready, |ui| {
                        ui.menu_button("匯出", |ui| self.plugin_menu(ui, "export"));
                        self.plugin_menu(ui, "file");
                    });
                    if ui.button("鎖定全部").clicked() {
                        *lock = true;
                        ui.close();
                    }
                });
                ui.add_enabled_ui(ready, |ui| {
                    ui.menu_button("項目", |ui| self.entry_menu(ui));
                });
                ui.menu_button("工具", |ui| {
                    if ui.button("外掛管理").clicked() {
                        self.toggle_manager(ui.ctx());
                        ui.close();
                    }
                    ui.separator();
                    ui.add_enabled_ui(ready, |ui| self.plugin_menu(ui, "tools"));
                });
            });
        });
    }

    pub(super) fn entry_list(&mut self, ui: &mut Ui, focus_search: bool) {
        let enabled = !self.unsaved() && !self.deleting;
        let records = ui
            .horizontal(|ui| {
                let read_only = self.vault.read_only();
                let reserve = if read_only { 140. } else { 270. };
                let search = ui
                    .add_enabled(
                        enabled,
                        field(&mut self.query, "search", false)
                            .return_key(None) // 搜尋即時生效，按 Enter 確認組字時須保留焦點。
                            .desired_width(ui.available_width() - reserve)
                            .hint_text("搜尋項目或標籤  Ctrl+F"),
                    )
                    .on_hover_text("輸入 tag:工作 只搜尋標籤，包含繼承的群組標籤。");
                if enabled && focus_search {
                    search.request_focus();
                }
                let records = self.filtered_records();
                if search.changed() {
                    // 切換項目會清除所有欄位的編輯紀錄，只還原搜尋欄的游標與組字狀態。
                    let state = TextEdit::load_state(ui.ctx(), search.id);
                    self.select(records.first().map(|entry| entry.0), ui.ctx());
                    if let Some(state) = state {
                        state.store(ui.ctx(), search.id);
                    }
                }
                if enabled
                    && !Popup::is_any_open(ui.ctx())
                    && self
                        .list
                        .focus
                        .is_some_and(|id| ui.memory(|m| m.has_focus(id)))
                    && ui.input_mut(|i| i.focused && i.consume_key(Modifiers::CTRL, Key::A))
                {
                    self.select_all(&records, ui.ctx());
                }
                let count = self.list.multiple.len() + usize::from(self.selected.is_some());
                ui.add(
                    Label::new(text(
                        format!("已選 {count} / {} 筆", records.len()),
                        14.,
                        GRAY,
                    ))
                    .truncate(),
                );
                if !read_only {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(enabled, action("＋ 新增項目", 112., true))
                            .on_hover_text("Ctrl+I")
                            .clicked()
                        {
                            self.new_entry(ui.ctx());
                        }
                    });
                }
                records
            })
            .inner;
        ui.spacing_mut().button_padding = vec2(8., 3.);
        ui.spacing_mut().item_spacing.y = 2.;
        ScrollArea::vertical()
            .id_salt("matches")
            .auto_shrink([false, false])
            .min_scrolled_height(0.)
            .show(ui, |ui| {
                let column = ui.available_width() * 0.5;
                for (index, &(id, ref title, ref username)) in records.iter().enumerate() {
                    let active = self.is_selected(id);
                    let title = text(
                        if title.is_empty() { "無標題" } else { title },
                        16.,
                        if active { WHITE } else { NAVY },
                    )
                    .atom_size(vec2(column, 20.))
                    .atom_max_width(column)
                    .atom_align(Align2::LEFT_CENTER);
                    let user =
                        text(username, 16., if active { WHITE } else { GRAY }).atom_shrink(true);
                    let row = Button::selectable(active, (title, user, Atom::grow()))
                        .min_size(vec2(ui.available_width(), 30.))
                        .truncate();
                    let response = ui.add_enabled(enabled, row);
                    if response.clicked() || response.secondary_clicked() {
                        if response.clicked() {
                            self.click_row(&records, index, ui.input(|i| i.modifiers), ui.ctx());
                        } else if !active {
                            self.select(Some(id), ui.ctx());
                        }
                        self.list.focus = Some(response.id);
                        response.request_focus();
                    }
                    if enabled && self.is_selected(id) {
                        Popup::context_menu(&response)
                            .id(ui.make_persistent_id(("entry-menu", id)))
                            .show(|ui| self.entry_menu(ui));
                    }
                }
            });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use PointerButton::{Primary, Secondary};
    use keepass::{Database, DatabaseKey, db::fields::TITLE};

    #[test]
    fn list_focus_ranges_and_context_menus() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.kdbx");
        let mut db = Database::new();
        for title in ["One", "Two", "Three", "Four"] {
            db.root_mut().add_entry().set_unprotected(TITLE, title);
        }
        let group = {
            let mut root = db.root_mut();
            let mut folder = root.add_group();
            folder.name = "Sub".into();
            folder.add_entry().set_unprotected(TITLE, "Tw中文o");
            folder.id()
        };
        db.save(
            &mut fs::File::create(&path).unwrap(),
            DatabaseKey::new().with_password("test"),
        )
        .unwrap();
        let mut ws = Workspace::new(Vault::open(&path, "test").unwrap());
        ws.use_test_catalog(
            plugin_store::Catalog::open_at(
                dir.path().join("available"),
                dir.path().join("installed"),
            )
            .unwrap(),
        );
        let ids = ws
            .filtered_records()
            .iter()
            .map(|row| row.0)
            .collect::<Vec<_>>();
        let ctx = Context::default();
        configure_ui(&ctx);
        let render = |ws: &mut Workspace, events| {
            let mut out = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(960., 900.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    ws.show(ui, &[], &Default::default(), &mut Default::default());
                },
            );
            out.textures_delta.clear();
            out
        };
        let click = |ws: &mut Workspace, label: &str, button, modifiers| {
            let pos = render(ws, vec![])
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
                button,
                modifiers,
            };
            render(
                ws,
                vec![
                    Event::ModifiersChanged(modifiers),
                    Event::PointerMoved(pos),
                    event(true),
                ],
            );
            render(ws, vec![event(false)]);
        };
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let key = |ws: &mut Workspace, key, modifiers| {
            let event = |pressed| Event::Key {
                key,
                pressed,
                modifiers,
                repeat: false,
                physical_key: None,
            };
            render(
                ws,
                vec![
                    Event::ModifiersChanged(modifiers),
                    event(true),
                    event(false),
                ],
            );
        };
        render(&mut ws, vec![]);
        click(&mut ws, "One", Primary, Modifiers::NONE);
        if cfg!(windows) {
            for (digit, field) in [
                (Key::Num1, CopyField::Title),
                (Key::Num2, CopyField::Username),
                (Key::Num3, CopyField::Password),
                (Key::Num4, CopyField::Url),
                (Key::Num5, CopyField::Notes),
            ] {
                key(&mut ws, digit, ctrl);
                assert_eq!(ws.copy.take(), Some(field));
            }
        }
        ws.plugins.share = true;
        click(&mut ws, "Three", Primary, ctrl);
        assert_eq!(ws.selected_entries(), [ids[0], ids[2]]);
        assert!(!ws.plugins.share && ws.selected.is_none() && ws.draft.title.is_empty());
        key(&mut ws, Key::Num3, ctrl);
        assert!(ws.copy.is_none());
        click(&mut ws, "One", Primary, ctrl);
        assert_eq!(ws.selected_entries(), [ids[2]]);
        click(&mut ws, "Three", Primary, Modifiers::NONE);
        click(&mut ws, "One", Primary, Modifiers::SHIFT);
        assert_eq!(ws.selected_entries(), ids[..3]);
        click(&mut ws, "Two", Secondary, Modifiers::NONE);
        assert_eq!(ws.selected_entries(), ids[..3]);
        key(&mut ws, Key::Escape, Modifiers::NONE);
        click(&mut ws, "Four", Secondary, Modifiers::NONE);
        assert_eq!(ws.selected_entries(), [ids[3]]);
        if cfg!(windows) {
            let out = render(&mut ws, vec![]);
            for field in CopyField::ALL {
                for expected in [format!("複製{}", field.name()), field.hint()] {
                    assert!(
                        out.shapes.iter().any(
                            |s| matches!(&s.shape, Shape::Text(t) if t.galley.text() == expected)
                        ),
                        "{expected}"
                    );
                }
            }
            click(&mut ws, "複製網址", Primary, Modifiers::NONE);
            assert_eq!(ws.copy.take(), Some(clipboard::CopyField::Url));
        } else {
            key(&mut ws, Key::Escape, Modifiers::NONE);
        }
        click(&mut ws, "項目", Primary, Modifiers::NONE);
        click(&mut ws, "刪除項目…", Primary, Modifiers::NONE);
        assert!(ws.deleting && ws.vault.entry(ids[3]).is_some());
        ws.deleting = false;
        click(&mut ws, "Four", Secondary, Modifiers::NONE);
        click(&mut ws, "編輯項目", Primary, Modifiers::NONE);
        render(&mut ws, vec![Event::Text("!".into())]);
        assert!(ws.dirty && ws.draft.title.contains('!'));
        click(&mut ws, "One", Secondary, Modifiers::NONE);
        click(&mut ws, "Sub", Secondary, Modifiers::NONE);
        assert!(ws.dirty && ws.selected == Some(ids[3]) && ws.group_filter().is_none());
        ws.select(ws.selected, &ctx);
        key(&mut ws, Key::F, ctrl);
        key(&mut ws, Key::A, ctrl);
        assert_eq!(ws.selected_entries(), [ids[3]]);
        click(&mut ws, "Two", Primary, Modifiers::NONE);
        key(&mut ws, Key::A, ctrl);
        assert_eq!(ws.selected_entries(), ids);
        key(&mut ws, Key::F, ctrl);
        render(
            &mut ws,
            vec![
                Event::ModifiersChanged(Modifiers::NONE),
                Event::Text("Two".into()),
            ],
        );
        assert_eq!(ws.selected_entries(), [ids[1]]);
        let search = ctx.memory(|m| m.focused()).unwrap();
        let editor = Id::unique("editor");
        egui::text_edit::TextEditState::default().store(&ctx, editor);
        key(&mut ws, Key::ArrowLeft, Modifiers::NONE);
        render(&mut ws, vec![Event::Text("a".into())]);
        render(&mut ws, vec![Event::Text("b".into())]);
        assert_eq!(ws.query, "Twabo");
        assert!(ws.selected.is_none() && ws.draft.title.is_empty());
        assert!(TextEdit::load_state(&ctx, editor).is_none());
        key(&mut ws, Key::ArrowLeft, Modifiers::SHIFT);
        key(&mut ws, Key::ArrowLeft, Modifiers::SHIFT);
        for text in ["ㄓ", "", "ㄓ", "ㄓㄨ", "中ㄨㄣ"] {
            render(
                &mut ws,
                vec![
                    Event::ModifiersChanged(Modifiers::NONE),
                    Event::Ime(ImeEvent::Preedit {
                        text: text.into(),
                        active_range_chars: None,
                    }),
                ],
            );
            assert_eq!(ws.query, format!("Tw{text}o"));
        }
        key(&mut ws, Key::Enter, Modifiers::NONE);
        render(&mut ws, vec![Event::Ime(ImeEvent::Commit("中文".into()))]);
        assert_eq!(ws.query, "Tw中文o");
        assert_eq!(ws.selected_entries(), [ids[4]]);
        assert_eq!(ws.draft.title, "Tw中文o");
        assert!(ctx.memory(|m| m.has_focus(search)));
        key(&mut ws, Key::Backspace, Modifiers::NONE);
        key(&mut ws, Key::Backspace, Modifiers::NONE);
        assert_eq!(ws.query, "Two");
        assert_eq!(ws.selected_entries(), [ids[1]]);
        assert_eq!(ws.draft.title, "Two");
        click(&mut ws, "Sub", Secondary, Modifiers::NONE);
        assert_eq!(ws.group_filter(), Some(group));
        assert_eq!(ws.selected_entries(), [ids[4]]);
        click(&mut ws, "新增子群組", Primary, Modifiers::NONE);
        assert!(ws.details.editing_folder());
    }
}
