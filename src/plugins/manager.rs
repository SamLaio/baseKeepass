use super::*;
use crate::{
    NAVY, PAPER, WHITE,
    egui::{self, Key, Modifiers, Panel, ViewportBuilder, ViewportClass, ViewportId},
    idle::IdleLock,
    plugin_store::{Catalog, Package},
};

const TRUST: &str = "原生外掛與主程式有相同的完整權限，能讀取密碼或修改檔案。套件宣告的權限無法限制它的行為。請只安裝及啟用可信任的外掛。";

#[derive(Default)]
pub(super) struct Manager {
    viewport: Option<ViewportId>,
    catalog: Option<Catalog>,
    catalog_checked: bool,
    selected: String,
    pub(super) preselect: Option<Vec<EntryId>>,
    reveal_selected: bool,
    confirm: Option<Package>,
}

impl Host {
    fn running(&self, name: &str) -> Option<&Active> {
        self.active
            .iter()
            .chain(&self.tool)
            .find(|a| a.descriptor.name == name)
    }

    pub(super) fn stop_named(&mut self, ctx: &Context, name: &str) {
        if self.running(name).is_none() {
            return;
        }
        if browser(name) && self.tool.is_some() {
            self.stop_search();
            self.writes = Default::default();
            self.active = self.tool.take();
        } else {
            self.stop_tool(ctx);
        }
    }

    fn refresh_catalog(&mut self) {
        self.manager.catalog_checked = true;
        self.manager.confirm = None;
        self.error = match &mut self.manager.catalog {
            Some(catalog) => catalog.refresh().err(),
            None => match Catalog::open() {
                Ok(catalog) => {
                    self.manager.catalog = Some(catalog);
                    None
                }
                Err(error) => Some(error),
            },
        };
    }
}

impl Workspace {
    #[cfg(test)]
    pub(crate) fn use_test_catalog(&mut self, catalog: Catalog) {
        self.plugins.manager.catalog = Some(catalog);
        self.plugins.manager.catalog_checked = true;
    }

    pub(crate) fn plugin_menu(&mut self, ui: &mut Ui, location: &str) {
        if !self.plugins.manager.catalog_checked {
            self.plugins.refresh_catalog();
        }
        let packages = self
            .plugins
            .manager
            .catalog
            .as_ref()
            .map_or(&[][..], |c| &c.packages);
        let mut chosen = None;
        let mut empty = true;
        for installed in [true, false] {
            let commands = packages
                .iter()
                .filter(|p| p.installed == installed)
                .filter_map(|p| Some((p, p.command(location)?)));
            if commands.clone().next().is_none() {
                continue;
            }
            empty = false;
            let draw = |ui: &mut Ui| {
                ScrollArea::vertical()
                    .id_salt((location, installed))
                    .max_height(ui.ctx().content_rect().height() * 0.45)
                    .show(ui, |ui| {
                        for (package, label) in commands {
                            let name = &package.name;
                            let title = if label == name {
                                label.to_owned()
                            } else {
                                format!("{label} · {name}")
                            };
                            if ui.button(title).clicked() {
                                chosen = Some(package);
                                ui.close();
                            }
                        }
                    });
            };
            if installed {
                draw(ui);
            } else {
                ui.menu_button("安裝其他外掛…", draw);
            }
        }
        if let Some(package) = chosen {
            if package.installed && browser(&package.name) && location == "group" {
                self.begin_rpc_root(ui.ctx());
            } else {
                self.open_command(ui.ctx(), package.name.clone(), location);
            }
        } else if empty && ui.button("安裝外掛…").clicked() {
            ui.close();
            self.open_command(ui.ctx(), String::new(), location);
        }
    }

    fn open_command(&mut self, ctx: &Context, name: String, location: &str) {
        if !self.plugins.expanded {
            self.toggle_manager(ctx);
        } else if let Some(id) = self.plugins.manager.viewport {
            ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
        }
        self.change_plugin(ctx, name);
        self.plugins.manager.reveal_selected = true;
        self.plugins.manager.preselect = match location {
            "group" => Some(self.filtered_records().into_iter().map(|r| r.0).collect()),
            "entry" | "export" => Some(self.selected_entries()),
            "tools" if self.multiple_selected() => Some(self.selected_entries()),
            _ => None,
        };
        ctx.request_repaint();
    }

    pub(crate) fn toggle_manager(&mut self, ctx: &Context) {
        self.plugins.expanded = !self.plugins.expanded;
        if self.plugins.expanded {
            self.plugins.manager.viewport = Some(ViewportId::from_hash_of(rand::random::<u64>()));
            self.plugins.refresh_catalog();
        } else {
            self.plugins.manager.confirm = None;
            self.plugins.stop_shared_tool(ctx);
            self.details.grant = Default::default();
        }
        ctx.request_repaint();
    }

    pub(crate) fn show_manager(
        &mut self,
        ctx: &Context,
        descriptors: &[PluginDescriptor],
        idle: &mut IdleLock,
    ) -> bool {
        if !self.plugins.expanded {
            return false;
        }
        let Some(id) = self.plugins.manager.viewport else {
            return false;
        };
        let mut close = false;
        let mut lock = false;
        ctx.show_viewport_immediate(
            id,
            ViewportBuilder::default()
                .with_title("外掛管理 · baseKeepass")
                .with_inner_size([990., 670.])
                .with_min_inner_size([680., 420.])
                .with_resizable(true),
            |ui, class| {
                if class == ViewportClass::Immediate {
                    idle.activity(ui.ctx(), Instant::now());
                    close |= ui.input(|i| i.viewport().close_requested());
                    lock |= ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::L));
                } else {
                    Panel::top("close-manager").show(ui, |ui| {
                        close |= ui.button("關閉外掛管理").clicked();
                    });
                }
                if !close && !lock {
                    self.manager_ui(ui, descriptors);
                }
            },
        );
        if close || lock {
            self.toggle_manager(ctx);
        }
        lock
    }

    fn change_plugin(&mut self, ctx: &Context, name: String) {
        if self.plugins.manager.selected == name {
            self.plugins.revoke(ctx);
        } else {
            self.plugins.stop_shared_tool(ctx);
        }
        self.details.grant = Default::default();
        self.plugins.manager.selected = name;
        self.plugins.manager.confirm = None;
        #[cfg(windows)]
        {
            self.plugins.remember_pairing = false;
        }
    }

    pub(super) fn manager_ui(&mut self, ui: &mut Ui, descriptors: &[PluginDescriptor]) {
        if !ui.input(|i| i.focused) && (self.plugins.share || self.plugins.selection.shared()) {
            if self.plugins.selection.shared() {
                self.plugins.reselect(ui.ctx(), &self.filtered_records());
            } else {
                self.plugins.revoke(ui.ctx());
            }
            self.details.grant = Default::default();
        }
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        if self.show_login_prompt(ui) {
            return;
        }
        let mut select = None;
        Panel::left("plugin-list")
            .default_size(320.)
            .size_range(200. ..=(ui.available_width() - 390.).max(200.))
            .resizable(true)
            .frame(Frame::NONE.fill(PAPER).inner_margin(14))
            .show(ui, |ui| {
                if ui
                    .add_enabled(
                        self.plugins.manager.catalog.is_some(),
                        action("從檔案安裝", ui.available_width(), true),
                    )
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("選取外掛的 plugin.json")
                        .add_filter("外掛說明檔", &["json"])
                        .pick_file()
                {
                    match Catalog::inspect(&path) {
                        Ok(package) => {
                            self.change_plugin(ui.ctx(), package.name.clone());
                            self.plugins.error = None;
                            self.plugins.manager.confirm = Some(package);
                        }
                        Err(error) => {
                            self.plugins.manager.confirm = None;
                            self.plugins.error = Some(error);
                        }
                    }
                }
                if ui
                    .add(action("重新整理", ui.available_width(), false))
                    .clicked()
                {
                    self.plugins.refresh_catalog();
                }
                if self.plugins.share || self.plugins.selection.enabled {
                    ui.label("改選其他外掛或關閉此視窗會撤銷分享並停用工具。");
                }
                if self.plugins.active.is_some() && ui.button("全部停用").clicked() {
                    self.plugins.stop(ui.ctx());
                    self.details.grant = Default::default();
                }
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.;
                        ui.spacing_mut().button_padding.y = 4.;
                        let reveal = std::mem::take(&mut self.plugins.manager.reveal_selected);
                        let packages = self
                            .plugins
                            .manager
                            .catalog
                            .as_ref()
                            .map_or(&[][..], |c| c.packages.as_slice());
                        let mut first = None;
                        for installed in [true, false] {
                            ui.separator();
                            ui.strong(if installed { "已安裝" } else { "可安裝" });
                            let mut empty = true;
                            let names = packages
                                .iter()
                                .filter(|p| p.installed == installed)
                                .map(|p| p.name.as_str())
                                .chain(descriptors.iter().filter(|_| installed).map(|d| d.name));
                            for name in names {
                                empty = false;
                                first.get_or_insert(name);
                                let title = if self.plugins.running(name).is_some() {
                                    format!("啟用中 · {name}")
                                } else {
                                    name.to_owned()
                                };
                                let selected = self.plugins.manager.selected == name;
                                let title = text(title, 16., if selected { WHITE } else { NAVY });
                                let row =
                                    egui::Button::selectable(selected, (title, egui::Atom::grow()))
                                        .min_size(egui::vec2(ui.available_width(), 32.))
                                        .truncate();
                                let response = ui.add(row).on_hover_text(name);
                                if selected && reveal {
                                    response.scroll_to_me(None);
                                }
                                if response.clicked()
                                    && (!selected || self.plugins.manager.confirm.is_some())
                                {
                                    select = Some(name.to_owned());
                                    self.plugins.error = None;
                                }
                            }
                            if empty {
                                ui.label("無");
                            }
                        }
                        if self.plugins.manager.confirm.is_none()
                            && let Some(first) = first
                            && !packages
                                .iter()
                                .any(|p| p.name == self.plugins.manager.selected)
                            && !descriptors
                                .iter()
                                .any(|d| d.name == self.plugins.manager.selected)
                        {
                            select.get_or_insert_with(|| first.to_owned());
                        }
                    });
            });
        if let Some(name) = select {
            self.change_plugin(ui.ctx(), name);
        }
        let compact = ui.available_height() < 540.;
        CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(WHITE)
                    .inner_margin(if compact { 8 } else { 20 }),
            )
            .show(ui, |ui| {
                if compact {
                    ui.spacing_mut().item_spacing.y = 4.;
                    ui.spacing_mut().button_padding.y = 4.;
                }
                let id = (
                    &self.plugins.manager.selected,
                    self.plugins.manager.confirm.is_some(),
                );
                ScrollArea::vertical()
                    .id_salt(id)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().text_edit_width = ui.available_width();
                        if let Some(error) = &self.plugins.error {
                            ui.colored_label(RED, error);
                        }
                        self.plugin_info(ui, descriptors);
                    });
            });
    }

    fn plugin_info(&mut self, ui: &mut Ui, descriptors: &[PluginDescriptor]) {
        let manager = &self.plugins.manager;
        if let Some(package) = manager.confirm.clone() {
            self.confirm_package(ui, package);
            return;
        }
        let name = manager.selected.clone();
        let package = manager
            .catalog
            .as_ref()
            .and_then(|c| c.packages.iter().find(|p| p.name == name));
        let descriptor = descriptors.iter().find(|d| d.name == name);
        if package.is_none() && descriptor.is_none() {
            ui.heading("尚無外掛");
            ui.label("解壓縮可信任的外掛套件，按「從檔案安裝」選取其中的 plugin.json。");
            return;
        }
        let running = self.plugins.running(&name).is_some();
        ui.heading(&name);
        if let Some(package) = package {
            ui.label(format!("版本 {}", package.version));
            if running {
                ui.collapsing("用途、使用說明與權限", |ui| {
                    package_details(ui, package)
                });
            } else {
                package_details(ui, package);
            }
            if !package.installed {
                ui.strong("尚未安裝");
                if ui.add(action("安裝", 105., true)).clicked() {
                    self.plugins.manager.confirm = Some(package.clone());
                }
                return;
            }
        }
        if !self.vault.allows_plugins() {
            ui.label("傳輸期間或資料庫版本不明時無法啟用外掛。");
            return;
        }
        if self.vault.read_only() {
            ui.label("資料庫唯讀。可查詢或分享副本，修改不會保留，無法編輯時間。");
        }
        if self.plugins.tool.is_some() {
            ui.label("使用工具期間暫停瀏覽器寫入，停用工具後須重新勾選。");
        }
        let conflict = self
            .plugins
            .active
            .as_ref()
            .filter(|a| !running && browser(&name) && browser(a.descriptor.name));
        let switch = !browser(&name)
            && self
                .plugins
                .tool
                .as_ref()
                .or(self.plugins.active.as_ref())
                .is_some_and(|a| !browser(a.descriptor.name));
        if let Some(active) = self.plugins.running(&name) {
            ui.label(text(format!("啟用中　{}", active.plugin.status()), 16., TEAL).strong());
        } else {
            ui.strong("已安裝，尚未啟用");
            ui.colored_label(RED, TRUST);
            if name == FIREFOX {
                ui.label(FIREFOX_NOTICE);
            }
            #[cfg(windows)]
            if name == RPC {
                ui.checkbox(
                    &mut self.plugins.remember_pairing,
                    "記住本次新增的 Kee 配對（Windows 使用者加密，限此庫）",
                );
                ui.small("啟用時會自動讀取已儲存的配對。可在啟用後撤銷。");
            }
            if let Some(active) = conflict {
                ui.colored_label(
                    RED,
                    format!("請先停用 {}，再啟用 {name}。", active.descriptor.name),
                );
            } else if self.plugins.active.is_some() && !switch {
                ui.label("並行使用時暫停瀏覽器寫入。");
            }
        }
        let label = if running {
            "停用"
        } else if switch {
            "切換並啟用"
        } else {
            "啟用"
        };
        let (toggle, remove) = ui
            .horizontal_wrapped(|ui| {
                (
                    ui.add_enabled(conflict.is_none(), action(label, 110., !running))
                        .clicked(),
                    package.is_some() && ui.add(action("移除", 100., false)).clicked(),
                )
            })
            .inner;
        if remove {
            self.plugins.manager.confirm = package.cloned();
            self.plugins.stop_shared_tool(ui.ctx());
            self.details.grant = Default::default();
        } else if running {
            if toggle {
                self.plugins.stop_named(ui.ctx(), &name);
                self.details.grant = Default::default();
            } else {
                ui.separator();
                self.plugin_controls(ui, &name);
            }
        } else if toggle {
            let result = if let Some(descriptor) = descriptor {
                Ok(descriptor)
            } else {
                manager.catalog.as_ref().unwrap().load(&name)
            };
            match result {
                Ok(descriptor) => {
                    if switch {
                        self.plugins.stop_tool(ui.ctx());
                    }
                    self.plugins.start(descriptor, &self.vault);
                }
                Err(error) => self.plugins.error = Some(error),
            }
        }
    }

    fn confirm_package(&mut self, ui: &mut Ui, package: Package) {
        ui.heading(format!("{}　{}", package.name, package.version));
        if package.installed {
            ui.label("移除會先停用此外掛並刪除已安裝的套件。已載入的程式碼會在關閉主程式後釋放。");
        } else {
            ui.colored_label(RED, TRUST);
        }
        package_details(ui, &package);
        ui.label(format!("來源　{}", package.source().display()));
        ui.label(format!("SHA-256　{}", package.sha256));
        let label = if package.installed {
            "確認移除"
        } else {
            "確認安裝"
        };
        ui.horizontal_wrapped(|ui| {
            if ui.add(action("取消", 100., false)).clicked() {
                self.plugins.manager.confirm = None;
            }
            if ui.add(action(label, 125., true)).clicked() {
                if package.installed {
                    self.plugins.stop_named(ui.ctx(), &package.name);
                    self.details.grant = Default::default();
                }
                let catalog = self.plugins.manager.catalog.as_mut().unwrap();
                self.plugins.error = if package.installed {
                    catalog.remove(&package.name)
                } else {
                    catalog.install(&package)
                }
                .err();
                self.plugins.manager.reveal_selected = self.plugins.error.is_none();
                self.plugins.manager.confirm = None;
            }
        });
    }
}

fn package_details(ui: &mut Ui, package: &Package) {
    for (label, body) in [
        ("用途", &package.description),
        ("使用說明", &package.usage),
        ("宣告權限", &package.permissions),
    ] {
        ui.label(text(label, 16., TEAL).strong());
        ui.label(body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape, vec2};
    use sha2::{Digest, Sha256};
    use std::fs;

    fn example() -> (tempfile::TempDir, Workspace) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut ws =
            Workspace::new(Vault::create(&root.join("test.kdbx"), "demo", "demo").unwrap());
        let package = root.join("bundle").join("Sample");
        fs::create_dir_all(&package).unwrap();
        let metadata = serde_json::json!({
            "name": "Sample", "version": "1.0", "host_version": env!("CARGO_PKG_VERSION"),
            "description": "測試用途", "usage": "操作方式", "permissions": "測試權限",
            "menus": [{"location":"entry","label":"測試選取"}],
            "sha256": hex::encode(Sha256::digest(b"sample")),
        });
        fs::write(package.join("plugin.json"), metadata.to_string()).unwrap();
        fs::write(package.join("plugin.dll"), b"sample").unwrap();
        ws.use_test_catalog(Catalog::open_at(root.join("bundle"), root.join("installed")).unwrap());
        (temp, ws)
    }

    #[test]
    fn missing_menus_keep_tools_and_invalid_commands_are_rejected() {
        let (_dir, ws) = example();
        let mut package = ws.plugins.manager.catalog.unwrap().packages.remove(0);
        let path = package.source().to_owned();
        let mut menu = package.menus.pop().unwrap();
        let inspect = |package: &Package| {
            fs::write(&path, serde_json::to_vec(package).unwrap()).unwrap();
            Catalog::inspect(&path)
        };
        assert_eq!(inspect(&package).unwrap().command("tools"), Some("Sample"));
        package.menus = vec![menu.clone(), menu.clone()];
        assert!(inspect(&package).is_err());
        for (location, label) in [
            ("other", "選項"),
            ("entry", ""),
            ("entry", "A\nB"),
            ("entry", "A\u{202e}B"),
        ] {
            menu.location = location.into();
            menu.label = label.into();
            package.menus = vec![menu.clone()];
            assert!(inspect(&package).is_err());
        }
    }

    struct Sample;
    impl Plugin for Sample {
        fn status(&self) -> &str {
            "Have I Been Pwned 密碼或網站外洩檢查"
        }
        fn selection_kind(&self) -> Option<SelectionKind> {
            Some(SelectionKind::Passwords)
        }
        fn selection_ui(&mut self, _: &mut Ui, _: &[SelectedEntry]) -> Option<Vec<EntryTimes>> {
            panic!("授權前或失焦後不應分享資料");
        }
    }
    const SAMPLE: PluginDescriptor = PluginDescriptor {
        name: "Sample",
        start: || Ok(Box::new(Sample)),
    };

    #[test]
    fn selection_grows_with_manager_and_keeps_share_button_visible() {
        let mut db = keepass::Database::new();
        for i in 0..40 {
            db.root_mut()
                .add_entry()
                .set_unprotected(keepass::db::fields::TITLE, format!("T{i}"));
        }
        let (dir, mut ws) = example();
        let path = dir.path().join("rows.kdbx");
        db.save(
            &mut fs::File::create(&path).unwrap(),
            keepass::DatabaseKey::new().with_password("test"),
        )
        .unwrap();
        ws.vault = Vault::open(&path, "test").unwrap();
        let catalog = ws.plugins.manager.catalog.as_mut().unwrap();
        catalog.install(&catalog.packages[0].clone()).unwrap();
        ws.plugins.manager.selected = SAMPLE.name.into();
        ws.plugins.start(&SAMPLE, &ws.vault);
        ws.plugins.selection = Selection::preselect(vec![ws.filtered_records()[0].0]);
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let mut visible_rows = |size| {
            let mut render = || {
                let mut out = ctx.run_ui(
                    RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ui| ws.manager_ui(ui, &[SAMPLE]),
                );
                out.textures_delta.clear();
                out
            };
            render();
            let out = render();
            let mut rows = 0;
            let mut share = false;
            for s in &out.shapes {
                if let Shape::Text(t) = &s.shape
                    && s.clip_rect.contains_rect(t.visual_bounding_rect())
                {
                    rows += usize::from(t.galley.text().contains("  ·  "));
                    if t.galley.text().starts_with("分享選取的") {
                        share = out.shapes.iter().any(|shape| {
                            matches!(&shape.shape,
                            Shape::Rect(r) if r.rect.contains(t.visual_bounding_rect().center())
                                && r.rect.height() < 50. && shape.clip_rect.contains_rect(r.rect))
                        });
                    }
                }
            }
            assert!(share, "{size:?}");
            rows
        };
        let normal = visible_rows(vec2(990., 670.));
        let tall = visible_rows(vec2(990., 980.));
        let narrow = visible_rows(vec2(680., 420.));
        assert!(
            normal >= 8 && tall > normal && (2..normal).contains(&narrow),
            "{normal} {tall} {narrow}"
        );
    }

    fn render(
        ctx: &Context,
        ws: &mut Workspace,
        manager: Option<&[PluginDescriptor]>,
        events: Vec<Event>,
        focused: bool,
    ) -> egui::FullOutput {
        let mut output = ctx.run_ui(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1280., 980.))),
                events,
                focused,
                ..Default::default()
            },
            |ui| {
                if let Some(descriptors) = manager {
                    ws.manager_ui(ui, descriptors);
                } else {
                    ws.main_menu(ui, &mut false, &mut false);
                    Panel::left("groups").show(ui, |ui| ws.folder_tree(ui));
                    CentralPanel::default().show(ui, |ui| ws.entry_list(ui, false));
                }
            },
        );
        output.textures_delta.clear();
        output
    }

    fn click(
        ctx: &Context,
        ws: &mut Workspace,
        manager: Option<&[PluginDescriptor]>,
        label: &str,
        button: PointerButton,
    ) {
        let render =
            |ws: &mut Workspace, events, focused| render(ctx, ws, manager, events, focused);
        render(ws, vec![], true);
        let pos = render(ws, vec![], true)
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Text(t)
                    if t.galley.text() == label
                        && s.clip_rect.contains(t.visual_bounding_rect().center()) =>
                {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("未顯示 {label}，外掛錯誤 {:?}", ws.plugins.error));
        let event = |pressed| Event::PointerButton {
            pos,
            pressed,
            button,
            modifiers: Modifiers::NONE,
        };
        render(ws, vec![Event::PointerMoved(pos), event(true)], true);
        render(ws, vec![event(false)], true);
    }

    #[test]
    fn firefox_group_menu_opens_browser_root_confirmation() {
        let (_dir, mut ws) = example();
        let package = &mut ws.plugins.manager.catalog.as_mut().unwrap().packages[0];
        package.name = FIREFOX.into();
        package.installed = true;
        package.menus[0].location = "group".into();
        package.menus[0].label = "設為瀏覽器根群組…".into();
        let root = ws.vault.root_id();
        let (_, group) = ws.vault.add_folder(root, "網站").unwrap();
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        click(&ctx, &mut ws, None, "網站", PointerButton::Secondary);
        click(
            &ctx,
            &mut ws,
            None,
            "設為瀏覽器根群組… · BaseFirefox",
            PointerButton::Primary,
        );
        assert_eq!(ws.group_filter(), Some(group));
        assert!(ws.details.editing_folder() && !ws.plugins.expanded);
        assert_eq!(ws.vault.rpc_root(), Some(root));
    }

    #[test]
    fn firefox_has_its_own_controls_and_shares_the_browser_slot_with_kee() {
        struct Firefox {
            write: bool,
            generate: bool,
        }
        impl Plugin for Firefox {
            fn status(&self) -> &str {
                "已連線"
            }
            fn login_writer(&mut self) -> Option<&mut dyn crate::LoginWriter> {
                Some(self)
            }
            fn ui(&mut self, ui: &mut Ui, draft: Option<&mut Record>) -> bool {
                assert!(draft.is_none());
                ui.label("Firefox 專用控制項");
                false
            }
        }
        impl crate::LoginWriter for Firefox {
            fn pairing_ui(&mut self, _: &mut Ui, _: &mut bool) -> bool {
                panic!("不應顯示 Kee 配對控制項")
            }
            fn enable(&mut self, enabled: bool) {
                self.write = enabled;
            }
            fn poll_generator(&mut self) -> Option<crate::GenerateRequest> {
                std::mem::take(&mut self.generate).then(|| crate::GenerateRequest {
                    origin: "https://example.org".into(),
                    deadline: Instant::now() + Duration::from_secs(30),
                    reply: std::sync::mpsc::channel().0,
                })
            }
            fn poll_write(&mut self) -> Option<crate::WriteRequest> {
                self.write.then(|| crate::WriteRequest {
                    group: None,
                    login: Login {
                        id: String::new(),
                        title: "測試".into(),
                        url: "https://example.org".into(),
                        username: "user".into(),
                        password: "sample".into(),
                    },
                    deadline: Instant::now() + Duration::from_secs(30),
                    reply: std::sync::mpsc::channel().0,
                })
            }
        }
        let (_dir, mut ws) = example();
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let firefox = PluginDescriptor {
            name: FIREFOX,
            start: || {
                Ok(Box::new(Firefox {
                    write: false,
                    generate: true,
                }))
            },
        };
        let rpc = PluginDescriptor {
            name: RPC,
            ..SAMPLE
        };
        let descriptors = [firefox, rpc, SAMPLE];
        let press = |ws: &mut Workspace, label| {
            click(&ctx, ws, Some(&descriptors), label, PointerButton::Primary)
        };
        let labels = |out: egui::FullOutput| {
            out.shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    Shape::Text(t) => Some(t.galley.text()),
                    _ => None,
                })
                .collect::<String>()
        };
        let manager =
            |ws: &mut Workspace| labels(render(&ctx, ws, Some(&descriptors), vec![], true));
        let requests = |ws: &mut Workspace| {
            let mut out = ctx.run_ui(RawInput::default(), |ui| {
                ws.show_plugin_requests(ui);
            });
            out.textures_delta.clear();
            labels(out)
        };
        ws.plugins.manager.selected = FIREFOX.into();
        assert!(manager(&mut ws).contains(FIREFOX_NOTICE));
        ws.plugins.start(&SAMPLE, &ws.vault);
        ws.plugins.start(&firefox, &ws.vault);
        let page = manager(&mut ws);
        assert!(page.contains("Firefox 專用控制項") && page.contains("允許瀏覽器提出新增"));
        assert!(page.contains(FIREFOX_NOTICE));
        assert!(!page.contains("本次啟用直接查詢"));
        assert!(
            !page.contains("已配對的 Kee")
                && !page.contains("Kee 搜尋")
                && !page.contains("分享可見群組")
        );
        assert!(requests(&mut ws).contains("BaseFirefox 要求產生密碼"));
        ws.plugins.manager.selected = RPC.into();
        assert!(manager(&mut ws).contains("請先停用 BaseFirefox"));
        ws.plugins.stop_named(&ctx, FIREFOX);
        assert!(ws.plugins.running(SAMPLE.name).is_some());
        ws.plugins.start(&rpc, &ws.vault);
        ws.plugins.stop_named(&ctx, SAMPLE.name);
        ws.plugins.manager.selected = FIREFOX.into();
        assert!(manager(&mut ws).contains("請先停用 KeePassRPC"));
        press(&mut ws, "啟用");
        ws.plugins.start(&firefox, &ws.vault);
        assert!(ws.plugins.running(FIREFOX).is_none());
        ws.plugins.stop_named(&ctx, RPC);
        press(&mut ws, "啟用");
        assert!(ws.plugins.running(FIREFOX).is_some());
        let writer = "允許瀏覽器提出新增或更新登入資料的要求，每次仍須核准";
        press(&mut ws, writer);
        if let Some(active) = &mut ws.plugins.active {
            active.plugin.login_writer().unwrap().poll_generator();
        }
        assert!(requests(&mut ws).contains("BaseFirefox 要求新增登入資料"));
        ws.plugins.start(&SAMPLE, &ws.vault);
        assert!(requests(&mut ws).is_empty());
        assert!(ws.plugins.running(FIREFOX).is_some() && ws.plugins.running(SAMPLE.name).is_some());
    }

    #[test]
    fn kee_search_shares_only_visible_summaries_and_authorizes_one_clicked_item() {
        use crate::{LoginWriter, RpcSummary};
        use std::{cell::Cell, rc::Rc, sync::mpsc};

        struct Lookup(String, &'static str, mpsc::Sender<Vec<Login>>);
        impl LoginRequest for Lookup {
            fn search_id(&self) -> Option<&str> {
                Some(&self.0)
            }
            fn origin(&self) -> &str {
                self.1
            }
            fn expired(&self) -> bool {
                false
            }
            fn respond(self: Box<Self>, result: Vec<Login>) {
                self.2.send(result).unwrap();
            }
        }
        struct Kee {
            requests: mpsc::Receiver<Lookup>,
            changes: mpsc::Sender<Option<Vec<RpcSummary>>>,
            connected: Rc<Cell<bool>>,
            reset: Rc<Cell<bool>>,
        }
        impl Plugin for Kee {
            fn status(&self) -> &str {
                "測試"
            }
            fn login_writer(&mut self) -> Option<&mut dyn LoginWriter> {
                Some(self)
            }
            fn poll(&mut self) -> Option<Box<dyn LoginRequest>> {
                Some(Box::new(self.requests.try_recv().ok()?))
            }
        }
        impl LoginWriter for Kee {
            fn enable(&mut self, _: bool) {}
            fn poll_write(&mut self) -> Option<crate::WriteRequest> {
                None
            }
            fn reset_grants(&mut self) -> bool {
                self.reset.replace(false)
            }
            fn set_search_index(
                &mut self,
                entries: Option<Vec<RpcSummary>>,
            ) -> Result<(), &'static str> {
                if entries.is_some() && !self.connected.get() {
                    return Err("請先連線");
                }
                self.changes.send(entries).unwrap();
                Ok(())
            }
        }
        let (dir, mut ws) = example();
        let mut db = keepass::Database::new();
        let mut ids = Vec::new();
        for title in ["第一筆", "第二筆", "已隱藏", "非 HTTPS"] {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            ids.push(entry.id());
            entry.set_unprotected("Title", title);
            entry.set_unprotected(
                "URL",
                if title == "非 HTTPS" {
                    "http://example.org"
                } else {
                    "https://EXAMPLE.org:443/private?q=1"
                },
            );
            entry.set_protected("Password", "測試密碼");
            if title == "已隱藏" {
                entry.set_unprotected("KeeFox Hide", "true");
            }
        }
        let path = dir.path().join("search.kdbx");
        db.save(
            &mut fs::File::create(&path).unwrap(),
            keepass::DatabaseKey::new().with_password("test"),
        )
        .unwrap();
        ws.vault = Vault::open(&path, "test").unwrap();
        let (tx, requests) = mpsc::channel();
        let (changes, indexes) = mpsc::channel();
        let connected = Rc::new(Cell::new(false));
        let reset = Rc::new(Cell::new(false));
        let rpc = PluginDescriptor {
            name: RPC,
            ..SAMPLE
        };
        ws.plugins.manager.selected = RPC.into();
        ws.plugins.active = Some(Active {
            descriptor: rpc,
            pending: None,
            plugin: Box::new(Kee {
                requests,
                changes,
                connected: connected.clone(),
                reset: reset.clone(),
            }),
        });
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let press = |ws: &mut Workspace, label| {
            click(&ctx, ws, Some(&[rpc]), label, PointerButton::Primary)
        };
        let (reply, answers) = mpsc::channel();
        let ask = |ws: &mut Workspace, id: &str, origin| {
            tx.send(Lookup(id.to_owned(), origin, reply.clone()))
                .unwrap();
            let active = ws.plugins.active.as_mut().unwrap();
            active.poll(&ws.vault, &mut ws.plugins.writes);
            if let Some(p) = &mut active.pending {
                p.allow_after = Instant::now();
            }
        };
        let site = "https://example.org";
        let id = ids[1].uuid().simple().to_string();
        press(&mut ws, "啟用 Kee 搜尋");
        assert!(indexes.try_recv().is_err());
        ask(&mut ws, &id, site);
        assert!(answers.try_recv().unwrap().is_empty());
        connected.set(true);
        press(&mut ws, "啟用 Kee 搜尋");
        let entries = indexes.try_recv().unwrap().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.origin == site && e.id.len() == 32));
        assert!(entries.iter().any(|e| e.title == "第二筆" && e.id == id));
        for (key, origin) in [
            ("123", site),
            (&id, "https://other.example.org"),
            (&ids[2].uuid().simple().to_string(), site),
        ] {
            ask(&mut ws, key, origin);
            assert!(answers.try_recv().unwrap().is_empty());
        }
        ask(&mut ws, &id, site);
        assert!(answers.try_recv().is_err());
        let out = render(&ctx, &mut ws, Some(&[rpc]), vec![], true);
        for text in [
            "手動搜尋",
            "未提供目前網頁",
            "第二筆",
            "儲存的網站來源",
            "共 1 筆",
        ] {
            assert!(
                out.shapes
                    .iter()
                    .any(|s| matches!(&s.shape, Shape::Text(t) if t.galley.text().contains(text)))
            );
        }
        press(&mut ws, "允許這次");
        let result = answers.try_recv().unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, id);
        assert_eq!(result[0].password, "測試密碼");
        ask(&mut ws, &id, site);
        let mut row = ws.vault.entry(ids[1]).unwrap();
        row.url = "https://other.example.org".into();
        ws.vault.save(Some(ids[1]), &row).unwrap();
        press(&mut ws, "允許這次");
        assert!(answers.try_recv().unwrap().is_empty());
        ask(&mut ws, &id, "https://other.example.org");
        assert!(answers.try_recv().unwrap().is_empty());
        press(&mut ws, "更新搜尋清單");
        assert!(
            indexes
                .try_recv()
                .unwrap()
                .unwrap()
                .iter()
                .any(|e| e.id == id && e.origin == row.url)
        );
        ask(&mut ws, &id, "https://other.example.org");
        reset.set(true);
        render(&ctx, &mut ws, Some(&[rpc]), vec![], true);
        assert!(answers.try_recv().unwrap().is_empty());
        assert!(indexes.try_recv().unwrap().is_none());
        press(&mut ws, "啟用 Kee 搜尋");
        press(&mut ws, "停止分享搜尋清單");
        assert!(indexes.try_recv().unwrap().is_some() && indexes.try_recv().unwrap().is_none());
        press(&mut ws, "啟用 Kee 搜尋");
        ws.plugins.suspend_queries(&ctx);
        assert!(indexes.try_recv().unwrap().is_some() && indexes.try_recv().unwrap().is_none());
        press(&mut ws, "啟用 Kee 搜尋");
        ws.plugins.stop(&ctx);
        assert!(indexes.try_recv().unwrap().is_some() && indexes.try_recv().unwrap().is_none());
    }

    #[test]
    fn main_and_context_commands_require_activation_and_fresh_consent() {
        let (_dir, mut ws) = example();
        let catalog = ws.plugins.manager.catalog.as_mut().unwrap();
        let package = catalog.packages[0].clone();
        assert_eq!(package.command("tools"), Some("Sample"));
        assert_eq!(package.command("group"), None);
        catalog.install(&package).unwrap();
        for title in ["One", "Two"] {
            let mut row = Record::default();
            row.title = title.into();
            ws.vault.save(None, &row).unwrap();
        }
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let click = |ws: &mut Workspace, label: &str, button| {
            let descriptors = [SAMPLE];
            click(
                &ctx,
                ws,
                ws.plugins.expanded.then_some(&descriptors),
                label,
                button,
            );
        };
        use PointerButton::{Primary, Secondary};
        click(&mut ws, "工具", Primary);
        click(&mut ws, "Sample", Primary);
        assert!(ws.plugins.expanded && ws.plugins.active.is_none());
        ws.toggle_manager(&ctx);
        click(&mut ws, "Two", Secondary);
        click(&mut ws, "測試選取 · Sample", Primary);
        assert_eq!(ws.plugins.manager.preselect, Some(ws.selected_entries()));
        assert!(ws.plugins.active.is_none());
        click(&mut ws, "啟用", Primary);
        render(&ctx, &mut ws, Some(&[SAMPLE]), vec![], false);
        assert!(ws.plugins.selection.enabled && !ws.plugins.selection.shared());
        click(&mut ws, "分享選取的 1 筆已儲存項目", Primary);
        assert!(ws.plugins.selection.shared());
        render(&ctx, &mut ws, Some(&[SAMPLE]), vec![], false);
        assert!(ws.plugins.active.is_some() && !ws.plugins.selection.shared());
        assert!(ws.plugins.selection.enabled);
        ws.open_command(&ctx, "Sample".into(), "group");
        assert!(ws.plugins.active.is_some());
        assert_eq!(ws.plugins.manager.preselect.as_ref().unwrap().len(), 2);
        ws.select(None, &ctx);
        assert!(ws.plugins.manager.preselect.is_none());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "請以 release 模式執行，並將 BASEKEEPASS_TEST_PACKAGES 指向自行建置的 PluginPackages"]
    fn eight_sharing_plugins_reselect_without_reactivation() {
        use std::{env, path::PathBuf};
        let available = PathBuf::from(env::var_os("BASEKEEPASS_TEST_PACKAGES").unwrap());
        // Windows 會鎖住載入的 DLL，由父行程在測試結束後移除暫存副本。
        if env::var_os("BASEKEEPASS_TEST_CHILD").is_none() {
            let root =
                tempfile::tempdir_in(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
                    .unwrap();
            let status = std::process::Command::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--nocapture",
                    "eight_sharing_plugins_reselect_without_reactivation",
                ])
                .env("BASEKEEPASS_TEST_CHILD", "1")
                .env("LOCALAPPDATA", root.path())
                .env("TMP", root.path())
                .env("TEMP", root.path())
                .status()
                .unwrap();
            root.close().unwrap();
            assert!(status.success());
            return;
        }
        let (dir, mut ws) = example();
        ws.use_test_catalog(Catalog::open_at(available, dir.path().join("Plugins")).unwrap());
        for title in ["One", "Two"] {
            let mut row = Record::default();
            row.title = title.into();
            row.username = "test".into();
            row.password = "fixture".into();
            row.url = "https://example.invalid".into();
            row.notes = "note".into();
            ws.vault.save(None, &row).unwrap();
        }
        let ctx = Context::default();
        crate::configure_ui(&ctx);
        let press = |ws: &mut Workspace, label: &str| {
            click(&ctx, ws, Some(&[]), label, PointerButton::Primary)
        };
        for name in [
            "HaveIBeenPwned",
            "HIBPOfflineCheck",
            "KeePassTimestampChanger",
            "KPEnhancedEntryView",
            "KPEntryTemplates",
            "SimpleSelectionExport",
            "theVaultExport",
            "YetAnotherFaviconDownloader",
        ] {
            println!("驗證 {name}");
            let catalog = ws.plugins.manager.catalog.as_mut().unwrap();
            let package = catalog
                .packages
                .iter()
                .find(|p| p.name == name)
                .unwrap()
                .clone();
            catalog.install(&package).unwrap();
            click(&ctx, &mut ws, None, "One", PointerButton::Primary);
            ws.open_command(&ctx, name.into(), "tools");
            press(&mut ws, "啟用");
            let share = if name == "KeePassTimestampChanger" {
                "分享目前項目的建立、修改與最後存取時間"
            } else {
                "分享目前項目（含標題、帳號、密碼、網址與備註）"
            };
            press(&mut ws, share);
            assert!(ws.plugins.share && ws.draft.title == "One");
            if name == "KPEntryTemplates" {
                press(&mut ws, "另行分享自訂欄位（含保護值），可指定一份範本");
                assert!(ws.details.grant.enabled);
            }
            click(&ctx, &mut ws, None, "Two", PointerButton::Primary);
            assert!(
                ws.plugins.running(name).is_some() && !ws.plugins.share && ws.draft.title == "Two"
            );
            assert!(!ws.details.grant.enabled);
            press(&mut ws, share);
            assert!(ws.plugins.share);
            if name == "KPEnhancedEntryView" {
                let extra = "另行分享自訂欄位（含保護值）、附件名稱和大小";
                press(&mut ws, extra);
                assert!(ws.details.grant.enabled);
                press(&mut ws, extra);
                assert!(!ws.details.grant.enabled);
            } else {
                press(&mut ws, "撤銷分享");
            }
            assert!(!ws.plugins.share && ws.plugins.running(name).is_some());
            press(&mut ws, share);
            assert!(ws.plugins.share);
            render(&ctx, &mut ws, Some(&[]), vec![], false);
            assert!(!ws.plugins.share && ws.plugins.running(name).is_some());
            if name != "KPEntryTemplates" {
                if name == "HaveIBeenPwned" {
                    press(&mut ws, "改查網站外洩清單（只在本機比對網域）");
                }
                press(&mut ws, "選擇多筆已儲存項目");
                press(&mut ws, "全選目前清單");
                if name == "theVaultExport" {
                    press(
                        &mut ws,
                        "另行分享直屬群組名稱和備註（theVault 2.7 五欄匯出）",
                    );
                }
                press(&mut ws, "分享選取的 2 筆已儲存項目");
                assert!(ws.plugins.selection.shared());
                if name == "KPEnhancedEntryView" {
                    press(&mut ws, "備註");
                    press(&mut ws, "預覽批次變更");
                }
                press(&mut ws, "返回重選");
                assert!(ws.plugins.selection.enabled && !ws.plugins.selection.shared());
                let tool = ws.plugins.running(name).unwrap();
                if name == "HaveIBeenPwned" {
                    assert_eq!(tool.plugin.selection_kind(), Some(SelectionKind::Urls));
                }
                press(&mut ws, "One  ·  test");
                assert!(!ws.plugins.selection.shared());
                press(&mut ws, "分享選取的 1 筆已儲存項目");
                assert!(ws.plugins.selection.shared());
                if name == "theVaultExport" {
                    let output = render(&ctx, &mut ws, Some(&[]), vec![], true);
                    assert!(!output.shapes.iter().any(|s| matches!(&s.shape, Shape::Text(t) if t.galley.text() == "已額外分享直屬群組名稱與備註。")));
                }
                if name == "KPEnhancedEntryView" {
                    press(&mut ws, "備註");
                    press(&mut ws, "預覽批次變更");
                    press(&mut ws, "確認儲存批次變更");
                    assert!(ws.error.is_none() && ws.draft.notes.is_empty());
                    assert!(ws.plugins.running(name).is_some() && !ws.plugins.selection.shared());
                } else {
                    press(&mut ws, "返回重選");
                }
            }
            press(&mut ws, "停用");
            assert!(ws.plugins.active.is_none());
        }
    }

    #[test]
    fn package_changes_require_confirmation_and_never_start_plugins() {
        let (_dir, mut ws) = example();
        let ctx = Context::default();
        ws.toggle_manager(&ctx);
        let first = ws.plugins.manager.viewport;
        let render = |ws: &mut Workspace, events| {
            let mut output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1120., 760.))),
                    events,
                    ..Default::default()
                },
                |ui| ws.manager_ui(ui, &[]),
            );
            output.textures_delta.clear();
            assert!(ws.plugins.active.is_none() && ws.plugins.error.is_none());
            output
        };
        let click = |ws: &mut Workspace, label: &str| {
            let output = render(ws, vec![]);
            let find = |name: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        Shape::Text(t) if t.galley.text() == name => {
                            Some(t.visual_bounding_rect().center())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("未顯示 {name}"))
            };
            assert!(find("從檔案安裝").x < 320. && find("測試用途").x > 320.);
            find("操作方式");
            find("測試權限");
            let pos = find(label);
            let button = |pressed| Event::PointerButton {
                pos,
                pressed,
                button: PointerButton::Primary,
                modifiers: Modifiers::NONE,
            };
            render(ws, vec![Event::PointerMoved(pos), button(true)]);
            render(ws, vec![button(false)]);
        };
        let installed =
            |ws: &Workspace| ws.plugins.manager.catalog.as_ref().unwrap().packages[0].installed;
        render(&mut ws, vec![]);
        click(&mut ws, "安裝");
        click(&mut ws, "取消");
        assert!(!installed(&ws));
        click(&mut ws, "安裝");
        assert!(!installed(&ws));
        click(&mut ws, "確認安裝");
        assert!(ws.plugins.manager.reveal_selected);
        click(&mut ws, "重新整理");
        assert!(!ws.plugins.manager.reveal_selected);
        assert!(installed(&ws));
        click(&mut ws, "移除");
        click(&mut ws, "取消");
        assert!(installed(&ws));
        click(&mut ws, "移除");
        assert!(installed(&ws));
        click(&mut ws, "確認移除");
        assert!(ws.plugins.manager.reveal_selected);
        assert!(!installed(&ws));
        // 模擬移回較長的可安裝清單末端。
        let packages = &mut ws.plugins.manager.catalog.as_mut().unwrap().packages;
        for i in 0..24 {
            let mut extra = packages[0].clone();
            extra.name = format!("A{i}");
            packages.insert(0, extra);
        }
        ctx.global_style_mut(|s| s.scroll_animation = egui::style::ScrollAnimation::none());
        render(&mut ws, vec![]);
        assert!(!ws.plugins.manager.reveal_selected);
        render(&mut ws, vec![]);
        let output = render(&mut ws, vec![]);
        assert!(
            output
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, Shape::Text(t)
            if t.galley.text() == "Sample" && t.visual_bounding_rect().right() < 320.
                && s.clip_rect.contains_rect(t.visual_bounding_rect())))
        );
        ws.toggle_manager(&ctx);
        ws.toggle_manager(&ctx);
        assert_ne!(ws.plugins.manager.viewport, first);
        let mut output = ctx.run_ui(RawInput::default(), |ui| {
            let before = ui.available_rect_before_wrap();
            assert!(!ws.show_manager(ui.ctx(), &[], &mut IdleLock::default()));
            assert_eq!(before, ui.available_rect_before_wrap());
        });
        output.textures_delta.clear();
    }
}
