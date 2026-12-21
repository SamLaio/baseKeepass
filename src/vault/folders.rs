use super::*;
use keepass::db::GroupId;

const INVALID: &str = "無法移動到指定群組，請檢查目的地與群組階層。";
const SPECIAL: &str = "不能刪除根群組、範本群組、回收筒或瀏覽器指定的群組及其上層。";

pub(super) fn ensure_bin(db: &mut Database) -> Result<GroupId> {
    if let Some(bin) = db.meta.recyclebin_uuid.map(GroupId::from_uuid)
        && db.group(bin).is_some()
    {
        return Ok(bin);
    }
    let mut root = db.root_mut();
    let mut bin = root.add_group();
    bin.name = "資源回收筒".into();
    bin.enable_searching = Some(false);
    bin.enable_autotype = Some(false);
    bin.is_expanded = false;
    bin.set_icon_builtin(43);
    let id = bin.id();
    db.meta.recyclebin_uuid = Some(id.uuid());
    advance(&mut db.meta.recyclebin_changed)?;
    Ok(id)
}

impl Vault {
    pub(crate) fn check_rpc_root(&self, id: GroupId) -> Result<GroupId> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        if !self.allows_plugins() {
            return Err("請先完成資料庫傳輸，再設定瀏覽器查詢範圍。");
        }
        let old = self
            .rpc_root()
            .ok_or("無法確認原有的瀏覽器查詢範圍，請先用 KeePass 核對。")?;
        if id == old {
            return Err("此群組已是瀏覽器根群組。");
        }
        if id.uuid().is_nil() || !crate::visibility::group_allowed(&self.db, id, id) {
            return Err("請選擇可搜尋、未過期且不屬於回收筒或範本的群組。");
        }
        Ok(old)
    }

    pub(crate) fn set_rpc_root(&mut self, id: GroupId) -> Result<Commit> {
        use crate::visibility::{LEGACY, MODERN, config_with_root};
        use keepass::db::CustomDataValue;

        self.check_rpc_root(id)?;
        let mut db = self.db.clone();
        let json = config_with_root(&db, id).ok_or(LOSSY)?;
        let item = db.meta.custom_data.entry(MODERN.into()).or_default();
        item.value = Some(CustomDataValue::String(json));
        // 4.0 的外掛資料沒有逐筆修改時間，使用整份資料庫的設定時間。
        if db.config.version == DatabaseVersion::KDB4(0) {
            advance(&mut db.meta.settings_changed)?;
        } else {
            advance(&mut item.last_modification_time)?;
        }
        if let Some(legacy) = db.meta.custom_data.get_mut(LEGACY) {
            // 32 位十六進位文字會被 keepass 讀成 Base64 二進位，重開驗證時須維持相同表示。
            let raw = STANDARD
                .decode(format!("{:X}", id.uuid().simple()))
                .map_err(|_| LOSSY)?;
            legacy.value = Some(CustomDataValue::Binary(raw));
            if db.config.version != DatabaseVersion::KDB4(0) {
                advance(&mut legacy.last_modification_time)?;
            }
        }
        if crate::visibility::root(&db) != Some(id) {
            return Err(LOSSY);
        }
        self.commit(db, None)
    }

    pub(crate) fn template_group(&self) -> Option<GroupId> {
        self.db
            .meta
            .entry_templates_group
            .filter(|uuid| !uuid.is_nil())
            .map(GroupId::from_uuid)
    }

    pub(crate) fn check_template_group(&self, id: GroupId) -> Result<()> {
        self.check_group(id)?;
        if id == self.root_id() || id.uuid().is_nil() {
            return Err("請選擇根群組以外的一般群組。");
        }
        // 不可讓瀏覽器的整個查詢範圍或資源回收筒變成範本子樹。
        let protected = crate::visibility::protected_roots(&self.db)
            .chain(self.db.meta.recyclebin_uuid.map(GroupId::from_uuid));
        for root in protected {
            let mut current = Some(root);
            while let Some(group) = current.and_then(|g| self.db.group(g)) {
                if group.id() == id {
                    return Err("不能指定回收筒、瀏覽器查詢根群組或其上層為範本群組。");
                }
                current = group.parent().map(|g| g.id());
            }
        }
        let now = crate::EntryTimes::now();
        let mut current = Some(id);
        while let Some(group) = current.and_then(|g| self.db.group(g)) {
            if group.enable_searching == Some(false)
                || group.times.expires == Some(true) && group.times.expiry <= now
            {
                return Err("此群組或上層群組已停用搜尋或已過期，範本外掛無法讀取。");
            }
            current = group.parent().map(|g| g.id());
        }
        Ok(())
    }

    pub(crate) fn set_template_group(&mut self, target: Option<GroupId>) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        if self.template_group() == target {
            return Err("範本群組設定未變更。");
        }
        if let Some(id) = target {
            self.check_template_group(id)?;
        }
        let mut db = self.db.clone();
        // KeePass 使用全零 UUID 表示未指定，原群組及所有項目保留原有識別碼。
        db.meta.entry_templates_group = Some(target.map(|id| id.uuid()).unwrap_or_default());
        advance(&mut db.meta.entry_templates_group_changed)?;
        self.commit(db, None)
    }

    pub(crate) fn folder_settings(
        &self,
        id: GroupId,
    ) -> Option<(String, Option<GroupId>, Option<bool>)> {
        self.check_group(id).ok()?;
        let group = self.db.group(id)?;
        Some((
            group.name.clone(),
            group.parent().map(|p| p.id()),
            group.enable_searching,
        ))
    }

    pub(crate) fn update_folder(
        &mut self,
        id: GroupId,
        name: &str,
        parent: Option<GroupId>,
        searching: Option<bool>,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_group(id)?;
        if name.trim().is_empty() || name.contains(['\r', '\n', '\0']) {
            return Err("請輸入有效的群組名稱。");
        }
        if let Some(parent) = parent {
            self.check_group(parent)?;
        }
        let mut db = self.db.clone();
        let mut group = db.group_mut(id).ok_or(INVALID)?;
        if let Some(parent) = parent
            && group.as_ref().parent().map(|g| g.id()) != Some(parent)
        {
            group.move_to(parent).map_err(|_| INVALID)?;
            advance(&mut group.times.location_changed)?;
        }
        if group.name != name || group.enable_searching != searching {
            group.name = name.to_owned();
            group.enable_searching = searching;
            advance(&mut group.times.last_modification)?;
        }
        self.commit(db, None)
    }

    pub(crate) fn delete_folder(&mut self, id: GroupId) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_group(id)?;
        let group = self.db.group(id).ok_or(INVALID)?;
        let parent = group.parent().ok_or(SPECIAL)?.id();
        let mut groups = vec![id];
        let mut removed = Vec::new();
        let protected: Vec<_> = crate::visibility::protected_roots(&self.db).collect();
        while let Some(current) = groups.pop() {
            if protected.contains(&current)
                || Some(current.uuid()) == self.db.meta.recyclebin_uuid
                || Some(current.uuid()) == self.db.meta.entry_templates_group
            {
                return Err(SPECIAL);
            }
            let group = self.db.group(current).ok_or(INVALID)?;
            groups.extend(group.group_ids());
            removed.push((
                current.uuid(),
                group
                    .times
                    .last_modification
                    .max(group.times.location_changed),
            ));
            removed.extend(group.entries().map(|e| {
                (
                    e.id().uuid(),
                    e.times.last_modification.max(e.times.location_changed),
                )
            }));
        }
        let mut db = self.db.clone();
        for field in [
            &mut db.meta.last_selected_group,
            &mut db.meta.last_top_visible_group,
        ] {
            if removed.iter().any(|(uuid, _)| Some(*uuid) == *field) {
                *field = Some(parent.uuid());
            }
        }
        if self.recycles() {
            let bin = ensure_bin(&mut db)?;
            let mut group = db.group_mut(id).ok_or(INVALID)?;
            group.move_to(bin).map_err(|_| INVALID)?;
            advance(&mut group.times.location_changed)?;
        } else {
            for (uuid, mut when) in removed {
                advance(&mut when)?;
                db.deleted_objects.insert(uuid, when);
            }
            db.group_mut(id).ok_or(INVALID)?.remove();
        }
        self.commit(db, None)
    }

    pub(crate) fn recycled_folders(&self) -> Vec<(GroupId, String, GroupId)> {
        let Some(bin) = self
            .db
            .meta
            .recyclebin_uuid
            .and_then(|id| self.db.group(GroupId::from_uuid(id)))
        else {
            return Vec::new();
        };
        bin.groups()
            .map(|g| {
                let parent = g
                    .previous_parent()
                    .map(|p| p.id())
                    .filter(|id| self.check_group(*id).is_ok())
                    .unwrap_or_else(|| self.root_id());
                (g.id(), g.name.clone(), parent)
            })
            .collect()
    }

    pub(crate) fn restore_folder(&mut self, id: GroupId, destination: GroupId) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_group(destination)?;
        if !self.recycled_folders().iter().any(|r| r.0 == id) {
            return Err(INVALID);
        }
        let mut db = self.db.clone();
        let mut group = db.group_mut(id).ok_or(INVALID)?;
        group.move_to(destination).map_err(|_| INVALID)?;
        advance(&mut group.times.location_changed)?;
        self.commit(db, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assign_template_group_in_new_vault_reopens_and_excludes_descendants_from_rpc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("templates.kdbx");
        let mut vault = Vault::create(&path, "test", "test").unwrap();
        let root = vault.root_id();
        assert_eq!(vault.template_group(), None);
        assert!(vault.set_template_group(Some(root)).is_err());
        let (_, folder) = vault.add_folder(root, "定義").unwrap();
        let (_, sub) = vault.add_folder(folder, "子群組").unwrap();
        let origin = "https://example.invalid";
        let mut record = Record::default();
        record.title = "範本".into();
        record.password = "test".into();
        record.url = format!("{origin}/login");
        let fields = [details::Field {
            name: "_etm_template".into(),
            value: "1".into(),
            protected: false,
        }];
        let Commit::Saved(Some(entry)) = vault
            .save_details(None, &record, None, Some(sub), Some(&fields))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(vault.login_ids(origin), [entry]);
        assert!(vault.templates().is_empty());
        let before = vault.db.clone();
        vault.set_template_group(Some(folder)).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert_eq!(vault.template_group(), Some(folder));
        assert!(
            vault.db.meta.entry_templates_group_changed > before.meta.entry_templates_group_changed
        );
        assert_eq!(vault.templates(), [(entry, "範本".into())]);
        assert!(vault.template_definition(entry).is_some());
        assert!(vault.login_ids(origin).is_empty() && vault.login(entry, origin).is_none());
        assert!(vault.delete_folder(folder).is_err());
        assert!(vault.set_template_group(Some(folder)).is_err());
        assert!(vault.set_rpc_root(folder).is_err());
        assert!(vault.set_rpc_root(sub).is_err());
        let assigned = vault.db.clone();
        for (a, b) in [(&before, &assigned), (&assigned, &before)] {
            let merged = crate::sync::merge(a, b).unwrap().unwrap().db;
            assert_eq!(merged.meta.entry_templates_group, Some(folder.uuid()));
            assert!(!crate::visibility::matches(&merged, root, entry, origin));
        }
        vault.set_template_group(None).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert!(vault.db.meta.entry_templates_group.unwrap().is_nil());
        assert!(
            vault.db.meta.entry_templates_group_changed
                > assigned.meta.entry_templates_group_changed
        );
        assert!(vault.templates().is_empty() && vault.template_definition(entry).is_none());
        assert_eq!(vault.login_ids(origin), [entry]);
        assert_eq!(vault.parent_id(entry), Some(sub));
        // 另一端仍標示為範本時，不可藉同步將其中的項目公開給瀏覽器。
        for (a, b) in [(&vault.db, &assigned), (&assigned, &vault.db)] {
            if let Ok(Some(merged)) = crate::sync::merge(a, b) {
                assert!(!crate::visibility::matches(&merged.db, root, entry, origin));
            }
        }
        vault.set_template_group(Some(sub)).unwrap();
        vault.set_template_group(Some(folder)).unwrap();
        assert_eq!(vault.template_group(), Some(folder));
        vault.set_template_group(None).unwrap();
        vault.delete_folder(folder).unwrap();
        let bin = GroupId::from_uuid(vault.db.meta.recyclebin_uuid.unwrap());
        for id in [bin, folder, sub] {
            assert!(vault.set_template_group(Some(id)).is_err());
            assert!(vault.set_rpc_root(id).is_err());
        }
        vault.write_key = None;
        assert_eq!(vault.set_template_group(None), Err(READ_ONLY));
        assert_eq!(vault.set_rpc_root(sub), Err(READ_ONLY));
    }

    #[test]
    fn move_rename_recycle_restore_and_delete_the_whole_subtree() {
        for recycle in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("groups.kdbx");
            let mut db = Database::new();
            let root = db.root().id();
            db.meta.recyclebin_enabled = Some(recycle);
            let a = db.root_mut().add_group().id();
            let b = db.root_mut().add_group().id();
            let child = db.group_mut(a).unwrap().add_group().id();
            let entry = db.group_mut(child).unwrap().add_entry().id();
            db.entry_mut(entry).unwrap().set_unprotected(TITLE, "item");
            fs::write(
                &path,
                encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap(),
            )
            .unwrap();
            let mut vault = Vault::open(&path, "test").unwrap();
            assert!(vault.update_folder(a, "bad", Some(child), None).is_err());
            assert!(vault.delete_folder(root).is_err());
            vault.update_folder(a, "new", Some(b), Some(false)).unwrap();
            let mut vault = Vault::open(&path, "test").unwrap();
            assert_eq!(
                vault.folder_settings(a),
                Some(("new".into(), Some(b), Some(false)))
            );
            assert!(vault.search("item").is_empty());
            assert!(vault.set_template_group(Some(child)).is_err());
            vault.delete_folder(a).unwrap();
            let mut vault = Vault::open(&path, "test").unwrap();
            assert!(vault.entry(entry).is_none());
            if recycle {
                assert_eq!(vault.recycled_folders(), [(a, "new".into(), b)]);
                vault.restore_folder(a, b).unwrap();
                let vault = Vault::open(&path, "test").unwrap();
                assert_eq!(vault.entry(entry).unwrap().title, "item");
                assert_eq!(vault.folder_settings(a).unwrap().1, Some(b));
            } else {
                assert!(vault.db.group(a).is_none());
                assert!(vault.db.group(child).is_none());
                for id in [a.uuid(), child.uuid(), entry.uuid()] {
                    assert!(vault.db.deleted_objects.contains_key(&id));
                }
            }
        }
    }
}
