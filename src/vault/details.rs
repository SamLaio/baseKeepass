use super::*;
use keepass::db::{GroupId, Icon};
use std::collections::HashSet;

const INVALID_GROUP: &str = "請選擇資源回收筒以外的有效群組。";
const EXPORT_FAILED: &str = "無法另存附件，請選擇可信資料夾內尚不存在的新檔名。";

#[derive(Clone, Default, PartialEq, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub protected: bool,
}

pub(crate) struct Folder {
    pub id: GroupId,
    pub depth: usize,
    pub name: String,
}

fn standard(name: &str) -> bool {
    matches!(name, TITLE | USERNAME | PASSWORD | URL | NOTES)
}

// 短縮寫只在單字或駝峰邊界辨識，避免將一般欄名的部分字母誤判為機密。
fn sensitive_word(name: &str) -> bool {
    name.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
        let bytes = word.as_bytes();
        let boundary = |i: usize| {
            i == 0
                || i == bytes.len()
                || (bytes[i].is_ascii_uppercase()
                    && (bytes[i - 1].is_ascii_lowercase()
                        || bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase)))
        };
        ["pin", "key", "otp", "totp", "hotp", "pwd"]
            .iter()
            .any(|term| {
                bytes.windows(term.len()).enumerate().any(|(i, part)| {
                    part.eq_ignore_ascii_case(term.as_bytes())
                        && boundary(i)
                        && boundary(i + term.len())
                })
            })
    })
}

pub(super) fn matches_extra(entry: &Entry, query: &str) -> bool {
    use keepass::db::CustomDataValue;
    let searchable = |name: &str, value: &str| {
        // 外掛的設定、祕密欄位及結構化資料不能當作一般文字搜尋。
        let value = value.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace());
        if standard(name)
            || value.starts_with(['{', '[', '<', '"'])
            || value.starts_with("-----BEGIN ")
            || value
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("otpauth:"))
            || value.contains('\0')
        {
            return false;
        }
        if sensitive_word(name) {
            return false;
        }
        let name = name.to_lowercase();
        if name.starts_with("_etm_")
            || matches!(name.as_str(), "keeagent.settings" | "keepassrpc.config")
            || [
                "password",
                "passwd",
                "passphrase",
                "passcode",
                "pincode",
                "cardpin",
                "apikey",
                "privatekey",
                "otpcode",
                "otpauth",
                "token",
                "secret",
                "seed",
                "recovery",
                "credential",
                "json",
                "密碼",
                "密码",
                "密鑰",
                "金鑰",
                "驗證碼",
            ]
            .iter()
            .any(|s| name.contains(s))
        {
            return false;
        }
        name.contains(query) || value.to_lowercase().contains(query)
    };
    entry.fields.iter().any(|(name, field)| {
        !field.is_protected() && searchable(name, field.as_str())
    }) || entry.custom_data.iter().any(|(name, item)| {
        matches!(item.value.as_ref(), Some(CustomDataValue::String(value)) if searchable(name, value))
    }) || aliases::read(entry).is_ok_and(|urls| {
        urls.iter().any(|url| url.to_lowercase().contains(query) && crate::visibility::valid_alt_url(url))
    })
}

fn fields(entry: &Entry, custom_only: bool) -> Vec<Field> {
    let mut fields: Vec<_> = entry
        .fields
        .iter()
        .filter(|(name, _)| !custom_only || !standard(name))
        .map(|(name, value)| Field {
            name: name.clone(),
            value: value.get().clone(),
            protected: value.is_protected() || name == PASSWORD,
        })
        .collect();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    fields
}

pub(super) fn custom_fields(entry: &Entry) -> Vec<Field> {
    fields(entry, true)
}

pub(super) fn validate_fields(fields: &[Field]) -> Result<()> {
    let mut names = HashSet::new();
    for field in fields {
        if field.name.trim().is_empty()
            || field.name.contains(['\r', '\n', '\0'])
            || standard(&field.name)
            || !names.insert(&field.name)
        {
            return Err("自訂欄位須有名稱，且不可與標準欄位或其他欄位同名。");
        }
    }
    Ok(())
}

pub(super) fn replace_fields(entry: &mut Entry, fields: &[Field]) {
    entry.fields.retain(|name, _| standard(name));
    for field in fields {
        if field.protected {
            entry.set_protected(&field.name, &field.value);
        } else {
            entry.set_unprotected(&field.name, &field.value);
        }
    }
}

impl Vault {
    pub(crate) fn rpc_root(&self) -> Option<GroupId> {
        let root = crate::visibility::root(&self.db)?;
        crate::visibility::group_allowed(&self.db, root, root).then_some(root)
    }

    pub(crate) fn rpc_simple(&self, id: EntryId) -> bool {
        self.db.entry(id).is_some_and(|entry| {
            ![
                "KPRPC JSON",
                "KeePassRPC JSON",
                "KeeFox Alternative URLs",
                "KeeFox URL Regex",
            ]
            .iter()
            .any(|&name| entry.fields.contains_key(name) || entry.custom_data.contains_key(name))
        })
    }

    // 外掛可由使用者另行指定範本群組內的範本，但不可讀取隱藏或過期的項目。
    pub(crate) fn eligible_detail(&self, id: EntryId, template: bool) -> bool {
        let Some(entry) = self.db.entry(id) else {
            return false;
        };
        let now = crate::EntryTimes::now();
        let expired = |t: &crate::EntryTimes| t.expires == Some(true) && t.expiry <= now;
        if !self.allows_plugins() || expired(&entry.times) || !crate::visibility::visible(&entry) {
            return false;
        }
        let mut current = Some(entry.parent().id());
        let mut in_templates = false;
        while let Some(id) = current {
            let Some(group) = self.db.group(id) else {
                return false;
            };
            if Some(id.uuid()) == self.db.meta.recyclebin_uuid
                || group.enable_searching == Some(false)
                || expired(&group.times)
            {
                return false;
            }
            in_templates |= Some(id.uuid()) == self.db.meta.entry_templates_group;
            current = group.parent().map(|g| g.id());
        }
        !template || in_templates && entry.fields.contains_key("_etm_template")
    }

    pub(crate) fn templates(&self) -> Vec<(EntryId, String)> {
        let mut list: Vec<_> = self
            .db
            .iter_all_entries()
            .filter(|e| {
                e.fields.contains_key("_etm_template") && self.eligible_detail(e.id(), true)
            })
            .map(|e| {
                (
                    e.id(),
                    e.fields
                        .get(TITLE)
                        .filter(|v| !v.is_protected())
                        .map_or("未命名或受保護的範本", |v| v.as_str())
                        .to_owned(),
                )
            })
            .collect();
        list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.uuid().cmp(&b.0.uuid())));
        list
    }

    pub(crate) fn template_definition(&self, id: EntryId) -> Option<crate::TemplateDefinition> {
        if !self.eligible_detail(id, true) {
            return None;
        }
        let entry = self.db.entry(id)?;
        let mut fields = Vec::new();
        for (name, value) in &entry.fields {
            if [
                "_etm_title_",
                "_etm_type_",
                "_etm_position_",
                "_etm_options_",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            {
                if value.is_protected() {
                    return None;
                }
                fields.push(Field {
                    name: name.clone(),
                    value: value.get().clone(),
                    protected: false,
                });
            }
        }
        Some(crate::TemplateDefinition {
            uuid: id.uuid().simple().to_string().to_ascii_uppercase(),
            fields,
        })
    }

    pub(crate) fn root_id(&self) -> GroupId {
        self.db.root().id()
    }

    pub(crate) fn parent_id(&self, id: EntryId) -> Option<GroupId> {
        self.db.entry(id).map(|e| e.parent().id())
    }

    pub(super) fn check_group(&self, id: GroupId) -> Result<()> {
        let mut current = Some(id);
        while let Some(id) = current {
            if Some(id.uuid()) == self.db.meta.recyclebin_uuid {
                return Err(INVALID_GROUP);
            }
            current = self
                .db
                .group(id)
                .ok_or(INVALID_GROUP)?
                .parent()
                .map(|p| p.id());
        }
        Ok(())
    }

    pub(crate) fn folders(&self) -> Vec<Folder> {
        let mut folders = Vec::new();
        let mut stack = vec![(self.root_id(), 0)];
        while let Some((id, depth)) = stack.pop() {
            if Some(id.uuid()) == self.db.meta.recyclebin_uuid {
                continue;
            }
            if let Some(group) = self.db.group(id) {
                folders.push(Folder {
                    id,
                    depth,
                    name: group.name.clone(),
                });
                let start = stack.len();
                stack.extend(group.group_ids().map(|child| (child, depth + 1)));
                stack[start..].reverse();
            }
        }
        folders
    }

    pub(crate) fn folder_path(&self, id: GroupId) -> String {
        let mut group = Some(id);
        let mut names = Vec::new();
        while let Some(current) = group.and_then(|id| self.db.group(id)) {
            names.push(current.name.clone());
            group = current.parent().map(|p| p.id());
        }
        names.reverse();
        names.join(" / ")
    }

    pub(crate) fn add_folder(&mut self, parent: GroupId, name: &str) -> Result<(Commit, GroupId)> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_group(parent)?;
        if name.trim().is_empty() || name.contains(['\r', '\n', '\0']) {
            return Err("請輸入有效的群組名稱。");
        }
        let mut db = self.db.clone();
        let mut parent = db.group_mut(parent).ok_or(INVALID_GROUP)?;
        let mut folder = parent.add_group();
        folder.name = name.to_owned();
        folder.set_icon_builtin(48);
        let id = folder.id();
        Ok((self.commit(db, None)?, id))
    }

    pub(crate) fn entry_fields(&self, id: EntryId) -> Vec<Field> {
        self.db
            .entry(id)
            .filter(|e| self.check_group(e.parent().id()).is_ok())
            .map(|e| custom_fields(&e))
            .unwrap_or_default()
    }

    pub(crate) fn recycled(&self) -> Vec<(EntryId, String)> {
        let Some(bin) = self.db.meta.recyclebin_uuid else {
            return Vec::new();
        };
        let mut groups = vec![GroupId::from_uuid(bin)];
        let mut entries = Vec::new();
        while let Some(id) = groups.pop() {
            if let Some(group) = self.db.group(id) {
                groups.extend(group.group_ids());
                entries.extend(
                    group
                        .entries()
                        .map(|e| (e.id(), e.get_title().unwrap_or_default().to_owned())),
                );
            }
        }
        entries
    }

    pub(crate) fn restore_target(&self, id: EntryId) -> Option<GroupId> {
        let entry = self.db.entry(id)?;
        self.check_group(entry.parent().id()).err()?;
        Some(
            entry
                .previous_parent()
                .map(|p| p.id())
                .filter(|&id| self.check_group(id).is_ok())
                .unwrap_or_else(|| self.root_id()),
        )
    }

    pub(crate) fn recycled_fields(&self, id: EntryId) -> Result<Vec<Field>> {
        self.restore_target(id).ok_or(MISSING)?;
        let entry = self.db.entry(id).ok_or(MISSING)?;
        Ok(fields(&entry, false))
    }

    pub(crate) fn restore_deleted(&mut self, id: EntryId, destination: GroupId) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.restore_target(id).ok_or(MISSING)?;
        self.check_group(destination)?;
        let mut db = self.db.clone();
        let mut entry = db.entry_mut(id).ok_or(MISSING)?;
        entry.move_to(destination).map_err(|_| INVALID_GROUP)?;
        advance(&mut entry.times.location_changed)?;
        self.commit(db, Some(id))
    }

    pub(crate) fn versions(&self, id: EntryId) -> Vec<(usize, String)> {
        let Some(entry) = self.db.entry(id) else {
            return Vec::new();
        };
        if self.check_group(entry.parent().id()).is_err() {
            return Vec::new();
        }
        let Some(history) = &entry.history else {
            return Vec::new();
        };
        history
            .get_entries()
            .iter()
            .enumerate()
            .rev()
            .map(|(index, entry)| {
                let label = entry
                    .times
                    .last_modification
                    .map(|t| format!("{t} UTC"))
                    .unwrap_or_else(|| "時間未知".into());
                (index, label)
            })
            .collect()
    }

    pub(crate) fn version_fields(&self, id: EntryId, index: usize) -> Result<Vec<Field>> {
        let entry = self.db.entry(id).ok_or(MISSING)?;
        self.check_group(entry.parent().id())?;
        let old = entry.historical(index).ok_or(MISSING)?;
        Ok(fields(&old, false))
    }

    pub(crate) fn restore_version(&mut self, id: EntryId, index: usize) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        let current = self.db.entry(id).ok_or(MISSING)?;
        self.check_group(current.parent().id())?;
        let old = current.historical(index).ok_or(MISSING)?;
        if old.id() != id {
            return Err(LOSSY);
        }
        let mut db = self.db.clone();
        let mut entry = db.entry_mut(id).ok_or(MISSING)?;
        // 比照 PwEntry.RestoreFromBackup，還原前先保留目前版本，不改所在位置。
        remember_version(
            &mut entry,
            self.db.meta.history_max_items,
            self.db.meta.history_max_size,
        );
        // 只操作本項目的目前版本。不能原地修改共享的 binary，也不能刪除其他
        // 項目或仍在歷史中引用的資料。恢復時保留舊版原有的保護旗標。
        for (name, file) in current.attachments_named() {
            if old
                .attachment_by_name(name)
                .is_none_or(|a| a.data != file.data)
            {
                entry.remove_attachment_by_name(name);
            }
        }
        for (name, file) in old.attachments_named() {
            if current
                .attachment_by_name(name)
                .is_none_or(|a| a.data != file.data)
            {
                entry.add_attachment(name, file.data.clone());
            }
        }
        entry.fields.clone_from(&old.fields);
        entry.autotype.clone_from(&old.autotype);
        entry.tags.clone_from(&old.tags);
        entry.custom_data.clone_from(&old.custom_data);
        entry.foreground_color.clone_from(&old.foreground_color);
        entry.background_color.clone_from(&old.background_color);
        entry.override_url.clone_from(&old.override_url);
        entry.quality_check = old.quality_check;
        match old.icon() {
            Some(Icon::BuiltIn(index)) => entry.set_icon_builtin(*index),
            Some(Icon::Custom(icon)) => entry.set_icon_custom(*icon).map_err(|_| LOSSY)?,
            None => entry.set_icon_none(),
        }
        entry.times.clone_from(&old.times);
        entry.times.location_changed = current.times.location_changed;
        entry.times.last_modification = current.times.last_modification;
        advance(&mut entry.times.last_modification)?;
        entry.times.last_access = Some(crate::EntryTimes::now());
        entry.times.usage_count = Some(old.times.usage_count.unwrap_or(0).saturating_add(1));
        self.commit(db, Some(id))
    }

    pub(crate) fn attachments(&self, id: EntryId) -> Vec<(String, usize)> {
        let Some(entry) = self.db.entry(id) else {
            return Vec::new();
        };
        if self.check_group(entry.parent().id()).is_err() {
            return Vec::new();
        }
        let mut items: Vec<_> = entry
            .attachments_named()
            .map(|(name, attachment)| (name.to_owned(), attachment.data.get().len()))
            .collect();
        items.sort();
        items
    }

    pub(crate) fn export_attachment(&self, id: EntryId, name: &str, path: &Path) -> Result<()> {
        let entry = self.db.entry(id).ok_or(MISSING)?;
        self.check_group(entry.parent().id())?;
        let attachment = entry.attachment_by_name(name).ok_or(MISSING)?;
        // 附件名稱來自不受信任的資料庫，僅用於查找內容。輸出位置完全由使用者指定。
        let parent = path.parent().ok_or(EXPORT_FAILED)?;
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(EXPORT_FAILED);
        }
        #[cfg(windows)]
        {
            use std::{
                os::windows::fs::MetadataExt,
                path::{Component, Prefix},
            };
            let Some(Component::Prefix(prefix)) = path.components().next() else {
                return Err(EXPORT_FAILED);
            };
            let Prefix::Disk(letter) = prefix.kind() else {
                return Err(EXPORT_FAILED);
            };
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetDriveTypeW(root: *const u16) -> u32;
            }
            let root = [u16::from(letter), 58, 92, 0];
            // SAFETY: root 是以 NUL 結尾的 UTF-16 磁碟根目錄，呼叫期間持續有效。
            let drive = unsafe { GetDriveTypeW(root.as_ptr()) };
            // 僅允許本機固定或卸除式磁碟。從根目錄往下檢查，不經過重新解析點。
            if !matches!(drive, 2 | 3)
                || path.components().any(|c| {
                    matches!(c, Component::ParentDir)
                        || matches!(c, Component::Normal(n) if n.to_string_lossy().contains(':'))
                })
                || parent
                    .ancestors()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .any(|p| {
                        !fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 == 0)
                    })
            {
                return Err(EXPORT_FAILED);
            }
        }
        if fs::symlink_metadata(path).is_ok() {
            return Err(EXPORT_FAILED);
        }
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| EXPORT_FAILED)?;
        temp.write_all(attachment.data.get())
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|_| EXPORT_FAILED)?;
        temp.persist_noclobber(path).map_err(|_| EXPORT_FAILED)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::Value;

    fn custom(value: &str) -> Field {
        Field {
            name: "識別碼".into(),
            value: value.into(),
            protected: true,
        }
    }

    fn sample() -> Record {
        let mut record = Record::default();
        record.title = "測試".into();
        record.password = "test-only".into();
        record.url = "https://example.invalid/login".into();
        record
    }

    fn stored(path: &Path, mut db: Database) -> Vault {
        apply_defaults(&mut db);
        Vault::save_new(path, db, DatabaseKey::new().with_password("test")).unwrap()
    }

    #[test]
    fn nested_move_custom_field_history_and_bin_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        let mut vault = stored(&path, Database::new());
        let (_, folder) = vault.add_folder(vault.root_id(), "分類").unwrap();
        let (_, sub) = vault.add_folder(folder, "測試群組").unwrap();
        let record = sample();
        let Commit::Saved(Some(id)) = vault
            .save_details(None, &record, None, Some(folder), Some(&[custom("first")]))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(vault.parent_id(id), Some(folder));
        vault
            .save_details(
                Some(id),
                &record,
                None,
                Some(sub),
                Some(&[custom("second")]),
            )
            .unwrap();
        assert_eq!(vault.parent_id(id), Some(sub));
        assert_eq!(vault.versions(id).len(), 1);
        assert!(
            vault
                .version_fields(id, 0)
                .unwrap()
                .iter()
                .any(|v| v.name == "識別碼" && v.protected && v.value == "first")
        );
        let mut vault = Vault::open(&path, "test").unwrap();
        vault.restore_version(id, 0).unwrap();
        assert_eq!(vault.versions(id).len(), 2);
        assert!(vault.entry_fields(id) == [custom("first")]);
        assert_eq!(vault.parent_id(id), Some(sub));
        assert!(
            vault
                .version_fields(id, 1)
                .unwrap()
                .iter()
                .any(|v| v.value == "second" && v.protected)
        );
        vault.delete(id).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert_eq!(vault.recycled().len(), 1);
        assert!(
            vault
                .recycled_fields(id)
                .unwrap()
                .iter()
                .any(|f| f.name == PASSWORD && f.protected)
        );
        assert!(vault.entry(id).is_none());
        assert!(vault.entry_fields(id).is_empty());
        assert!(vault.login_ids("https://example.invalid").is_empty());
        let bin = vault.parent_id(id).unwrap();
        assert!(vault.add_folder(bin, "禁止").is_err());
        assert!(
            vault
                .save_details(None, &record, None, Some(bin), None)
                .is_err()
        );
        assert!(vault.restore_version(id, 0).is_err());
        assert_eq!(vault.restore_target(id), Some(sub));
        vault.restore_deleted(id, sub).unwrap();
        let vault = Vault::open(&path, "test").unwrap();
        assert!(vault.recycled().is_empty());
        assert_eq!(vault.versions(id).len(), 2);
        assert_eq!(vault.login_ids("https://example.invalid"), [id]);
        assert!(vault.entry_fields(id) == [custom("first")]);
    }

    #[test]
    fn rejects_bad_custom_fields_and_read_only_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        let mut vault = stored(&path, Database::new());
        let record = sample();
        let Commit::Saved(Some(id)) = vault.save(None, &record).unwrap() else {
            panic!()
        };
        let bytes = fs::read(&path).unwrap();
        let mut reserved = custom("a");
        reserved.name = PASSWORD.into();
        for fields in [
            vec![reserved],
            vec![custom("a"), custom("b")],
            vec![Field::default()],
        ] {
            assert!(
                vault
                    .save_details(Some(id), &record, None, None, Some(&fields))
                    .is_err()
            );
        }
        vault.write_key = None;
        assert!(
            vault
                .save_details(Some(id), &record, None, None, Some(&[custom("a")]))
                .is_err()
        );
        assert!(vault.add_folder(vault.root_id(), "群組").is_err());
        assert!(vault.restore_version(id, 0).is_err());
        assert!(vault.restore_deleted(id, vault.root_id()).is_err());
        assert!(fs::read(path).unwrap() == bytes);
    }

    #[test]
    fn restore_with_stable_binaries_and_existing_custom_icon() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("files.kdbx");
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_unprotected(TITLE, "第一版");
        entry.add_attachment("受保護", Value::protected(vec![1, 2, 3]));
        entry.add_attachment("未保護", Value::unprotected(vec![4, 5]));
        let icon = entry.set_icon_custom_new(vec![6, 7]).id();
        let mut vault = stored(&path, db.clone());
        vault.save(Some(id), &sample()).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        vault.restore_version(id, 0).unwrap();
        let vault = Vault::open(&path, "test").unwrap();
        let restored = vault.db.entry(id).unwrap();
        assert_eq!(restored.get_title(), Some("第一版"));
        assert_eq!(vault.versions(id).len(), 2);
        assert_eq!(restored.historical(1).unwrap().get_title(), Some("測試"));
        for version in [
            &restored,
            &restored.historical(0).unwrap(),
            &restored.historical(1).unwrap(),
        ] {
            assert!(super::super::compat::same_attachments(
                version,
                &db.entry(id).unwrap()
            ));
            assert!(
                version
                    .attachment_by_name("受保護")
                    .unwrap()
                    .data
                    .is_protected()
            );
            assert!(
                !version
                    .attachment_by_name("未保護")
                    .unwrap()
                    .data
                    .is_protected()
            );
            assert_eq!(version.custom_icon().unwrap().id(), icon);
            assert_eq!(version.custom_icon().unwrap().data, [6, 7]);
        }
    }

    #[test]
    fn attachment_export_uses_explicit_new_path_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::new();
        let name = "../hidden.exe";
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        let id = entry.id();
        entry.add_attachment(name, Value::protected(b"sample".to_vec()));
        let mut bytes = vec![];
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        assert!(vault.read_only());
        assert_eq!(vault.attachments(id), [(name.to_string(), 6)]);
        let chosen = dir.path().join("output.bin");
        vault.export_attachment(id, name, &chosen).unwrap();
        assert!(fs::read(&chosen).unwrap() == b"sample");
        fs::write(&chosen, b"unchanged").unwrap();
        assert!(vault.export_attachment(id, name, &chosen).is_err());
        assert!(fs::read(&chosen).unwrap() == b"unchanged");
        assert!(
            vault
                .export_attachment(id, name, Path::new("relative.bin"))
                .is_err()
        );
        #[cfg(windows)]
        assert!(
            vault
                .export_attachment(id, name, &dir.path().join("output.bin:stream"))
                .is_err()
        );
    }
}
