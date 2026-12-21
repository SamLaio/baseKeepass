//! 附件與圖示的 XML 參照可能在解析時被略過，須在允許寫入前比對原始資料。
use super::{Database, LOSSY, Result};
use keepass::db::{EntryRef, Icon};
use quick_xml::{Reader, escape::unescape, events::BytesStart, name::QName};

#[derive(Default)]
pub(super) struct Resources {
    icons: usize,
    custom: usize,
    // keepass-rs 的 Icon 只能保留自訂或內建圖示其中一種。若原檔同時
    // 指定另一個非預備值的內建圖示，失去自訂圖示後行為會不同。
    stack: Vec<(bool, bool)>,
    files: Vec<(String, usize)>,
    key: Option<String>,
    binaries: usize,
}

impl Resources {
    pub(super) fn start(&mut self, name: &str, parent: &str, reader: &mut Reader<&[u8]>) -> bool {
        match name {
            "Icon" => self.icons += 1,
            "Group" | "Entry" => self.stack.push((false, false)),
            "CustomIconUUID" => {
                let Some(state) = self.stack.last_mut() else {
                    return false;
                };
                state.0 = true;
                self.custom += 1;
            }
            "IconID" => {
                let Some(state) = self.stack.last_mut() else {
                    return false;
                };
                let Ok(id) = reader.read_text(QName("IconID")) else {
                    return false;
                };
                let Ok(index) = id.parse::<usize>() else {
                    return false;
                };
                // PwGroup 預設 Folder，PwEntry 預設 Key。
                state.1 = index != if parent == "Group" { 48 } else { 0 };
            }
            "Binary" => self.binaries += 1,
            "Key" if parent == "Binary" => {
                let Ok(raw) = reader.read_text(QName("Key")) else {
                    return false;
                };
                if raw.contains('<') || self.key.is_some() {
                    return false;
                }
                let Ok(key) = unescape(&raw) else {
                    return false;
                };
                if key.trim().is_empty() {
                    return false;
                }
                self.key = Some(key.into_owned());
            }
            _ => {}
        }
        true
    }

    pub(super) fn finish_icon(&mut self) -> bool {
        self.stack
            .pop()
            .is_some_and(|(custom, other)| !(custom && other))
    }

    pub(super) fn reference(&mut self, tag: &BytesStart<'_>) -> bool {
        let mut attrs = tag.attributes();
        let (Some(Ok(attr)), None, Some(key)) = (attrs.next(), attrs.next(), self.key.take())
        else {
            return false;
        };
        let Ok(index) = attr.value.parse::<usize>() else {
            return false;
        };
        if attr.key.as_ref() != "Ref" {
            return false;
        }
        self.files.push((key, index));
        true
    }

    pub(super) fn matches(mut self, db: &Database) -> bool {
        if self.icons != db.num_custom_icons()
            || self.binaries != self.files.len()
            || self.key.is_some()
        {
            return false;
        }
        let mut refs = db
            .iter_all_groups()
            .filter(|g| matches!(g.icon(), Some(Icon::Custom(_))))
            .count();
        let mut files = Vec::new();
        for entry in db.iter_all_entries() {
            let versions = entry.history.as_ref().map_or(0, |h| h.get_entries().len());
            let mut collect = |version: &EntryRef<'_>| {
                refs += usize::from(matches!(version.icon(), Some(Icon::Custom(_))));
                files.extend(
                    version
                        .attachments_named()
                        .map(|(name, a)| (name.to_owned(), a.id().id())),
                );
            };
            collect(&entry);
            for i in 0..versions {
                let Some(old) = entry.historical(i) else {
                    return false;
                };
                collect(&old);
            }
        }
        self.files.sort_unstable();
        files.sort_unstable();
        self.files == files && self.custom == refs
    }
}

pub(super) fn history_attachment_sizes(entry: &EntryRef<'_>) -> Vec<usize> {
    if entry.database().num_attachments() == 0 {
        return Vec::new();
    }
    let count = entry.history.as_ref().map_or(0, |h| h.get_entries().len());
    (0..count)
        .filter_map(|i| entry.historical(i))
        .map(|old| {
            old.attachments_named()
                .map(|(name, a)| 65 + name.encode_utf16().count() * 2 + a.data.len())
                .sum()
        })
        .collect()
}

pub(crate) fn same_attachments(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    a.attachments().count() == b.attachments().count()
        && a.attachments_named().all(|(name, file)| {
            b.attachment_by_name(name)
                .is_some_and(|other| file.id() == other.id() && file.data == other.data)
        })
}

pub(super) fn verify_icons(db: &Database, reopened: &mut Database) -> Result<()> {
    // 寫入歷史後舊物件的反向索引未更新。先比對全部持久化欄位，接著再以
    // 完整 Database 比對所有項目、歷史與群組上的圖示識別碼。
    for icon in db.iter_all_custom_icons() {
        let mut other = reopened.custom_icon_mut(icon.id()).ok_or(LOSSY)?;
        if other.name != icon.name
            || other.last_modification_time != icon.last_modification_time
            || other.data != icon.data
        {
            return Err(LOSSY);
        }
        *other = icon.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Vault, compatible_fields, encrypted, history_size, remember_version};
    use super::*;
    use keepass::{DatabaseKey, db::Value};

    #[test]
    fn writes_reopens_and_recycles_without_dropping_binary_or_icon() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("files.kdbx");
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_unprotected("Title", "測試");
        entry.add_attachment("名稱 & 內容", Value::protected(vec![1, 2, 3]));
        entry.add_attachment("原檔", Value::unprotected(vec![4, 5]));
        let icon = entry.set_icon_custom_new(vec![5, 6, 7]).id();
        let key = DatabaseKey::new().with_password("demo");
        std::fs::write(&file, encrypted(&db, &key).unwrap()).unwrap();
        let mut vault = Vault::open(&file, "demo").unwrap();
        assert!(!vault.read_only());
        let mut record = vault.entry(id).unwrap();
        record.title = "修改".into();
        vault.save(Some(id), &record).unwrap();
        vault.delete(id).unwrap();
        let reopened = Vault::open(&file, "demo").unwrap();
        assert!(!reopened.read_only() && reopened.entry(id).is_none());
        let current = reopened.db.entry(id).unwrap();
        let old = current.historical(0).unwrap();
        assert_eq!(old.get_title(), Some("測試"));
        assert!(same_attachments(&current, &old));
        assert!(same_attachments(&current, &db.entry(id).unwrap()));
        assert_eq!(current.custom_icon().unwrap().id(), icon);
        assert_eq!(old.custom_icon().unwrap().data, [5, 6, 7]);
    }

    #[test]
    fn rejects_broken_duplicate_and_unpreservable_references() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.add_attachment("key", Value::protected(vec![1, 2]));
        entry.set_icon_custom_new(vec![3]);
        let key = DatabaseKey::new().with_password("demo");
        let bytes = encrypted(&db, &key).unwrap();
        let xml =
            String::from_utf8(Database::get_xml(&mut bytes.as_slice(), key).unwrap()).unwrap();
        assert!(compatible_fields(xml.as_bytes(), &db));
        for invalid in [
            xml.replace("Ref=\"0\"", "Ref=\"7\""),
            xml.replace(
                "<Binary>",
                "<Binary><Key>key</Key><Value Ref=\"0\"/></Binary><Binary>",
            ),
            xml.replace("<CustomIconUUID>", "<IconID>31</IconID><CustomIconUUID>"),
            xml.replace("<Icon>", "<Icon/><Icon>"),
            xml.replace("<Key>key</Key>", "<Key>other</Key>"),
        ] {
            assert!(!compatible_fields(invalid.as_bytes(), &db));
        }
    }

    #[test]
    fn history_accounts_for_every_binary_and_utf16_filename() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.add_attachment("🙂", Value::protected(vec![1, 2, 3]));
        let cap = (history_size(&entry) + 65 + 4 + 3) as isize;
        remember_version(&mut entry, Some(10), Some(cap));
        assert!(entry.as_ref().historical(0).is_some());
        remember_version(&mut entry, Some(10), Some(cap - 1));
        assert!(entry.as_ref().historical(0).is_none());
    }
}
