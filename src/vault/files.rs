use super::*;
use keepass::db::{EntryRef, Value};
use std::io::Read;

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const FILE_ERROR: &str = "無法讀取附件，請選擇不超過 16 MiB 的一般檔案。";

pub(crate) fn import_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).map_err(|_| FILE_ERROR)?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(FILE_ERROR);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    File::open(path)
        .map_err(|_| FILE_ERROR)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FILE_ERROR)?;
    if bytes.len() as u64 != meta.len() {
        return Err(FILE_ERROR);
    }
    Ok(bytes)
}

impl Vault {
    pub(crate) fn put_attachment(
        &mut self,
        id: EntryId,
        name: &str,
        data: &[u8],
        replace: bool,
    ) -> Result<Commit> {
        if data.len() as u64 > MAX_BYTES {
            return Err(FILE_ERROR);
        }
        if name.trim().is_empty()
            || name.contains(['\0', '\n', '\r', '/', '\\', ':'])
            || matches!(name, "." | "..")
        {
            return Err("請使用有效的附件名稱，不可包含路徑。");
        }
        self.change_attachment(id, name, Some(data), replace)
    }

    pub(crate) fn delete_attachment(&mut self, id: EntryId, name: &str) -> Result<Commit> {
        self.change_attachment(id, name, None, true)
    }

    fn change_attachment(
        &mut self,
        id: EntryId,
        name: &str,
        data: Option<&[u8]>,
        replace: bool,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        let current = self.db.entry(id).ok_or(MISSING)?;
        self.check_group(current.parent().id())?;
        let existing = current.attachment_by_name(name);
        if existing.is_some() != replace {
            return Err("附件名稱已存在或原附件已變更，請確認後再試。");
        }
        if let (Some(file), Some(input)) = (&existing, data)
            && file.data.get().as_slice() == input
        {
            return Err("附件內容沒有變更。");
        }
        let mut db = self.db.clone();
        let mut entry = db.entry_mut(id).ok_or(MISSING)?;
        remember_version(
            &mut entry,
            self.db.meta.history_max_items,
            self.db.meta.history_max_size,
        );
        advance(&mut entry.times.last_modification)?;
        if existing.is_some() {
            entry.remove_attachment_by_name(name);
        }
        if let Some(data) = data {
            let value = if existing.is_some_and(|a| !a.data.is_protected()) {
                Value::unprotected(data.to_vec())
            } else {
                Value::protected(data.to_vec())
            };
            entry.add_attachment(name, value);
        }
        self.commit(db, Some(id))
    }

    pub(crate) fn version_files(&self, id: EntryId, index: usize) -> Vec<(String, usize)> {
        let Some(entry) = self.db.entry(id) else {
            return Vec::new();
        };
        if self.check_group(entry.parent().id()).is_err() {
            return Vec::new();
        }
        let Some(old) = entry.historical(index) else {
            return Vec::new();
        };
        old.attachments_named()
            .map(|(name, file)| (name.to_owned(), file.data.len()))
            .collect()
    }
}

// KDBX 會按檔頭中的順序重編附件 ID。刪除造成 ID 空洞時，先逐一比對
// 正確的新索引、附件內容和保護狀態（含所有歷史），再從比對副本移除附件，
// 其餘資料仍完整執行原有的 Database 比對。
pub(super) fn verify_renumbered(db: &Database, reopened: &mut Database) -> Result<Database> {
    let mut ids = db
        .iter_all_attachments()
        .map(|a| a.id())
        .collect::<Vec<_>>();
    ids.sort_by_key(|id| id.id());
    if ids.len() != reopened.num_attachments() {
        return Err(LOSSY);
    }
    let verify = |a: &EntryRef<'_>, b: &EntryRef<'_>| -> Result<()> {
        if a.attachments_named().count() != b.attachments_named().count() {
            return Err(LOSSY);
        }
        for (name, file) in a.attachments_named() {
            let other = b.attachment_by_name(name).ok_or(LOSSY)?;
            if ids.get(other.id().id()) != Some(&file.id()) || file.data != other.data {
                return Err(LOSSY);
            }
        }
        Ok(())
    };
    for entry in db.iter_all_entries() {
        let other = reopened.entry(entry.id()).ok_or(LOSSY)?;
        verify(&entry, &other)?;
        for i in 0..entry.history.as_ref().map_or(0, |h| h.get_entries().len()) {
            verify(
                &entry.historical(i).ok_or(LOSSY)?,
                &other.historical(i).ok_or(LOSSY)?,
            )?;
        }
    }
    let mut expected = db.clone();
    for copy in [&mut expected, reopened] {
        let ids = copy
            .iter_all_attachments()
            .map(|a| a.id())
            .collect::<Vec<_>>();
        for id in ids {
            copy.attachment_mut(id).ok_or(LOSSY)?.remove();
        }
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replace_delete_restore_and_reopen_with_different_history_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("files.kdbx");
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        fs::write(
            &path,
            encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap(),
        )
        .unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        vault.put_attachment(id, "a.bin", b"one", false).unwrap();
        assert!(vault.put_attachment(id, "a.bin", b"two", false).is_err());
        vault.put_attachment(id, "a.bin", b"two", true).unwrap();
        vault.delete_attachment(id, "a.bin").unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert!(vault.attachments(id).is_empty());
        assert_eq!(vault.version_files(id, 1), [("a.bin".into(), 3)]);
        vault.restore_version(id, 1).unwrap();
        let vault = Vault::open(&path, "test").unwrap();
        let entry = vault.db.entry(id).unwrap();
        let file = entry.attachment_by_name("a.bin").unwrap();
        assert!(file.data.is_protected());
        assert_eq!(file.data.get(), b"one");
        let previous = entry.historical(2).unwrap();
        assert_eq!(
            previous.attachment_by_name("a.bin").unwrap().data.get(),
            b"two"
        );
        assert_eq!(vault.versions(id).len(), 4);
    }
    #[test]
    fn no_history_removes_gaps_without_renaming_remaining_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no-history.kdbx");
        let mut db = Database::new();
        db.meta.history_max_items = Some(0);
        let id = db.root_mut().add_entry().id();
        db.entry_mut(id)
            .unwrap()
            .add_attachment("first", Value::protected(vec![1]));
        db.entry_mut(id)
            .unwrap()
            .add_attachment("second", Value::unprotected(vec![2, 3]));
        fs::write(
            &path,
            encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap(),
        )
        .unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        vault.delete_attachment(id, "first").unwrap();
        let mut reopened = Vault::open(&path, "test").unwrap();
        assert_eq!(reopened.attachments(id), [("second".into(), 2)]);
        assert!(reopened.versions(id).is_empty());
        let entry = reopened.db.entry(id).unwrap();
        let file = entry.attachment_by_name("second").unwrap();
        assert_eq!(file.data.get(), &[2, 3]);
        assert!(!file.data.is_protected());
        reopened.write_key = None;
        assert!(reopened.delete_attachment(id, "second").is_err());
        assert!(reopened.put_attachment(id, "new", b"data", false).is_err());
    }
}
