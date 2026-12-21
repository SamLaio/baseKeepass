use super::*;

impl Vault {
    pub(crate) fn rekey(
        &mut self,
        old: Credentials<'_>,
        new: Credentials<'_>,
        confirmation: &str,
    ) -> Result<PathBuf> {
        let Storage::Local(digest) = self.storage else {
            return Err("只可變更本機可寫入資料庫的主金鑰。");
        };
        if self.read_only() {
            return Err(READ_ONLY);
        }
        new.confirm(confirmation)?;
        let old_key = old.key()?;
        let key = new.key()?;
        let _guard = reserve(&self.path)?;
        let before = original(&self.path, digest)?;
        Database::parse(&before, old_key.clone())
            .map_err(|_| "目前的主密碼或金鑰檔組合不正確。")?;
        if key == old_key {
            return Err("新主金鑰和目前的主金鑰相同。");
        }
        let mut updated = self.db.clone();
        advance(&mut updated.meta.master_key_changed)?;
        let bytes = verified_bytes(&updated, &key)?;
        let replacement = stage(&self.path, &bytes)?;
        // 避免選定的金鑰檔在等待加密期間遭替換或移除。
        if new.file.is_some() && new.key()? != key {
            return Err("新金鑰檔已變更，請重新確認。");
        }
        let mut backup = Builder::new()
            .prefix("basekeepass-key-backup-")
            .suffix(".kdbx")
            .tempfile_in(self.path.parent().ok_or(WRITE_ERROR)?)
            .map_err(|_| WRITE_ERROR)?;
        backup
            .write_all(&before)
            .and_then(|_| backup.as_file().sync_all())
            .map_err(|_| WRITE_ERROR)?;
        original(&self.path, digest)?;
        let (_, backup_path) = backup.keep().map_err(|_| WRITE_ERROR)?;
        replacement.persist(&self.path).map_err(|_| WRITE_ERROR)?;
        self.db = updated;
        self.write_key = Some(key);
        self.storage = Storage::Local(Sha256::digest(&bytes).into());
        Ok(backup_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::Value;

    #[test]
    fn rekey_authenticates_current_file_retains_metadata_and_old_encrypted_backup() {
        for minor in [0, 1] {
            check_rekey(minor);
        }
    }

    fn check_rekey(minor: u16) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.kdbx");
        let file = dir.path().join("test.key");
        fs::write(&file, [42; 32]).unwrap();
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(minor);
        let id = db.root_mut().add_entry().id();
        db.entry_mut(id)
            .unwrap()
            .add_attachment("data", Value::protected(vec![1, 2, 3]));
        let old = Credentials::from("old");
        let new = Credentials {
            password: Some("new"),
            file: Some(&file),
        };
        let original = encrypted(&db, &old.key().unwrap()).unwrap();
        fs::write(&path, &original).unwrap();
        let mut vault = Vault::open(&path, old).unwrap();
        assert!(vault.rekey("wrong".into(), new, "new").is_err());
        assert!(vault.rekey(old, new, "mismatch").is_err());
        assert!(vault.rekey(old, old, "old").is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        let backup = vault.rekey(old, new, "new").unwrap();
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert!(Vault::open(&backup, old).is_ok());
        assert!(Vault::open(&path, old).is_err());
        assert!(Vault::open(&path, "new").is_err());
        let reopened = Vault::open(&path, new).unwrap();
        assert_eq!(reopened.db.config, db.config);
        assert_eq!(reopened.attachments(id), [("data".into(), 3)]);
        assert!(reopened.db.meta.master_key_changed.is_some());
        let key_only = Credentials {
            password: None,
            file: Some(&file),
        };
        let second = vault.rekey(new, key_only, "").unwrap();
        assert_ne!(second, backup);
        assert_eq!(Vault::open(&path, key_only).unwrap().db.config, db.config);
        fs::write(&path, &original).unwrap();
        assert_eq!(vault.rekey(key_only, new, "new").unwrap_err(), CONFLICT);
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}
