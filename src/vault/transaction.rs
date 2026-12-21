//! 兩份資料庫無法跨 HTTP 與本機檔案形成單一交易。先暫存、備份，再條件寫回。
use super::{
    CONFLICT, REQUIRES_41, Result, Storage, Vault, can_write, original, reserve, stage,
    verified_bytes,
};
use crate::{remote, sync};
use keepass::{Database, config::DatabaseVersion};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::{NamedTempFile, TempPath};

pub(crate) const PARTIAL: &str =
    "遠端已更新，但本機未寫入。已暫停本機編輯，請確認備份並重新開啟本機檔。";
const BACKUP: &str = "無法建立完整的加密備份，已停止同步，兩端均未寫入。";

pub(crate) struct Preview {
    pub summary: String,
    path: PathBuf,
    digest: [u8; 32],
    local: Database,
    remote: Database,
    downloaded: Vec<u8>,
    session: remote::Session,
}

pub(crate) struct Transfer {
    pub backups: PathBuf,
    upload: remote::Upload,
    path: PathBuf,
    digest: [u8; 32],
    candidate: Database,
    next_digest: [u8; 32],
    staged: Option<NamedTempFile>,
    _lock: TempPath,
}

fn preserve_settings(candidate: &mut Database, source: &Database) {
    candidate.config = source.config.clone();
    candidate.meta.generator.clone_from(&source.meta.generator);
    let exists = |uuid: &_| candidate.iter_all_groups().any(|g| g.id().uuid() == *uuid);
    let selected = source.meta.last_selected_group.filter(exists);
    let top = source.meta.last_top_visible_group.filter(exists);
    candidate.meta.last_selected_group = selected;
    candidate.meta.last_top_visible_group = top;
}

fn backup(path: &Path, local: &[u8], remote: &[u8]) -> Result<PathBuf> {
    let dir = tempfile::Builder::new()
        .prefix("basekeepass-sync-")
        .rand_bytes(16)
        .tempdir_in(path.parent().ok_or(BACKUP)?)
        .map_err(|_| BACKUP)?;
    for (name, data) in [("local.kdbx", local), ("remote.kdbx", remote)] {
        let out = dir.path().join(name);
        let mut file = File::create_new(&out).map_err(|_| BACKUP)?;
        file.write_all(data)
            .and_then(|_| file.sync_all())
            .map_err(|_| BACKUP)?;
        if fs::read(&out).map_err(|_| BACKUP)? != data {
            return Err(BACKUP);
        }
    }
    Ok(dir.keep())
}

impl Vault {
    pub(crate) fn local_is_current(&self) -> bool {
        self.local_digest()
            .is_ok_and(|digest| original(&self.path, digest).is_ok())
    }

    fn local_digest(&self) -> Result<[u8; 32]> {
        match self.storage {
            Storage::Local(digest) if !self.read_only() => Ok(digest),
            _ => Err("只有可寫入的本機資料庫才能與網址同步。"),
        }
    }

    pub(crate) fn preview_sync(
        &self,
        downloaded: Vec<u8>,
        session: remote::Session,
    ) -> Result<Option<Preview>> {
        let digest = self.local_digest()?;
        original(&self.path, digest)?;
        let key = self.write_key.as_ref().ok_or(CONFLICT)?;
        if !session.matches_download(&downloaded) {
            return Err("下載資料與伺服器版本不符，請重新下載。");
        }
        match DatabaseVersion::parse(&downloaded) {
            Ok(DatabaseVersion::KDB4(0 | 1)) => {}
            _ => return Err("同步需要 KDBX 4.0 或 4.1 的遠端資料庫。"),
        }
        let mut other = Database::parse(&downloaded, key.clone())
            .map_err(|_| "無法解鎖另一份副本，請確認兩份檔案使用相同的主密碼與金鑰檔組合。")?;
        super::apply_defaults(&mut other);
        if !can_write(&other, &downloaded, key) {
            return Err("無法完整保留遠端資料庫的內容，不能同步。");
        }
        let Some(mut merged) = sync::merge(&self.db, &other)? else {
            return Ok(None);
        };
        if (self.db.config.version == DatabaseVersion::KDB4(0)
            || other.config.version == DatabaseVersion::KDB4(0))
            && merged.db.requires_kdbx41()
        {
            return Err(REQUIRES_41);
        }
        let mut remote = merged.db.clone();
        preserve_settings(&mut merged.db, &self.db);
        preserve_settings(&mut remote, &other);
        Ok(Some(Preview {
            summary: merged.summary,
            path: self.path.clone(),
            digest,
            local: merged.db,
            remote,
            downloaded,
            session,
        }))
    }

    pub(crate) fn begin_sync(&mut self, preview: Preview) -> Result<Transfer> {
        let digest = self.local_digest()?;
        if preview.path != self.path || preview.digest != digest {
            return Err(CONFLICT);
        }
        let guard = reserve(&self.path)?;
        let key = self.write_key.as_ref().ok_or(CONFLICT)?;
        let local_bytes = verified_bytes(&preview.local, key)?;
        let remote_bytes = verified_bytes(&preview.remote, key)?;
        let staged = stage(&self.path, &local_bytes)?;
        let before = original(&self.path, digest)?;
        let backups = backup(&self.path, &before, &preview.downloaded)?;
        original(&self.path, digest)?;
        let upload = preview.session.upload(remote_bytes)?;
        self.storage = Storage::Synchronizing(digest);
        Ok(Transfer {
            backups,
            upload,
            path: self.path.clone(),
            digest,
            candidate: preview.local,
            next_digest: Sha256::digest(local_bytes).into(),
            staged: Some(staged),
            _lock: guard,
        })
    }

    pub(crate) fn poll_sync(&mut self, transfer: &mut Transfer) -> Option<Result<()>> {
        let result = transfer.upload.poll()?;
        let current = transfer.path == self.path
            && matches!(self.storage, Storage::Synchronizing(digest) if digest == transfer.digest)
            && original(&self.path, transfer.digest).is_ok();
        if let Err(message) = result {
            self.invalidate();
            return Some(Err(message));
        }
        let installed = current
            && transfer.staged.take().is_some_and(|file| {
                original(file.path(), transfer.next_digest).is_ok()
                    && original(&self.path, transfer.digest).is_ok()
                    && file.persist(&self.path).is_ok()
            });
        if !installed {
            self.invalidate();
            return Some(Err(PARTIAL));
        }
        std::mem::swap(&mut self.db, &mut transfer.candidate);
        self.storage = Storage::Local(transfer.next_digest);
        Some(Ok(()))
    }
}
