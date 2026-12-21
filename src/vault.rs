use crate::{keys::Credentials, remote};
use base64::{Engine, engine::general_purpose::STANDARD};
use keepass::{
    Database, DatabaseKey,
    config::{DatabaseVersion, KdfConfig},
    db::{Entry, EntryId, fields::*},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempPath};
use zeroize::{ZeroizeOnDrop, Zeroizing};

mod aliases;
mod batch;
pub(crate) mod compat;
pub(crate) mod details;
pub(crate) mod files;
mod folders;
#[cfg(test)]
mod format_tests;
mod icons;
pub(crate) mod properties;
mod rekey;
pub(crate) mod rpc;
pub(crate) mod transaction;
pub(crate) mod url_copy;

type Result<T> = std::result::Result<T, &'static str>;
const GENERATOR: &str = "baseKeepass/1";
const HISTORY_ITEMS: isize = 10;
const HISTORY_BYTES: isize = 6 * 1024 * 1024;

pub(crate) fn apply_defaults(db: &mut Database) {
    db.meta.recyclebin_enabled.get_or_insert(true);
    db.meta.history_max_items.get_or_insert(HISTORY_ITEMS);
    db.meta.history_max_size.get_or_insert(HISTORY_BYTES);
}
const UNSUPPORTED: &str = "僅支援 KDBX 3.1 或 4 資料庫。";
const READ_ONLY: &str = "此資料庫為唯讀，無法寫入。";
const CONFLICT: &str = "資料庫已變更或無法存取。請確認檔案後重新解鎖。";
const WRITE_ERROR: &str = "無法儲存，請確認資料夾權限及可用空間。";
const MISSING: &str = "找不到這個項目。";
const LOSSY: &str = "無法完整保留資料庫內容，已停止寫入。";
const REQUIRES_41: &str = "變更含有 KDBX 4.1 專屬資料，無法寫入 4.0。請先用 KeePass 核對群組標籤、密碼品質檢查、圖示與自訂資料。";

#[derive(Debug, PartialEq)]
pub enum Commit {
    Saved(Option<EntryId>),
    Uploading,
}

struct Pending {
    upload: remote::Upload,
    candidate: Database,
    selected: Option<EntryId>,
}

enum Storage {
    Local([u8; 32]),
    Synchronizing([u8; 32]),
    Stale,
    Remote {
        identity: Option<[u8; 32]>,
        session: Option<remote::Session>,
        pending: Option<Box<Pending>>,
    },
}

#[derive(Clone, Default, ZeroizeOnDrop, PartialEq)]
pub struct Record {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
}

impl Record {
    fn from_entry(entry: &Entry) -> Self {
        let field = |key| entry.get(key).unwrap_or_default().to_owned();
        Self {
            title: field(TITLE),
            username: field(USERNAME),
            password: field(PASSWORD),
            url: field(URL),
            notes: field(NOTES),
        }
    }
}

pub struct Vault {
    pub path: PathBuf,
    db: Database,
    write_key: Option<DatabaseKey>,
    storage: Storage,
}

// KeePass 3.1 的 HeaderHash 存在 XML 中，轉存前須檢查原始外層檔頭。
fn legacy_header_ok(bytes: &[u8], xml: &[u8]) -> bool {
    use quick_xml::{Reader, events::Event};
    let mut end = 12;
    loop {
        let Some(&[kind, lo, hi]) = bytes.get(end..end + 3) else {
            return false;
        };
        end += 3 + usize::from(u16::from_le_bytes([lo, hi]));
        if end > bytes.len() {
            return false;
        }
        if kind == 0 {
            break;
        }
    }
    let expected = STANDARD.encode(Sha256::digest(&bytes[..end]));
    let mut reader = Reader::from_reader(xml);
    let mut found = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag)) if tag.name().as_ref() == "HeaderHash" => {
                if found
                    || !reader
                        .read_text(tag.name())
                        .is_ok_and(|s| s.trim() == expected)
                {
                    return false;
                }
                found = true;
            }
            Ok(Event::Eof) => return found,
            Err(_) => return false,
            _ => {}
        }
    }
}

impl Vault {
    pub(crate) fn auto_type_db(&self) -> &Database {
        &self.db
    }

    pub fn create<'a>(
        path: &Path,
        credentials: impl Into<Credentials<'a>>,
        confirmation: &str,
    ) -> Result<Self> {
        let credentials = credentials.into();
        credentials.confirm(confirmation)?;
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            return Err("請使用 .kdbx 副檔名。");
        }
        let mut db = Database::new();
        apply_defaults(&mut db);
        // PwDatabase.Clear/New 會在建立當下初始化這些欄位。若省略時間，
        // KeePass 重存副本時會填入其他值，兩邊就不能辨識為相同設定。
        let now = Some(crate::EntryTimes::now());
        let meta = &mut db.meta;
        meta.settings_changed = now;
        meta.database_name_changed = now;
        meta.database_description_changed = now;
        meta.default_username_changed = now;
        meta.master_key_changed = now;
        meta.master_key_change_rec = Some(-1);
        meta.master_key_change_force = Some(-1);
        meta.maintenance_history_days = Some(365);
        meta.memory_protection = Some(Default::default());
        meta.recyclebin_uuid = Some(Default::default());
        meta.recyclebin_changed = now;
        meta.entry_templates_group = Some(Default::default());
        meta.entry_templates_group_changed = now;
        meta.last_selected_group = Some(Default::default());
        meta.last_top_visible_group = Some(Default::default());
        db.config.kdf_config = KdfConfig::Argon2id {
            iterations: 3,
            memory: 64 * 1024 * 1024,
            parallelism: 4,
            version: Default::default(),
        };
        db.meta.generator = Some(GENERATOR.into());
        db.root_mut().name = "baseKeepass".into();
        db.root_mut().set_icon_builtin(49);
        Self::save_new(path, db, credentials.key()?)
    }

    fn save_new(path: &Path, db: Database, key: DatabaseKey) -> Result<Self> {
        let digest = persist(path, &db, &key, None)?;
        Ok(Self {
            path: path.into(),
            db,
            write_key: Some(key),
            storage: Storage::Local(digest),
        })
    }

    pub fn version(path: &Path) -> Option<DatabaseVersion> {
        Database::get_version(&mut File::open(path).ok()?).ok()
    }

    pub fn convert_legacy<'a>(
        source: &Path,
        destination: &Path,
        credentials: impl Into<Credentials<'a>>,
    ) -> Result<Self> {
        if !destination
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("kdbx"))
        {
            return Err("請使用 .kdbx 副檔名。");
        }
        if source == destination || destination.try_exists().unwrap_or(true) {
            return Err("請選擇新的檔名，轉存不能覆寫既有檔案。");
        }
        let bytes = fs::read(source).map_err(|_| "無法讀取原始資料庫。")?;
        let (mut db, key) = Self::parse(&bytes, credentials.into())?;
        if db.config.version != DatabaseVersion::KDB3(1) || !compatible_content(&db, &bytes, &key) {
            return Err("此檔案無法安全轉存為 KDBX 4.1，請以唯讀方式開啟。");
        }
        // 只調整封裝版本，保留密碼組合、加密方式及 KDF 設定。
        // save_new 會以同一金鑰重開、比對內容，再以禁止覆寫方式建立新檔。
        db.config.version = DatabaseVersion::KDB4(1);
        Self::save_new(destination, db, key)
    }

    pub fn open<'a>(path: &Path, credentials: impl Into<Credentials<'a>>) -> Result<Self> {
        let bytes = fs::read(path).map_err(|_| "無法讀取，請確認檔案位置及權限。")?;
        let (db, key) = Self::parse(&bytes, credentials.into())?;
        let editable = writable_file(path) && can_write(&db, &bytes, &key);
        Ok(Self {
            path: path.into(),
            db,
            write_key: editable.then_some(key),
            storage: Storage::Local(Sha256::digest(bytes).into()),
        })
    }

    pub fn open_remote<'a>(
        bytes: &[u8],
        credentials: impl Into<Credentials<'a>>,
        session: &mut Option<remote::Session>,
    ) -> Result<Self> {
        // 解鎖失敗保留原下載與連線，成功才接手寫入權限。
        let (db, key) = Self::parse(bytes, credentials.into())?;
        // 只有使用者同意相應版本寫回時，主畫面才傳入 session。
        let session = session.take().filter(|_| can_write(&db, bytes, &key));
        Ok(Self {
            path: PathBuf::new(),
            write_key: session.is_some().then_some(key),
            db,
            storage: Storage::Remote {
                identity: None,
                session,
                pending: None,
            },
        })
    }

    fn parse(bytes: &[u8], credentials: Credentials<'_>) -> Result<(Database, DatabaseKey)> {
        if !matches!(
            DatabaseVersion::parse(bytes),
            Ok(DatabaseVersion::KDB3(1) | DatabaseVersion::KDB4(_))
        ) {
            return Err(UNSUPPORTED);
        }
        let key = credentials.key()?;
        let mut db = Database::parse(bytes, key.clone())
            .map_err(|_| "主密碼或金鑰檔組合不符，或資料庫已損毀。")?;
        apply_defaults(&mut db);
        Ok((db, key))
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.storage, Storage::Remote { .. })
    }

    pub(crate) fn remote_identity(&self) -> Option<[u8; 32]> {
        match &self.storage {
            Storage::Remote { identity, .. } => *identity,
            _ => None,
        }
    }

    pub(crate) fn set_remote_identity(&mut self, fingerprint: Option<[u8; 32]>) {
        if let Storage::Remote { identity, .. } = &mut self.storage {
            *identity = fingerprint;
        }
    }

    pub fn group_path(&self, id: Option<EntryId>) -> String {
        let mut group = Some(
            id.and_then(|id| self.db.entry(id).map(|e| e.parent().id()))
                .unwrap_or_else(|| self.db.root().id()),
        );
        let mut names = Vec::new();
        while let Some(current) = group.and_then(|id| self.db.group(id)) {
            names.push(current.name.clone());
            group = current.parent().map(|g| g.id());
        }
        names.reverse();
        names.join(" / ")
    }

    pub fn read_only(&self) -> bool {
        self.write_key.is_none()
    }

    pub(crate) fn allows_plugins(&self) -> bool {
        !self.uploading() && !matches!(self.storage, Storage::Stale | Storage::Synchronizing(_))
    }

    pub(crate) fn invalidate(&mut self) {
        self.storage = Storage::Stale;
        self.write_key = None;
    }

    pub fn recycles(&self) -> bool {
        self.db.meta.recyclebin_enabled == Some(true)
    }

    pub(crate) fn login_ids(&self, origin: &str) -> Vec<EntryId> {
        if !self.allows_plugins() {
            return Vec::new();
        }
        let Some(root) = crate::visibility::root(&self.db) else {
            return Vec::new();
        };
        self.visible_ids()
            .into_iter()
            .filter(|&id| crate::visibility::matches(&self.db, root, id, origin))
            .collect()
    }

    pub(crate) fn login(&self, id: EntryId, origin: &str) -> Option<crate::Login> {
        if !self.allows_plugins()
            || !crate::visibility::matches(&self.db, crate::visibility::root(&self.db)?, id, origin)
        {
            return None;
        }
        let entry = self.db.entry(id)?;
        // 別名查詢僅回傳核准的來源，不揭露或改寫主網址。
        let url = entry
            .get_url()
            .filter(|url| crate::plugins::https_origin(url).as_deref() == Some(origin))
            .unwrap_or(origin);
        Some(crate::Login {
            id: id.uuid().simple().to_string(),
            url: url.into(),
            title: entry.get_title().unwrap_or_default().into(),
            username: entry.get_username().unwrap_or_default().into(),
            password: entry.get_password().unwrap_or_default().into(),
        })
    }

    pub(crate) fn manual_only(&self, id: EntryId) -> bool {
        self.db
            .entry(id)
            .is_none_or(|entry| crate::visibility::manual_only(&entry))
    }

    fn visible_ids(&self) -> Vec<EntryId> {
        let mut ids = Vec::new();
        let mut groups = vec![self.db.root().id()];
        while let Some(id) = groups.pop() {
            if Some(id.uuid()) == self.db.meta.recyclebin_uuid {
                continue;
            }
            if let Some(group) = self.db.group(id) {
                ids.extend(group.entry_ids());
                groups.extend(group.group_ids());
            }
        }
        ids
    }

    pub fn entry(&self, id: EntryId) -> Option<Record> {
        if !self.visible_ids().contains(&id) {
            return None;
        }
        self.db.entry(id).map(|entry| Record::from_entry(&entry))
    }

    pub fn search(&self, query: &str) -> Vec<(EntryId, String, String)> {
        let filter = query.trim().to_lowercase();
        let tag_only = filter
            .strip_prefix("tag:")
            .or_else(|| filter.strip_prefix("標籤:"));
        let tag = tag_only.unwrap_or(&filter).trim();
        let matches_tag = |s: &String| s.to_lowercase().contains(tag);
        self.visible_ids()
            .into_iter()
            .filter_map(|id| self.db.entry(id))
            .filter(|entry| {
                if filter.is_empty() {
                    return true;
                }
                // KeePass 快搜採用最接近項目的明確設定。瀏覽器授權另由
                // visibility::group_allowed 檢查，仍排除任一祖先禁止搜尋的項目。
                let ancestors = || {
                    std::iter::successors(Some(entry.parent()), |group| {
                        self.db.group(group.parent()?.id())
                    })
                };
                if ancestors().find_map(|g| g.enable_searching) == Some(false) {
                    return false;
                }
                tag_only.is_none()
                    && ([TITLE, USERNAME, URL, NOTES].iter().any(|field| {
                        entry
                            .get(field)
                            .is_some_and(|s| s.to_lowercase().contains(&filter))
                    }) || details::matches_extra(entry, &filter))
                    || entry.tags.iter().any(matches_tag)
                    || ancestors().any(|group| group.tags.iter().any(matches_tag))
            })
            .map(|entry| {
                (
                    entry.id(),
                    entry.get_title().unwrap_or_default().into(),
                    entry.get_username().unwrap_or_default().into(),
                )
            })
            .collect()
    }

    pub fn save(&mut self, id: Option<EntryId>, record: &Record) -> Result<Commit> {
        self.save_with_times(id, record, None)
    }

    pub fn entry_times(&self, id: EntryId) -> Option<crate::EntryTimes> {
        if self.read_only() || !self.visible_ids().contains(&id) {
            return None;
        }
        let entry = self.db.entry(id)?;
        let mut times = crate::EntryTimes::default();
        times.creation = entry.times.creation;
        times.last_modification = entry.times.last_modification;
        times.last_access = entry.times.last_access;
        Some(times)
    }

    pub fn save_with_times(
        &mut self,
        id: Option<EntryId>,
        record: &Record,
        times: Option<&crate::EntryTimes>,
    ) -> Result<Commit> {
        self.save_details(id, record, times, None, None)
    }

    pub(crate) fn save_details(
        &mut self,
        id: Option<EntryId>,
        record: &Record,
        times: Option<&crate::EntryTimes>,
        destination: Option<keepass::db::GroupId>,
        fields: Option<&[details::Field]>,
    ) -> Result<Commit> {
        self.save_edit(id, record, times, destination, fields, None)
    }

    pub(crate) fn save_edit(
        &mut self,
        id: Option<EntryId>,
        record: &Record,
        times: Option<&crate::EntryTimes>,
        destination: Option<keepass::db::GroupId>,
        fields: Option<&[details::Field]>,
        properties: Option<&properties::Properties>,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        if let Some(group) = destination {
            self.check_group(group)?;
        }
        if let Some(fields) = fields {
            details::validate_fields(fields)?;
        }
        if let Some(values) = properties {
            values.validate()?;
            let old = id.and_then(|id| self.db.entry(id));
            let original = old.as_ref().and_then(|e| e.autotype.as_ref());
            if original != values.autotype.as_ref()
                && (!original.is_none_or(crate::auto_type::editable)
                    || !values
                        .autotype
                        .as_ref()
                        .is_some_and(crate::auto_type::editable))
            {
                return Err("請保留原有進階設定，確認視窗名稱非空白且自動輸入序列受支援。");
            }
            let previous = id
                .and_then(|id| self.db.entry(id))
                .and_then(|e| e.override_url.clone());
            if previous != values.override_url
                && [previous.as_deref(), values.override_url.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|s| !properties::Properties::editable_override(s))
            {
                return Err("只能編輯不含命令與預留位置的 HTTPS 覆寫網址。");
            }
        }
        if record.title.trim().is_empty() {
            return Err("請輸入標題。");
        }
        for (value, message) in [
            (&record.username, "帳號可留空，但不能只含空白字元。"),
            (&record.url, "網址可留空，但不能只含空白字元。"),
            (&record.notes, "備註可留空，但不能只含空白字元。"),
        ] {
            if !value.is_empty() && value.trim().is_empty() {
                return Err(message);
            }
        }
        let mut db = self.db.clone();
        let saved = match id {
            Some(id) if self.visible_ids().contains(&id) => id,
            Some(_) => return Err(MISSING),
            None => db
                .group_mut(destination.unwrap_or_else(|| self.db.root().id()))
                .ok_or(MISSING)?
                .add_entry()
                .edit(|entry| {
                    entry.set_icon_builtin(0);
                    entry.autotype = Some(keepass::db::AutoType {
                        enabled: true,
                        ..Default::default()
                    });
                })
                .id(),
        };
        let protection = db.meta.memory_protection.clone().unwrap_or_default();
        let mut entry = db.entry_mut(saved).ok_or(MISSING)?;
        let urls = properties
            .and_then(|p| p.extra_urls.as_deref())
            .filter(|urls| aliases::read(&entry).ok().as_deref() != Some(*urls));
        let changed = self.db.entry(saved).is_some_and(|e| {
            urls.is_some()
                || Record::from_entry(&e) != *record
                || fields.is_some_and(|items| details::custom_fields(&e) != items)
                || properties.is_some_and(|values| values.differs(&e))
        });
        if changed {
            // 原版先保留舊版本，再修改欄位與最後修改時間。歷史依舊至新排列。
            remember_version(
                &mut entry,
                self.db.meta.history_max_items,
                self.db.meta.history_max_size,
            );
            advance(&mut entry.times.last_modification)?;
        }
        if let Some(fields) = fields {
            details::replace_fields(&mut entry, fields);
        }
        if let Some(urls) = urls {
            let old = self.db.entry(saved);
            if fields.is_some()
                && crate::visibility::ENTRY_CONFIGS.iter().any(|&name| {
                    old.as_ref().and_then(|e| e.fields.get(name)) != entry.fields.get(name)
                })
            {
                return Err("請分開儲存額外網址與 KeePassRPC 原始設定的變更。");
            }
            aliases::replace(&mut entry, urls)?;
        }
        if let Some(values) = properties {
            entry.tags.clone_from(&values.tags);
            entry.times.expires = values.expires;
            entry.times.expiry = values.expiry;
            entry.override_url.clone_from(&values.override_url);
            entry.autotype.clone_from(&values.autotype);
        }
        if let Some(group) = destination
            && entry.as_ref().parent().id() != group
        {
            entry.move_to(group).map_err(|_| MISSING)?;
            advance(&mut entry.times.location_changed)?;
        }
        for (field, value, protected) in [
            (TITLE, &record.title, protection.protect_title),
            (USERNAME, &record.username, protection.protect_username),
            (PASSWORD, &record.password, true),
            (URL, &record.url, protection.protect_url),
            (NOTES, &record.notes, protection.protect_notes),
        ] {
            let old = entry.fields.get(field);
            if id.is_some() && old.is_none() && value.is_empty() {
                continue;
            }
            if old.map_or(protected, |old| old.is_protected()) {
                entry.set_protected(field, value);
            } else {
                entry.set_unprotected(field, value);
            }
        }
        if let Some(times) = times {
            batch::validate_times(times)?;
            entry.times.creation = times.creation;
            if !changed
                || self
                    .db
                    .entry(saved)
                    .is_none_or(|old| old.times.last_modification != times.last_modification)
            {
                entry.times.last_modification = times.last_modification;
            }
            entry.times.last_access = times.last_access;
        }
        self.commit(db, Some(saved))
    }

    pub fn delete(&mut self, id: EntryId) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        if !self.visible_ids().contains(&id) {
            return Err(MISSING);
        }
        let mut db = self.db.clone();
        if self.recycles() {
            let bin = folders::ensure_bin(&mut db)?;
            let mut entry = db.entry_mut(id).ok_or(MISSING)?;
            entry.move_to(bin).map_err(|_| "無法移至資源回收筒。")?;
            advance(&mut entry.times.location_changed)?;
        } else {
            let entry = db.entry_mut(id).ok_or(MISSING)?;
            let mut deleted = entry
                .times
                .last_modification
                .max(entry.times.location_changed);
            advance(&mut deleted)?;
            entry.remove();
            db.deleted_objects.insert(id.uuid(), deleted);
        }
        self.commit(db, None)
    }

    fn commit(&mut self, mut db: Database, selected: Option<EntryId>) -> Result<Commit> {
        let key = self.write_key.as_ref().ok_or(READ_ONLY)?;
        if db.num_attachments() != 0 {
            // 歷史裁切後重建附件反向索引，避免已移除的舊版本仍留在檔案中。
            db.remove_unused_attachments();
        }
        match &mut self.storage {
            Storage::Stale | Storage::Synchronizing(_) => Err(CONFLICT),
            Storage::Local(digest) => {
                *digest = persist(&self.path, &db, key, Some(*digest))?;
                self.db = db;
                Ok(Commit::Saved(selected))
            }
            Storage::Remote {
                session, pending, ..
            } => {
                if pending.is_some() {
                    return Err("正在儲存，請稍候。");
                }
                let bytes = verified_bytes(&db, key)?;
                let upload = session.as_ref().ok_or(READ_ONLY)?.upload(bytes)?;
                *pending = Some(Box::new(Pending {
                    upload,
                    candidate: db,
                    selected,
                }));
                Ok(Commit::Uploading)
            }
        }
    }

    pub fn uploading(&self) -> bool {
        matches!(
            self.storage,
            Storage::Remote {
                pending: Some(_),
                ..
            }
        )
    }

    pub fn poll(&mut self) -> Option<Result<Commit>> {
        let Storage::Remote {
            session, pending, ..
        } = &mut self.storage
        else {
            return None;
        };
        let result = pending.as_mut()?.upload.poll()?;
        let saved = pending.take()?;
        Some(result.map(|updated| {
            if updated.is_none() {
                self.write_key = None;
            }
            *session = updated;
            self.db = saved.candidate;
            Commit::Saved(saved.selected)
        }))
    }
}

fn advance(time: &mut Option<chrono::NaiveDateTime>) -> Result<()> {
    let now = crate::EntryTimes::now();
    // KDBX 僅保留整秒。同秒再編輯時也要讓同步分辨版本，不接受偏離時鐘過大的時間。
    *time = Some(match *time {
        Some(previous) if previous > now + chrono::Duration::minutes(1) => {
            return Err("原有時間超前系統時間一分鐘以上，請先確認時鐘和項目時間。");
        }
        Some(previous) if previous >= now => previous + chrono::Duration::seconds(1),
        _ => now,
    });
    Ok(())
}

fn remember_version(
    entry: &mut keepass::db::EntryMut<'_>,
    limit: Option<isize>,
    max_size: Option<isize>,
) {
    let history = entry.history.take().unwrap_or_default();
    let mut next = keepass::db::History::default();
    next.add_entry(entry.clone());
    for old in history.get_entries().iter().rev() {
        next.add_entry(old.clone());
    }
    entry.history = Some(next);
    trim_history(entry, limit, max_size);
}

// 對應 KeePass 2.62 PwEntry.GetSize，字元按 .NET UTF-16 單元計算。
// 附件內容存於資料庫，需由 EntryRef 另行加計。
fn history_size(entry: &Entry) -> usize {
    use keepass::db::CustomDataValue;
    let units = |s: &str| s.encode_utf16().count();
    let mut bytes =
        276 + entry.fields.len() * 40 + entry.tags.len() * 8 + entry.custom_data.len() * 16;
    let mut chars = entry.override_url.as_deref().map_or(0, units);
    for (name, value) in &entry.fields {
        chars += units(name) + units(value);
    }
    for tag in &entry.tags {
        chars += units(tag);
    }
    if let Some(auto) = &entry.autotype {
        chars += auto.default_sequence.as_deref().map_or(0, units);
        bytes += auto.associations.len() * 24;
        for item in &auto.associations {
            chars += units(&item.window) + units(&item.sequence);
        }
    }
    for (name, item) in &entry.custom_data {
        chars += units(name)
            + match &item.value {
                Some(CustomDataValue::String(s)) => units(s),
                Some(CustomDataValue::Binary(data)) => data.len().div_ceil(3) * 4,
                None => 0,
            };
    }
    if let Some(history) = &entry.history {
        for old in history.get_entries() {
            bytes += 8 + history_size(old);
        }
    }
    bytes + chars * 2
}

pub(crate) fn trim_history(
    entry: &mut keepass::db::EntryMut<'_>,
    limit: Option<isize>,
    max_size: Option<isize>,
) {
    let sizes = compat::history_attachment_sizes(&entry.as_ref());
    trim_with_attachments(entry, limit, max_size, &sizes);
}

fn trim_with_attachments(
    entry: &mut Entry,
    limit: Option<isize>,
    max_size: Option<isize>,
    sizes: &[usize],
) {
    let Some(history) = &entry.history else {
        return;
    };
    let entries = history.get_entries();
    let count = usize::try_from(limit.unwrap_or(HISTORY_ITEMS)).unwrap_or(usize::MAX);
    let size = usize::try_from(max_size.unwrap_or(HISTORY_BYTES)).unwrap_or(usize::MAX);
    if entries.len() <= count && size == usize::MAX {
        return;
    }
    let mut oldest: Vec<_> = (0..entries.len()).collect();
    oldest.sort_by_key(|&i| entries[i].times.last_modification);
    let mut remove = entries.len().saturating_sub(count);
    if size != usize::MAX {
        let mut total = 0;
        for (position, &index) in oldest.iter().enumerate().skip(remove).rev() {
            total += history_size(&entries[index]) + sizes.get(index).copied().unwrap_or(0);
            if total > size {
                remove = position + 1;
                break;
            }
        }
    }
    if remove == 0 {
        return;
    }
    let mut keep = vec![true; entries.len()];
    for &i in &oldest[..remove] {
        keep[i] = false;
    }
    let mut next = keepass::db::History::default();
    for (i, old) in entries.iter().enumerate().rev() {
        if keep[i] {
            next.add_entry(old.clone());
        }
    }
    entry.history = Some(next);
}

fn writable_file(path: &Path) -> bool {
    // 以原子取代寫檔會讓硬連結指向不同版本。開啟與每次取代前都檢查。
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.permissions().readonly())
        && file_identity(path).is_some_and(|(_, links)| links == 1)
}

#[cfg(windows)]
pub(super) fn file_identity(path: &Path) -> Option<((u64, u64), u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = File::open(path).ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file 持有開啟的控制代碼，info 是可寫入且大小正確的結構。
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((
        (u64::from(info.dwVolumeSerialNumber), index),
        u64::from(info.nNumberOfLinks),
    ))
}

#[cfg(unix)]
pub(super) fn file_identity(path: &Path) -> Option<((u64, u64), u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some(((m.dev(), m.ino()), m.nlink()))
}

fn can_write(db: &Database, bytes: &[u8], key: &DatabaseKey) -> bool {
    matches!(db.config.version, DatabaseVersion::KDB4(0 | 1))
        && compatible_content(db, bytes, key)
        && verified_bytes(db, key).is_ok()
}

fn compatible_content(db: &Database, bytes: &[u8], key: &DatabaseKey) -> bool {
    db.config.public_custom_data.is_none()
        && db.meta.recyclebin_uuid != Some(db.root().id().uuid())
        && db
            .iter_all_attachments()
            .all(|a| a.entries(true).next().is_some())
        && db
            .iter_all_custom_icons()
            .all(|i| !i.id().uuid().is_nil() && !i.data.is_empty())
        && supported_xml(bytes, key, db)
}

// keepass 解析時可能忽略陌生 XML 欄位。僅在請求寫回時查驗原始結構，
// 避免跨過型別轉換後的 Database 相等檢查。明文 XML 只在此函式內保留。
fn supported_xml(bytes: &[u8], key: &DatabaseKey, db: &Database) -> bool {
    let Ok(xml) = Database::get_xml(&mut &bytes[..], key.clone()).map(Zeroizing::new) else {
        return false;
    };
    if db.config.version == DatabaseVersion::KDB3(1) && !legacy_header_ok(bytes, &xml) {
        return false;
    }
    compatible_fields(&xml, db)
}

fn compatible_fields(xml: &[u8], db: &Database) -> bool {
    use quick_xml::{Reader, events::Event};
    // 重複 Key 會被 HashMap 合併，需核對原始欄位數，包括每筆歷史與自訂資料。
    let mut fields = 0;
    let mut custom = db.meta.custom_data.len();
    for group in db.iter_all_groups() {
        custom += group.custom_data.len();
    }
    for entry in db.iter_all_entries() {
        fields += entry.fields.len();
        custom += entry.custom_data.len();
        if let Some(history) = &entry.history {
            for old in history.get_entries() {
                fields += old.fields.len();
                custom += old.custom_data.len();
            }
        }
    }
    let mut raw_fields = 0;
    let mut raw_custom = 0;
    let mut resources = compat::Resources::default();
    let mut reader = Reader::from_reader(xml);
    let mut stack = Vec::new();
    let mut text = None;
    reader.config_mut().expand_empty_elements = true;
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag)) => {
                let names = match stack.last().copied().unwrap_or("") {
                    "" => "KeePassFile",
                    "KeePassFile" => "Meta Root",
                    "Meta" => {
                        "Generator HeaderHash Binaries DatabaseName DatabaseNameChanged DatabaseDescription DatabaseDescriptionChanged DefaultUserName DefaultUserNameChanged MaintenanceHistoryDays Color MasterKeyChanged MasterKeyChangeRec MasterKeyChangeForce MemoryProtection CustomIcons RecycleBinEnabled RecycleBinUUID RecycleBinChanged EntryTemplatesGroup EntryTemplatesGroupChanged HistoryMaxItems HistoryMaxSize LastSelectedGroup LastTopVisibleGroup SettingsChanged CustomData"
                    }
                    "CustomIcons" => "Icon",
                    "Icon" => "UUID Data Name LastModificationTime",
                    "MemoryProtection" => {
                        "ProtectTitle ProtectUserName ProtectPassword ProtectURL ProtectNotes"
                    }
                    "CustomData" => "Item",
                    "Item" => "Key Value LastModificationTime",
                    "Root" => "Group DeletedObjects",
                    "Group" => {
                        "UUID Name Notes Tags IconID CustomIconUUID Times IsExpanded DefaultAutoTypeSequence EnableAutoType EnableSearching LastTopVisibleEntry CustomData PreviousParentGroup Group Entry"
                    }
                    "Entry" => {
                        "UUID IconID CustomIconUUID ForegroundColor BackgroundColor OverrideURL Tags Times String Binary AutoType History CustomData QualityCheck PreviousParentGroup"
                    }
                    "Times" => {
                        "LastModificationTime CreationTime LastAccessTime ExpiryTime Expires UsageCount LocationChanged"
                    }
                    "String" | "Binary" => "Key Value",
                    "AutoType" => "Enabled DataTransferObfuscation DefaultSequence Association",
                    "Association" => "Window KeystrokeSequence",
                    "History" => "Entry",
                    "DeletedObjects" => "DeletedObject",
                    "DeletedObject" => "UUID DeletionTime",
                    _ => return false,
                };
                let Some(name) = names
                    .split_ascii_whitespace()
                    .find(|name| *name == tag.name().as_ref())
                else {
                    return false;
                };
                if matches!(name, "Binaries" | "HeaderHash")
                    && db.config.version != DatabaseVersion::KDB3(1)
                {
                    return false;
                }
                if name == "Value" && stack.last() == Some(&"Binary") {
                    if !resources.reference(&tag) {
                        return false;
                    }
                } else if tag.attributes().any(|attr| {
                    !matches!(attr, Ok(a) if name == "Value" && stack.last() == Some(&"String") && a.key.as_ref() == "Protected")
                }) {
                    return false;
                }
                raw_fields += usize::from(name == "String");
                raw_custom += usize::from(name == "Item");
                let parent = stack.last().copied().unwrap_or("");
                if !resources.start(name, parent, &mut reader) {
                    return false;
                }
                if name == "IconID" || (name == "Key" && parent == "Binary") {
                    continue;
                }
                stack.push(name);
                text = None;
            }
            Ok(Event::End(_)) => {
                let name = stack.pop();
                if matches!(name, Some("Group" | "Entry")) && !resources.finish_icon() {
                    return false;
                }
                // cs_opt_string 會捨棄非空但僅含空白的字串（含歷史紀錄）。
                // 容器間的縮排不屬於欄位，只有純文字欄位需要檢查。
                if text.take() == Some(false)
                    && !matches!(
                        name,
                        Some(
                            "KeePassFile"
                                | "Meta"
                                | "Root"
                                | "Group"
                                | "Entry"
                                | "Times"
                                | "String"
                                | "History"
                                | "AutoType"
                                | "Association"
                                | "DeletedObjects"
                                | "DeletedObject"
                                | "CustomIcons"
                                | "Icon"
                                | "Binary"
                                | "Binaries"
                                | "CustomData"
                                | "Item"
                                | "MemoryProtection"
                        )
                    )
                {
                    return false;
                }
            }
            Ok(Event::Eof) => {
                return stack.is_empty()
                    && raw_fields == fields
                    && raw_custom == custom
                    && resources.matches(db);
            }
            Ok(Event::Text(value)) => *text.get_or_insert(false) |= !value.trim().is_empty(),
            Ok(Event::GeneralRef(value)) => {
                let Ok(decoded) = value.resolve_char_ref() else {
                    return false;
                };
                *text.get_or_insert(false) |= !decoded.is_some_and(char::is_whitespace);
            }
            Ok(Event::Decl(_)) => {}
            _ => return false,
        }
    }
}

fn encrypted(db: &Database, key: &DatabaseKey) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    db.save(&mut bytes, key.clone()).map_err(|err| match err {
        keepass::db::DatabaseSaveError::Kdbx41Required => REQUIRES_41,
        _ => "資料庫加密失敗。",
    })?;
    Ok(bytes)
}

fn verified_bytes(db: &Database, key: &DatabaseKey) -> Result<Vec<u8>> {
    let bytes = encrypted(db, key)?;
    let mut reopened = Database::parse(&bytes, key.clone()).map_err(|_| LOSSY)?;
    let stripped;
    let db = if db
        .iter_all_attachments()
        .any(|a| a.id().id() >= db.num_attachments())
    {
        stripped = files::verify_renumbered(db, &mut reopened)?;
        &stripped
    } else {
        db
    };
    if reopened != *db && db.num_custom_icons() != 0 {
        compat::verify_icons(db, &mut reopened)?;
    }
    if reopened != *db {
        verify_history_parents(db, &mut reopened)?;
    }
    if reopened != *db {
        return Err(LOSSY);
    }
    Ok(bytes)
}

// 移動項目後 keepass 的歷史快照仍指向舊群組。KDBX 的 History 沒有 Parent
// 欄位，重開時一律取項目的目前群組。逐項核對其餘欄位，再比對完整資料庫。
fn verify_history_parents(expected: &Database, reopened: &mut Database) -> Result<()> {
    for entry in expected.iter_all_entries() {
        let other = reopened.entry(entry.id()).ok_or(LOSSY)?;
        if entry.history == other.history {
            continue;
        }
        let count = entry.history.as_ref().ok_or(LOSSY)?.get_entries().len();
        if count != other.history.as_ref().ok_or(LOSSY)?.get_entries().len() {
            return Err(LOSSY);
        }
        for i in 0..count {
            let a = entry.historical(i).ok_or(LOSSY)?;
            let b = other.historical(i).ok_or(LOSSY)?;
            if a.id() != b.id()
                || a.fields != b.fields
                || a.autotype != b.autotype
                || a.tags != b.tags
                || a.times != b.times
                || a.custom_data != b.custom_data
                || a.icon() != b.icon()
                || a.foreground_color != b.foreground_color
                || a.background_color != b.background_color
                || a.override_url != b.override_url
                || a.quality_check != b.quality_check
                || !compat::same_attachments(&a, &b)
                || a.history != b.history
                || a.previous_parent().map(|g| g.id()) != b.previous_parent().map(|g| g.id())
                || b.parent().id() != entry.parent().id()
            {
                return Err(LOSSY);
            }
        }
        reopened
            .entry_mut(entry.id())
            .ok_or(LOSSY)?
            .history
            .clone_from(&entry.history);
    }
    Ok(())
}

fn persist(
    path: &Path,
    db: &Database,
    key: &DatabaseKey,
    previous: Option<[u8; 32]>,
) -> Result<[u8; 32]> {
    let bytes = verified_bytes(db, key)?;
    let tmp = stage(path, &bytes)?;
    if let Some(digest) = previous {
        let _guard = reserve(path)?;
        original(path, digest)?;
        tmp.persist(path).map_err(|_| WRITE_ERROR)?;
    } else {
        tmp.persist_noclobber(path).map_err(|err| {
            if err.error.kind() == std::io::ErrorKind::AlreadyExists {
                "檔案已存在，請換一個檔名。"
            } else {
                WRITE_ERROR
            }
        })?;
    }
    Ok(Sha256::digest(bytes).into())
}

fn stage(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut tmp = Builder::new()
        .prefix(".basekeepass-")
        .suffix(".tmp")
        .tempfile_in(path.parent().ok_or(WRITE_ERROR)?)
        .map_err(|_| WRITE_ERROR)?;
    tmp.write_all(bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| WRITE_ERROR)?;
    Ok(tmp)
}

fn reserve(path: &Path) -> Result<TempPath> {
    // Windows 無法取代已鎖定的原檔，使用同目錄的獨佔鎖定檔。
    let lock = path.with_added_extension("lock");
    File::create_new(&lock).map_err(|_| "無法建立鎖定檔，請確認其他視窗未在儲存。")?;
    TempPath::try_from_path(lock).map_err(|_| WRITE_ERROR)
}

fn original(path: &Path, digest: [u8; 32]) -> Result<Vec<u8>> {
    if !writable_file(path) {
        return Err(CONFLICT);
    }
    let bytes = fs::read(path).map_err(|_| CONFLICT)?;
    if Sha256::digest(&bytes)[..] != digest {
        return Err(CONFLICT);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::{CustomDataItem, CustomDataValue, Times};
    use tempfile::tempdir;

    fn config(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.into())),
            ..Default::default()
        }
    }

    #[test]
    fn quick_search_uses_nearest_explicit_setting_without_relaxing_browser_scope() {
        let mut db = Database::new();
        let parent = db.root_mut().add_group().id();
        db.group_mut(parent).unwrap().enable_searching = Some(false);
        db.group_mut(parent).unwrap().tags.push("inherited".into());
        let child = db.group_mut(parent).unwrap().add_group().id();
        let enabled = db.group_mut(child).unwrap().add_group().id();
        db.group_mut(enabled).unwrap().enable_searching = Some(true);
        let leaf = db.group_mut(enabled).unwrap().add_group().id();
        let ids = [parent, child, enabled, leaf].map(|group| {
            db.group_mut(group)
                .unwrap()
                .add_entry()
                .edit(|entry| {
                    entry.set_unprotected(TITLE, "result");
                    entry.set_unprotected(URL, "https://example.org/login");
                    entry.set_unprotected("Company", "workplace");
                    entry.set_protected("KPRPC JSON", r#"{"AltURLs":["office.example"]}"#);
                    entry.tags.push("direct".into());
                })
                .id()
        });
        let bytes = encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        assert_eq!(vault.search("").len(), 4);
        assert_eq!(vault.search("  ").len(), 4);
        for query in [
            "result",
            "example.org",
            "workplace",
            "office.example",
            "tag:direct",
            "tag:inherited",
            "標籤:inherited",
            "tag:",
        ] {
            let found = vault.search(query);
            assert_eq!(found.len(), 2);
            assert!(found.iter().all(|row| ids[2..].contains(&row.0)));
        }
        assert!(vault.login_ids("https://example.org").is_empty());
        assert!(vault.login_ids("https://office.example").is_empty());
    }

    #[test]
    fn search_includes_inherited_tags_but_excludes_passwords_and_recycled_entries() {
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        db.group_mut(group).unwrap().tags.push("工作".into());
        let id = db.group_mut(group).unwrap().add_group().add_entry().id();
        db.entry_mut(id).unwrap().tags.push("Example".into());
        db.entry_mut(id)
            .unwrap()
            .set_protected(PASSWORD, "secret-only");
        db.root_mut().add_entry().set_unprotected(TITLE, "Example");
        let bin = db.root_mut().add_group().id();
        db.meta.recyclebin_uuid = Some(bin.uuid());
        db.group_mut(bin)
            .unwrap()
            .add_entry()
            .tags
            .push("Example".into());
        let bytes = encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        assert_eq!(vault.search("example").len(), 2);
        for term in ["工作", "標籤:工作", "Tag:  EXAMPLE", "tag:xam"] {
            let rows = vault.search(term);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, id);
        }
        assert!(vault.search("secret-only").is_empty());
    }

    #[test]
    fn additional_urls_are_searchable_but_only_exact_https_origins_get_logins() {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let id = root.add_entry().edit(|e| {
            e.set_unprotected(URL, "https://primary.example/login");
            e.set_protected(PASSWORD, "password-only");
            e.set_protected("KPRPC JSON", r#"{"Version":1,"AltURLs":["nav.example.org","NAV.example.org","https://files.example.org/","http://plain.example.org:5001","192.0.2.12","vault.example.org:8443"],"FormFieldList":[{"Value":"hidden-value"}]}"#);
        }).id();
        let second = root.add_entry().edit(|e| {
            e.custom_data.insert("KeePassRPC JSON".into(), config(r#"{"version":2,"altUrls":["alias.example"],"authenticationMethods":["password"],"matcherConfigs":[{"matcherType":"Url"}],"fields":[],"behaviour":"NeverAutoFillNeverAutoSubmit"}"#));
        }).id();
        let bytes = encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap();
        let mut vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        for query in [
            "NAV.Exam",
            "https://files",
            "plain.example.org:5001",
            "192.0.2.12",
        ] {
            let rows = vault.search(query);
            assert_eq!(rows.len(), 1, "{query}");
            assert_eq!(rows[0].0, id);
        }
        for query in ["tag:nav", "hidden-value", "password-only", "AltURLs"] {
            assert!(vault.search(query).is_empty());
        }
        for origin in [
            "https://nav.example.org",
            "https://files.example.org",
            "https://192.0.2.12",
            "https://vault.example.org:8443",
        ] {
            assert_eq!(vault.login_ids(origin), [id]);
            assert_eq!(vault.login(id, origin).unwrap().url, origin);
        }
        assert_eq!(
            vault.login(id, "https://primary.example").unwrap().url,
            "https://primary.example/login"
        );
        assert!(!vault.rpc_simple(id));
        for origin in [
            "http://nav.example.org",
            "https://nav.example.org:8443",
            "https://nav.example.org.evil",
            "https://plain.example.org:5001",
            "https://vault.example.org",
        ] {
            assert!(vault.login_ids(origin).is_empty());
        }
        let alias = "https://alias.example";
        assert_eq!(vault.login_ids(alias), [second]);
        assert!(vault.manual_only(second));
        assert_eq!(vault.login(second, alias).unwrap().url, alias);
        vault.db.entry_mut(id).unwrap().set_protected(
            "KPRPC JSON",
            r#"{"altURLs":["work.example"],"matcherConfigs":[{"matcherType":"Url","extra":true}]}"#,
        );
        assert_eq!(vault.search("work.example")[0].0, id);
        assert!(vault.login_ids("https://work.example").is_empty());
        for extra in [
            r#"{"Hide":true}"#,
            r#"{"BlockedURLs":["https://alias.example"]}"#,
            r#"{"AltURLs":["other.example"]}"#,
            "broken",
        ] {
            vault
                .db
                .entry_mut(second)
                .unwrap()
                .set_protected("KPRPC JSON", extra);
            assert!(vault.login(second, alias).is_none());
            assert!(vault.login(second, "https://other.example").is_none());
        }
    }

    #[test]
    fn additional_fields_recognize_sensitive_words_not_substrings() {
        let mut db = Database::new();
        let regular = [
            "Shipping Address",
            "Shopping",
            "Monkey",
            "Hockey",
            "Hotpot",
            "MONKEY",
            "HOTPOT",
        ];
        let id = db
            .root_mut()
            .add_entry()
            .edit(|entry| {
                for name in regular {
                    entry.set_unprotected(name, format!("網站-{name}"));
                }
                for name in [
                    "PIN",
                    "PINCode",
                    "CardPIN",
                    "OTP",
                    "HOTP",
                    "TOTP",
                    "API-Key",
                    "ApiKey",
                    "動態密碼",
                    "網銀金鑰",
                    "網銀PIN",
                    "pin_code",
                    "Key",
                    "AccessToken",
                ] {
                    entry.set_unprotected(name, "private-only");
                }
            })
            .id();
        let bytes = encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        for name in regular {
            for term in [name.to_owned(), format!("網站-{name}")] {
                assert_eq!(
                    vault.search(&term).first().map(|row| row.0),
                    Some(id),
                    "{term}"
                );
            }
        }
        assert!(vault.search("private-only").is_empty());
    }

    #[test]
    fn additional_fields_limit_search_to_unprotected_text_without_granting_browser_access() {
        let mut db = Database::new();
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Plugin Site", "https://docs.example/");
                e.set_unprotected("KP2A_URL_1", "https://alternate.example/");
                e.set_unprotected("HIBPOfflineCheck", "正常檢查");
                e.set_unprotected("_etm_options_test", "one,two-hidden");
                e.set_unprotected("KeeAgent.Settings", "settings-hidden");
                e.custom_data
                    .insert("KeePassRPC.Config".into(), config("config-hidden"));
                e.set_unprotected("API-Key", "key-hidden");
                e.set_protected("Extra", "protected-hidden");
                e.set_unprotected("Options", r#"{"inner":"json-hidden"}"#);
                e.custom_data.insert("Company".into(), config("工作部門"));
                e.custom_data
                    .insert("AccessToken".into(), config("token-hidden"));
                e.custom_data.insert(
                    "Private".into(),
                    CustomDataItem {
                        value: Some(CustomDataValue::Binary(b"binary-hidden".to_vec())),
                        ..Default::default()
                    },
                );
            })
            .id();
        let bytes = encrypted(&db, &DatabaseKey::new().with_password("test")).unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        for term in [
            "docs.ex",
            "plugin site",
            "company",
            "部門",
            "alternate.ex",
            "正常檢查",
            "HIBPOfflineCheck",
        ] {
            assert_eq!(
                vault.search(term).first().map(|row| row.0),
                Some(id),
                "{term}"
            );
        }
        for term in ["hidden", "tag:docs", "extra", "accessToken"] {
            assert!(vault.search(term).is_empty());
        }
        assert!(vault.login_ids("https://docs.example").is_empty());
        assert!(vault.login_ids("https://alternate.example").is_empty());
    }

    #[test]
    fn legacy_transfer_requires_a_verified_header_and_new_destination() {
        let mut header =
            b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x03\x00\x00\x04\x00\r\n\r\n".to_vec();
        let check = STANDARD.encode(Sha256::digest(&header));
        let xml = format!("<Meta><HeaderHash>{check}</HeaderHash></Meta>");
        assert!(legacy_header_ok(&header, xml.as_bytes()));
        assert!(!legacy_header_ok(&header[..15], xml.as_bytes()));
        assert!(!legacy_header_ok(&header, b"<Meta/>"));
        header[15] ^= 1;
        assert!(!legacy_header_ok(&header, xml.as_bytes()));
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("source.kdbx");
        let new = dir.path().join("new.kdbx");
        fs::write(&old, &header).unwrap();
        fs::write(&new, b"existing").unwrap();
        assert!(Vault::convert_legacy(&old, &old, "test").is_err());
        assert!(Vault::convert_legacy(&old, &new, "test").is_err());
        assert_eq!(fs::read(&old).unwrap(), header);
        assert_eq!(fs::read(&new).unwrap(), b"existing");
    }

    #[test]
    fn remote_login_scope_is_rechecked_on_each_access() {
        let mut db = Database::new();
        const SITE: &str = "https://example.org";
        let mut root = db.root_mut();
        let outside = root.add_entry().edit(|e| e.set_unprotected(URL, SITE)).id();
        let mut home = root.add_group();
        let home_id = home.id();
        let mut child = home.add_group();
        child.enable_searching = Some(true);
        let id = child
            .add_entry()
            .edit(|e| {
                e.set_unprotected(TITLE, "範例");
                e.set_unprotected(URL, "https://example.org/login");
                e.set_protected(PASSWORD, "saved");
                e.set_protected(
                    "KPRPC JSON",
                    r#"{"Version":1,"Hide":false,"NeverAutoFill":true}"#,
                );
                e.custom_data.insert(
                    "KPRPC JSON".into(),
                    config(r#"{"Version":2,"MatcherConfigs":[{"MatcherType":2}]}"#),
                );
            })
            .id();
        let home = home_id.uuid().simple().to_string().to_ascii_uppercase();
        db.meta.custom_data.insert(
            "KeePassRPC.Config".into(),
            config(&format!(r#"{{"Version":3,"RootUUID":"{home}"}}"#)),
        );
        let key = DatabaseKey::new().with_password("test");
        let bytes = encrypted(&db, &key).unwrap();
        let mut vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        assert_eq!(vault.login_ids(SITE), [id]);
        assert_eq!(vault.login(id, SITE).unwrap().password, "saved");
        assert!(vault.manual_only(id));
        assert!(vault.login(outside, SITE).is_none());
        assert!(vault.login(id, "https://example.org:444").is_none());
        vault.db.meta.custom_data.clear();
        vault
            .db
            .meta
            .custom_data
            .insert("KeePassRPC.KeeFox.rootUUID".into(), config(&home));
        assert_eq!(vault.login_ids(SITE), [id]);
        let denied = |v: &Vault| {
            assert!(v.login_ids(SITE).is_empty());
            assert!(v.login(id, SITE).is_none());
        };
        vault.db.meta.entry_templates_group = Some(home_id.uuid());
        denied(&vault);
        vault.db.meta.entry_templates_group = None;
        vault.db.meta.recyclebin_uuid = Some(home_id.uuid());
        denied(&vault);
        vault.db.meta.recyclebin_uuid = None;
        vault.db.group_mut(home_id).unwrap().enable_searching = Some(false);
        denied(&vault);
        vault.db.group_mut(home_id).unwrap().enable_searching = None;
        let mut entry = vault.db.entry_mut(id).unwrap();
        entry.times.expires = Some(true);
        entry.times.expiry = Times::epoch();
        denied(&vault);
        let mut entry = vault.db.entry_mut(id).unwrap();
        entry.times.expires = Some(false);
        entry.set_protected("KPRPC JSON", r#"{"Hide":true}"#);
        denied(&vault);
        vault.db.entry_mut(id).unwrap().fields.remove("KPRPC JSON");
        assert!(!vault.manual_only(id));
        for rule in [
            r#"{"MatcherConfigs":[{"MatcherType":1}]}"#,
            r#"{"matcherConfigs":[{"matcherType":"Hide"}]}"#,
            r#"{"MatcherConfigs":[{"MatcherType":2},{"MatcherType":1}]}"#,
            r#"{"BlockedURLs":["https://example.org/login"]}"#,
            r#"{"Version":99}"#,
            r#"{"Hide":true,"Hide":false}"#,
            r#"{"unexpected":true}"#,
            "broken",
        ] {
            vault
                .db
                .entry_mut(id)
                .unwrap()
                .custom_data
                .insert("KPRPC JSON".into(), config(rule));
            denied(&vault);
        }
        vault.db.entry_mut(id).unwrap().custom_data.clear();
        assert_eq!(vault.login_ids(SITE), [id]);
        vault.db.meta.custom_data.insert(
            "KeePassRPC.Config".into(),
            config(r#"{"RootUUID":"invalid"}"#),
        );
        denied(&vault);
    }

    fn insert(vault: &mut Vault, record: &Record) -> EntryId {
        let Commit::Saved(Some(id)) = vault.save(None, record).unwrap() else {
            panic!("本機儲存未完成");
        };
        id
    }

    #[test]
    fn rejects_unknown_xml_collapsed_duplicate_keys_and_lossy_values() {
        let mut db = Database::new();
        db.root_mut().add_entry().set_unprotected("Test", "value");
        let check = |fields: &str| {
            let xml = format!(
                "<KeePassFile><Root><Group><Entry>{fields}</Entry></Group></Root></KeePassFile>"
            );
            compatible_fields(xml.as_bytes(), &db)
        };
        let field = "<String><Key>Test</Key><Value>value</Value></String>";
        assert!(check(field));
        assert!(!check(&field.repeat(2)));
        assert!(!check(&format!("{field}<Extension/>")));
        assert!(!check(&format!(
            "{field}<History><Entry>{field}</Entry></History>"
        )));
        for spaces in [" ", "　", "&#x20;", "\r\n &#10;"] {
            assert!(!check(&field.replace("value", spaces)));
        }
        for name in [USERNAME, PASSWORD, "自訂欄位"] {
            let mut db = Database::new();
            db.root_mut().add_entry().set_unprotected(name, " 　");
            let key = DatabaseKey::new().with_password("test");
            let bytes = encrypted(&db, &key).unwrap();
            let parsed = Database::parse(&bytes, key.clone()).unwrap();
            assert!(!supported_xml(&bytes, &key, &parsed));
        }
    }

    #[test]
    fn local_uses_keepass_defaults_but_honours_permanent_deletion_and_unlimited_history() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.kdbx");
        let new = Vault::create(&path, "test", "test").unwrap();
        assert!(new.recycles());
        assert_eq!(new.db.meta.history_max_items, Some(10));
        assert_eq!(new.db.meta.history_max_size, Some(6_291_456));
        assert!(new.db.meta.master_key_changed.is_some());
        assert_eq!(new.db.meta.master_key_change_force, Some(-1));
        assert_eq!(new.db.meta.master_key_change_rec, Some(-1));
        assert_eq!(new.db.meta.maintenance_history_days, Some(365));
        assert!(
            new.db
                .meta
                .memory_protection
                .as_ref()
                .unwrap()
                .protect_password
        );
        assert!(new.db.meta.recyclebin_uuid.unwrap().is_nil());
        assert!(new.db.meta.entry_templates_group.unwrap().is_nil());
        assert!(new.db == Vault::open(&path, "test").unwrap().db);
        let mut db = Database::new();
        let key = DatabaseKey::new().with_password("test");
        let id = db.root_mut().add_entry().id();
        fs::write(&path, encrypted(&db, &key).unwrap()).unwrap();
        let opened = Vault::open(&path, "test").unwrap();
        assert!(opened.recycles());
        assert_eq!(opened.db.meta.history_max_items, Some(10));
        assert_eq!(opened.db.meta.history_max_size, Some(6_291_456));
        db.meta.recyclebin_enabled = Some(false);
        db.meta.history_max_items = Some(-1);
        db.meta.history_max_size = Some(-1);
        fs::write(&path, encrypted(&db, &key).unwrap()).unwrap();
        let mut local = Vault::open(&path, "test").unwrap();
        assert!(!local.recycles());
        assert_eq!(local.db.meta.history_max_items, Some(-1));
        assert_eq!(local.db.meta.history_max_size, Some(-1));
        local.delete(id).unwrap();
        let deleted = Database::parse(&fs::read(path).unwrap(), key).unwrap();
        assert!(deleted.entry(id).is_none());
        assert!(
            deleted.deleted_objects[&id.uuid()] > db.entry(id).unwrap().times.last_modification
        );
    }

    #[test]
    fn keeps_newest_history_by_time_then_by_keepass_size() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_protected("X", "😀");
        entry.override_url = Some("a".into());
        entry.tags = vec!["b".into()];
        entry.custom_data.insert("C".into(), config("D"));
        entry.autotype = Some(keepass::db::AutoType {
            default_sequence: Some("E".into()),
            associations: vec![keepass::db::AutoTypeAssociation {
                window: "f".into(),
                sequence: "G".into(),
            }],
            ..Default::default()
        });
        // 276 固定 + 40 字串 + 8 標籤 + 16 自訂 + 24 自動輸入 + 10 個 UTF-16 單元。
        assert_eq!(history_size(&entry), 384);
        for second in [2, 1, 3] {
            entry.times.last_modification =
                Some(Times::epoch() + chrono::Duration::seconds(second));
            remember_version(&mut entry, Some(-1), Some(-1));
        }
        let retained = |entry: &Entry| {
            entry
                .history
                .as_ref()
                .unwrap()
                .get_entries()
                .iter()
                .map(|old| old.times.last_modification.unwrap().and_utc().timestamp())
                .collect::<Vec<_>>()
        };
        assert_eq!(retained(&entry), [2, 1, 3]);
        for (count, size) in [(2, -1), (-1, 768), (3, 769)] {
            let mut copy = entry.clone();
            trim_with_attachments(&mut copy, Some(count), Some(size), &[]);
            assert_eq!(retained(&copy), [2, 3]);
        }
        for (count, size) in [(0, -1), (-1, 0), (2, 383)] {
            let mut copy = entry.clone();
            trim_with_attachments(&mut copy, Some(count), Some(size), &[]);
            assert!(retained(&copy).is_empty());
        }
        trim_history(&mut entry, Some(2), Some(767));
        assert_eq!(retained(&entry), [3]);
        remember_version(&mut entry, None, Some(0));
        assert!(retained(&entry).is_empty());
    }

    #[test]
    fn edits_keepass_history_and_recycles_without_exposing_deleted_entries() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("recycle.kdbx");
        let mut db = Database::new();
        db.meta.generator = Some("KeePass".into());
        apply_defaults(&mut db);
        db.meta.recyclebin_enabled = Some(true);
        let mut root = db.root_mut();
        let mut home = root.add_group();
        let home_id = home.id();
        let id = home
            .add_entry()
            .edit(|entry| {
                entry.set_unprotected(TITLE, "網站");
                entry.set_unprotected(URL, "https://example.org");
                entry.set_protected(PASSWORD, "old");
                entry.set_protected("Custom", "keep");
            })
            .id();
        let old_time = db.entry(id).unwrap().times.last_modification;
        let key = DatabaseKey::new().with_password("test");
        fs::write(&path, encrypted(&db, &key).unwrap()).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert!(!vault.read_only() && vault.recycles());
        let mut record = vault.entry(id).unwrap();
        record.password = "new".into();
        vault.save(Some(id), &record).unwrap();
        let mut reopened = Vault::open(&path, "test").unwrap();
        assert!(!reopened.read_only());
        let edited = reopened.db.entry(id).unwrap();
        assert!(edited.times.last_modification > old_time);
        assert_eq!(edited.historical(0).unwrap().get_password(), Some("old"));
        assert_eq!(edited.parent().id(), home_id);
        let previous = edited.times.location_changed;
        reopened.delete(id).unwrap();
        let deleted = Vault::open(&path, "test").unwrap();
        assert!(!deleted.read_only());
        let moved = deleted.db.entry(id).unwrap();
        assert!(moved.times.location_changed > previous);
        assert_eq!(moved.previous_parent().unwrap().id(), home_id);
        assert_eq!(moved.historical(0).unwrap().get("Custom"), Some("keep"));
        assert_eq!(deleted.db.meta.generator.as_deref(), Some("KeePass"));
        assert_eq!(
            Some(moved.parent().id().uuid()),
            deleted.db.meta.recyclebin_uuid
        );
        assert!(!deleted.db.deleted_objects.contains_key(&id.uuid()));
        assert!(deleted.search("").is_empty());
        assert!(deleted.login_ids("https://example.org").is_empty());
        let merged = crate::sync::merge(&db, &deleted.db).unwrap().unwrap();
        assert_eq!(
            merged.db.entry(id).unwrap().parent().id(),
            moved.parent().id()
        );
        assert_eq!(
            merged.db.meta.recyclebin_uuid,
            deleted.db.meta.recyclebin_uuid
        );
        verified_bytes(&merged.db, &key).unwrap();
    }

    #[test]
    fn round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.kdbx");
        let mut vault = Vault::create(&path, "demo", "demo").unwrap();
        let mut record = Record::default();
        record.title = "範例".into();
        record.username = "user".into();
        record.password = "secret".into();
        record.url = "https://example.org".into();
        record.notes = "第一行\n第二行".into();
        let id = insert(&mut vault, &record);
        let mut reopened = Vault::open(&path, "demo").unwrap();
        assert!(reopened.entry(id).unwrap() == record);
        assert!(reopened.search("secret").is_empty());
        assert_eq!(reopened.search("USER").len(), 1);
        record.title = "修改".into();
        record.password.clear();
        reopened.save(Some(id), &record).unwrap();
        assert!(Vault::open(&path, "demo").unwrap().entry(id).unwrap() == record);
        reopened.delete(id).unwrap();
        assert!(Vault::open(&path, "demo").unwrap().search("").is_empty());
    }

    #[test]
    fn selected_times_survive_reopening_without_changing_other_metadata() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("times.kdbx");
        let mut vault = Vault::create(&path, "demo", "demo").unwrap();
        let mut record = Record::default();
        record.title = "測試".into();
        let id = insert(&mut vault, &record);
        let expiry = vault.db.entry(id).unwrap().times.expiry;
        let mut times = vault.entry_times(id).unwrap();
        times.creation = Some("2000-02-29T12:30:10".parse().unwrap());
        times.last_modification = Some("2010-03-20T00:00:30".parse().unwrap());
        times.last_access = Some("2019-05-30T20:22:10".parse().unwrap());
        vault
            .save_with_times(Some(id), &record, Some(&times))
            .unwrap();
        let mut reopened = Vault::open(&path, "demo").unwrap();
        assert_eq!(reopened.entry_times(id).unwrap(), times);
        assert_eq!(reopened.db.entry(id).unwrap().times.expiry, expiry);
        let before = fs::read(&path).unwrap();
        times.creation = Some("0000-01-01T00:00:00".parse().unwrap());
        assert!(
            reopened
                .save_with_times(Some(id), &record, Some(&times))
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn rejects_whitespace_only_optional_fields_without_trimming_values() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("whitespace.kdbx");
        let mut vault = Vault::create(&path, "demo", "demo").unwrap();
        let mut record = Record::default();
        record.title = "範例".into();
        record.password = " 　".into();
        let id = insert(&mut vault, &record);
        assert!(Vault::open(&path, "demo").unwrap().entry(id).unwrap() == record);
        let original = fs::read(&path).unwrap();
        record.username = " ".into();
        assert!(vault.save(Some(id), &record).is_err());
        record.username = " 使用者 ".into();
        record.url = "　".into();
        assert!(vault.save(Some(id), &record).is_err());
        record.url = " https://example.org ".into();
        record.notes = "\n".into();
        assert!(vault.save(Some(id), &record).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        record.notes = "\n 說明　\n".into();
        vault.save(Some(id), &record).unwrap();
        assert!(Vault::open(&path, "demo").unwrap().entry(id).unwrap() == record);
    }

    #[test]
    fn refuses_invalid_credentials_overwrite_and_stale_save() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("守護.kdbx");
        assert!(Vault::create(&path, " ", " ").is_err());
        assert!(Vault::create(&path, "demo", "other").is_err());
        assert!(!path.exists());
        let mut vault = Vault::create(&path, "demo", "demo").unwrap();
        let original = fs::read(&path).unwrap();
        assert!(Vault::create(&path, "other", "other").is_err());
        assert!(Vault::open(&path, "wrong").is_err());
        let mut record = Record::default();
        assert!(vault.save(None, &record).is_err());
        record.title = "範例".into();
        let lock = path.with_added_extension("lock");
        File::create_new(&lock).unwrap();
        assert!(vault.save(None, &record).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(lock).unwrap();
        fs::write(&path, b"external change").unwrap();
        assert_eq!(vault.save(None, &record), Err(CONFLICT));
        assert!(vault.search("").is_empty());
        assert_eq!(fs::read(&path).unwrap(), b"external change");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn read_only_files_block_writes_and_skip_recycled_groups() {
        let dir = tempdir().unwrap();
        let key = DatabaseKey::new().with_password("demo");
        let mut db = Database::new();
        db.root_mut().name = "baseKeepass".into();
        let id = db
            .root_mut()
            .add_entry()
            .edit(|entry| {
                entry.set_unprotected(TITLE, "範例");
                entry.set_unprotected(USERNAME, "user");
                entry.set_protected(PASSWORD, "secret");
                entry.set_unprotected(URL, "https://example.org");
                entry.set_unprotected(NOTES, "測試");
            })
            .id();
        for name in ["foreign.kdbx", "nested.kdbx"] {
            let mut recycled = None;
            if name == "nested.kdbx" {
                db.meta.generator = Some(GENERATOR.into());
                db.root_mut()
                    .add_group()
                    .add_group()
                    .add_entry()
                    .set_unprotected(TITLE, "子群組");
                let mut root = db.root_mut();
                let mut bin = root.add_group();
                recycled = Some(
                    bin.add_group()
                        .add_entry()
                        .edit(|e| e.set_unprotected(TITLE, "回收項目"))
                        .id(),
                );
                db.meta.recyclebin_uuid = Some(bin.id().uuid());
                db.entry_mut(id)
                    .unwrap()
                    .add_attachment("demo", keepass::db::Value::protected(vec![1, 2, 3]));
            }
            let path = dir.path().join(name);
            db.save(&mut File::create(&path).unwrap(), key.clone())
                .unwrap();
            let original = fs::read(&path).unwrap();
            let permissions = fs::metadata(&path).unwrap().permissions();
            let mut read_only = permissions.clone();
            read_only.set_readonly(true);
            fs::set_permissions(&path, read_only).unwrap();
            let mut vault = Vault::open(&path, "demo").unwrap();
            fs::set_permissions(&path, permissions).unwrap();
            assert!(vault.read_only());
            assert!(vault.entry_times(id).is_none());
            assert_eq!(
                vault.save_with_times(
                    Some(id),
                    &Record::default(),
                    Some(&crate::EntryTimes::default())
                ),
                Err(READ_ONLY)
            );
            let record = vault.entry(id).unwrap();
            assert_eq!(record.password, "secret");
            if let Some(recycled) = recycled {
                assert_eq!(vault.search("").len(), 2);
                assert_eq!(vault.search("子群組").len(), 1);
                assert!(vault.search("回收項目").is_empty());
                assert!(vault.entry(recycled).is_none());
            }
            assert_eq!(vault.save(None, &record), Err(READ_ONLY));
            assert_eq!(vault.save(Some(id), &record), Err(READ_ONLY));
            assert_eq!(vault.delete(id), Err(READ_ONLY));
            assert_eq!(fs::read(&path).unwrap(), original);
        }
    }
}
