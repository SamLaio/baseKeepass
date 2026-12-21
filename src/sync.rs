//! 比照 KeePass 的同步模式，先合併 UUID、內容和位置，再處理刪除紀錄。
//! 這裡只產生預覽副本。寫回時由呼叫端分別套回兩端原有的加密設定。
use keepass::{
    Database,
    config::DatabaseVersion,
    db::{Entry, Group, GroupId, History, Meta, Times},
};
use std::collections::{BTreeMap, HashSet};
mod attachments;

type Result<T> = std::result::Result<T, &'static str>;
const SETTINGS: &str = "兩份資料庫的保護、歷史或其他重要設定不一致。請先用 KeePass 核對。";
const CONFLICT: &str = "兩份資料庫在相同時間有不同內容或移動位置。請先確認並重新儲存要保留的版本。";
const INVALID: &str = "同步需要完整的物件識別碼、時間及歷史紀錄。請先用 KeePass 檢查兩份資料庫。";
const UNSAFE: &str = "無法安全合併兩份資料庫。請先用 KeePass 檢查群組、移動與版本衝突。";
const ATTACHMENTS: &str = "無法確認附件內容、保護狀態或歷史參照。請先使用 KeePass 核對附件。";
const ICONS: &str = "自訂圖示的內容、屬性或刪除紀錄互相衝突。請先使用 KeePass 核對圖示。";
const SCOPE: &str =
    "兩份資料庫的回收筒、範本或搜尋範圍有衝突。為避免顯示隱藏項目，請先用 KeePass 核對。";

pub(crate) struct Merged {
    pub db: Database,
    pub summary: String,
}

fn check_meta(a: &Meta, b: &Meta) -> Result<()> {
    for key in ["KeePassRPC.Config", "KeePassRPC.KeeFox.rootUUID"] {
        if a.custom_data.get(key).map(|v| &v.value) != b.custom_data.get(key).map(|v| &v.value) {
            return Err(SCOPE);
        }
    }
    if a.master_key_change_force != b.master_key_change_force
        || a.master_key_change_rec != b.master_key_change_rec
        || a.master_key_changed != b.master_key_changed
        || a.memory_protection != b.memory_protection
        || a.maintenance_history_days != b.maintenance_history_days
        || a.history_max_items != b.history_max_items
        || a.history_max_size != b.history_max_size
    {
        return Err(SETTINGS);
    }
    if (a.database_name_changed == b.database_name_changed && a.database_name != b.database_name)
        || (a.database_description_changed == b.database_description_changed
            && a.database_description != b.database_description)
        || (a.default_username_changed == b.default_username_changed
            && a.default_username != b.default_username)
        || (a.settings_changed == b.settings_changed && a.color != b.color)
        || (a.recyclebin_changed == b.recyclebin_changed
            && (a.recyclebin_uuid != b.recyclebin_uuid
                || a.recyclebin_enabled != b.recyclebin_enabled))
        || (a.entry_templates_group_changed == b.entry_templates_group_changed
            && a.entry_templates_group != b.entry_templates_group)
    {
        return Err(CONFLICT);
    }
    for (key, item) in &a.custom_data {
        if let Some(other) = b.custom_data.get(key)
            && item != other
            && item.last_modification_time == other.last_modification_time
            && (item.last_modification_time.is_some() || a.settings_changed == b.settings_changed)
        {
            return Err(CONFLICT);
        }
    }
    Ok(())
}

// 兩端可能各自建立了回收筒或範本群組。僅採較新的 UUID 會把另一邊的項目公開。
fn check_scope(before: &Database, merged: &Database) -> Result<()> {
    for (original, selected) in [
        (before.meta.recyclebin_uuid, merged.meta.recyclebin_uuid),
        (
            before.meta.entry_templates_group,
            merged.meta.entry_templates_group,
        ),
    ] {
        if let Some(id) = original.map(GroupId::from_uuid)
            && original != selected
            && before.group(id).is_some()
            && merged.group(id).is_some()
        {
            return Err(SCOPE);
        }
    }
    if before.iter_all_groups().any(|g| {
        g.enable_searching == Some(false)
            && merged
                .group(g.id())
                .is_some_and(|new| new.enable_searching != Some(false))
    }) {
        return Err(SCOPE);
    }
    Ok(())
}

// 移動位置和欄位內容可能分別取自不同副本。組合後可供瀏覽器查詢的項目，
// 必須在同一份原始副本中已可查詢，且完整等同於會交給瀏覽器的登入資料。
// 即使來源相同，也不能把隱藏群組獨有的新密碼或網址路徑變成可見。
fn check_browser_scope(local: &Database, remote: &Database, merged: &Database) -> Result<()> {
    use crate::visibility;

    let Some(root) = visibility::root(merged) else {
        return Ok(());
    };
    let originals = [local, remote].map(|db| (db, visibility::root(db)));
    for entry in merged.iter_all_entries() {
        let id = entry.id();
        let mut unchecked = visibility::origins(merged, root, id);
        for (db, scope) in originals {
            if unchecked.is_empty() {
                break;
            }
            if let Some(scope) = scope
                && let Some(old) = db.entry(id)
                && old.get_url() == entry.get_url()
                && old.get_title() == entry.get_title()
                && old.get_username() == entry.get_username()
                && old.get_password() == entry.get_password()
                && (!visibility::manual_only(&old) || visibility::manual_only(&entry))
            {
                let known = visibility::origins(db, scope, id);
                unchecked.retain(|origin| !known.contains(origin));
            }
        }
        if !unchecked.is_empty() {
            return Err(SCOPE);
        }
    }
    Ok(())
}

fn validate(db: &Database) -> Result<()> {
    if !matches!(db.config.version, DatabaseVersion::KDB4(0 | 1))
        || db.config.public_custom_data.is_some()
    {
        return Err(UNSAFE);
    }
    let mut ids = HashSet::new();
    for (id, modified) in db
        .iter_all_groups()
        .map(|g| (g.id().uuid(), g.times.last_modification))
        .chain(
            db.iter_all_entries()
                .map(|e| (e.id().uuid(), e.times.last_modification)),
        )
        .chain(db.deleted_objects.iter().map(|(&uuid, &time)| (uuid, time)))
    {
        if id.is_nil() || modified.is_none() || !ids.insert(id) {
            return Err(INVALID);
        }
    }
    for icon in db.iter_all_custom_icons() {
        if icon.data.is_empty() || icon.id().uuid().is_nil() || !ids.insert(icon.id().uuid()) {
            return Err(ICONS);
        }
    }
    for e in db.iter_all_entries() {
        if history(&e).iter().any(|v| {
            v.id() != e.id() || v.times.last_modification.is_none() || !history(v).is_empty()
        }) {
            return Err(INVALID);
        }
    }
    Ok(())
}

// keepass 的圖示相等檢查包含記憶體中的反向索引，且缺少修改時間會出現警告。
// 只在已比對所有持久化欄位的工作副本中統一這兩項，合併後還原時間。
fn prepare_icons(left: &mut Database, right: &mut Database) -> Result<()> {
    for (a, b) in [(&*left, &*right), (&*right, &*left)] {
        if a.num_custom_icons() == 0 {
            continue;
        }
        let objects = b
            .iter_all_entries()
            .map(|e| e.id().uuid())
            .chain(b.iter_all_groups().map(|g| g.id().uuid()))
            .collect::<HashSet<_>>();
        for icon in a.iter_all_custom_icons() {
            let uuid = icon.id().uuid();
            if b.deleted_objects.contains_key(&uuid) || objects.contains(&uuid) {
                return Err(ICONS);
            }
        }
    }
    let ids: Vec<_> = left.iter_all_custom_icons().map(|i| i.id()).collect();
    for id in ids {
        let Some(mut other) = right.custom_icon_mut(id) else {
            continue;
        };
        let mut icon = left.custom_icon_mut(id).ok_or(ICONS)?;
        if icon.data != other.data
            || icon.name != other.name
            || icon.last_modification_time != other.last_modification_time
        {
            return Err(ICONS);
        }
        icon.last_modification_time.get_or_insert_with(Times::epoch);
        *other = icon.clone();
    }
    Ok(())
}

fn same_times(a: &Times, b: &Times) -> bool {
    a.creation == b.creation && a.expires == b.expires && a.expiry == b.expiry
}

fn same_entry(a: &Entry, b: &Entry) -> bool {
    a.fields == b.fields
        && a.autotype == b.autotype
        && a.tags == b.tags
        && a.custom_data == b.custom_data
        && a.icon() == b.icon()
        && a.foreground_color == b.foreground_color
        && a.background_color == b.background_color
        && a.override_url == b.override_url
        && a.quality_check == b.quality_check
        && same_times(&a.times, &b.times)
}

fn same_group(a: &Group, b: &Group) -> bool {
    a.name == b.name
        && a.notes == b.notes
        && a.tags == b.tags
        && a.icon() == b.icon()
        && a.custom_data == b.custom_data
        && a.enable_searching == b.enable_searching
        && a.enable_autotype == b.enable_autotype
        && a.default_autotype_sequence == b.default_autotype_sequence
        && same_times(&a.times, &b.times)
}

fn history(entry: &Entry) -> &[Entry] {
    entry
        .history
        .as_ref()
        .map_or(&[], |h| h.get_entries().as_slice())
}

// 歷史快照不另存當時的父群組。KDBX 重開後函式庫會填入目前的群組，
// 因此不能直接用 Entry 的相等比較。仍逐筆核對順序、內容和完整時間。
fn same_history(a: &[Entry], b: &[Entry]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(left, right)| {
            left.id() == right.id() && left.times == right.times && same_entry(left, right)
        })
}

// Database::merge 在現值相同時會略過歷史。獨立合併原始快照，同秒的不同歷史也要保留。
fn versions(a: &Entry, b: &Entry) -> Option<History> {
    let older = if a.times.last_modification < b.times.last_modification {
        a
    } else {
        b
    };
    let backup = (!same_entry(a, b)).then_some(older);
    if backup.is_none() && same_history(history(a), history(b)) {
        return a.history.clone();
    }
    let mut snapshots = BTreeMap::new();
    for version in history(a).iter().chain(history(b)).chain(backup) {
        let same_second = snapshots
            .entry(version.times.last_modification)
            .or_insert_with(Vec::<&Entry>::new);
        if !same_second.iter().any(|e| same_entry(e, version)) {
            same_second.push(version);
        }
    }
    let mut result = History::default();
    // KeePass 的舊版在前，History::add_entry 則插到最前面。
    for entry in snapshots.into_values().flatten().rev() {
        result.add_entry(entry.clone());
    }
    Some(result)
}

fn reconcile_times(result: &mut Times, a: &Times, b: &Times) {
    let newer = if a.last_modification < b.last_modification {
        b
    } else {
        a
    };
    result.last_modification = newer.last_modification;
    result.creation = newer.creation;
    result.location_changed = a.location_changed.max(b.location_changed);
    result.last_access = a.last_access.max(b.last_access);
    result.usage_count = a.usage_count.max(b.usage_count);
}

fn prepare(left: &mut Database, right: &mut Database) -> Result<HashSet<keepass::db::EntryId>> {
    let mut binaries = HashSet::new();
    let groups: HashSet<_> = left
        .iter_all_groups()
        .chain(right.iter_all_groups())
        .map(|g| g.id().uuid())
        .collect();
    if left
        .iter_all_entries()
        .chain(right.iter_all_entries())
        .any(|e| groups.contains(&e.id().uuid()))
    {
        return Err(INVALID);
    }
    let ids: Vec<_> = left.iter_all_entries().map(|e| e.id()).collect();
    for id in ids {
        let Some(mut b) = right.entry_mut(id) else {
            continue;
        };
        let mut a = left.entry_mut(id).ok_or(INVALID)?;
        if (a.times.last_modification == b.times.last_modification && !same_entry(&a, &b))
            || (a.as_ref().parent().id() != b.as_ref().parent().id()
                && a.times.location_changed == b.times.location_changed)
        {
            return Err(CONFLICT);
        }
        if attachments::stage(&mut a, &mut b)? {
            binaries.insert(id);
        } else {
            a.history = Some(History::default());
            b.history = Some(History::default());
        }
    }
    let ids: Vec<_> = left.iter_all_groups().map(|g| g.id()).collect();
    for id in ids {
        let Some(mut b) = right.group_mut(id) else {
            continue;
        };
        let mut a = left.group_mut(id).ok_or(INVALID)?;
        let moved = a.as_ref().parent().map(|g| g.id()) != b.as_ref().parent().map(|g| g.id());
        if moved && a.times.location_changed == b.times.location_changed {
            return Err(CONFLICT);
        }
        if a.times.last_modification == b.times.last_modification {
            if !same_group(&a, &b) {
                return Err(CONFLICT);
            }
            // 函式庫會把「上個父群組」也算進內容。只有位置不同時用移動時間排序，
            // 合併完再從原始物件還原實際的最後修改時間。
            if moved {
                a.times.last_modification = a.times.location_changed;
                b.times.last_modification = b.times.location_changed;
            } else if *a != *b {
                // keepass 會把私有的 LastTopVisibleEntry（捲動位置）誤認為同秒編輯。
                // 內容已由 same_group 核對、位置相同且子項各自合併，僅在工作副本
                // 標示本機優先。reconcile_times 會還原原始時間，不略過任何合併警告。
                if a.times.last_modification > Some(Times::epoch()) {
                    b.times.last_modification = Some(Times::epoch());
                } else {
                    a.times.last_modification = Some(Times::now());
                }
            }
        }
    }
    Ok(binaries)
}

// 函式庫為避開循環會把群組暫移到根，因而留下錯誤的上個位置。
// 用真正的上個位置完成最後一次移動，保留從回收筒還原時的目的地。
fn restore_moves(db: &mut Database, local: &Database, remote: &Database) -> Result<()> {
    for source in remote.iter_all_groups() {
        let Some(previous) = source.previous_parent().map(|g| g.id()) else {
            continue;
        };
        let current = db.group(source.id()).ok_or(INVALID)?;
        if local
            .group(source.id())
            .is_some_and(|g| g.times.location_changed >= source.times.location_changed)
            || current
                .previous_parent()
                .is_some_and(|g| g.id() == previous)
        {
            continue;
        }
        let target = source.parent().ok_or(INVALID)?.id();
        let mut group = db.group_mut(source.id()).ok_or(INVALID)?;
        group.move_to(previous).map_err(|_| UNSAFE)?;
        group.move_to(target).map_err(|_| UNSAFE)?;
    }
    for source in remote.iter_all_entries() {
        let Some(previous) = source.previous_parent().map(|g| g.id()) else {
            continue;
        };
        let current = db.entry(source.id()).ok_or(INVALID)?;
        if local
            .entry(source.id())
            .is_some_and(|e| e.times.location_changed >= source.times.location_changed)
            || current
                .previous_parent()
                .is_some_and(|g| g.id() == previous)
        {
            continue;
        }
        let mut entry = db.entry_mut(source.id()).ok_or(INVALID)?;
        entry.move_to(previous).map_err(|_| UNSAFE)?;
        entry.move_to(source.parent().id()).map_err(|_| UNSAFE)?;
    }
    Ok(())
}

fn apply_deletions(db: &mut Database) -> Result<()> {
    // 原版採嚴格晚於最後修改的刪除時間，移動完成後才由下往上移除空群組。
    let entries: Vec<_> = db.iter_all_entries().map(|e| e.id()).collect();
    for id in entries {
        if let Some(deleted) = db.deleted_objects.get(&id.uuid()) {
            if *deleted > db.entry(id).ok_or(INVALID)?.times.last_modification {
                db.entry_mut(id).ok_or(INVALID)?.remove();
            } else {
                db.deleted_objects.remove(&id.uuid());
            }
        }
    }
    let mut groups = vec![db.root().id()];
    let mut index = 0;
    while index < groups.len() {
        let group = db.group(groups[index]).ok_or(INVALID)?;
        groups.extend(group.groups().map(|g| g.id()));
        index += 1;
    }
    for id in groups.into_iter().rev() {
        let Some(deleted) = db.deleted_objects.get(&id.uuid()) else {
            continue;
        };
        let group = db.group(id).ok_or(INVALID)?;
        if *deleted > group.times.last_modification
            && group.entries().next().is_none()
            && group.groups().next().is_none()
            && group.parent().is_some()
        {
            db.group_mut(id).ok_or(INVALID)?.remove();
        } else {
            db.deleted_objects.remove(&id.uuid());
        }
    }
    Ok(())
}

fn changes(before: &Database, mut meta: Meta, after: &Database) -> Option<String> {
    let (mut added, mut updated, mut moved) = (0usize, 0usize, 0usize);
    let (mut saved, mut trimmed, mut replaced) = (0usize, 0usize, 0usize);
    let deleted = before
        .iter_all_entries()
        .filter(|e| after.entry(e.id()).is_none())
        .count();
    let mut groups = before
        .iter_all_groups()
        .filter(|g| after.group(g.id()).is_none())
        .count();
    for g in after.iter_all_groups() {
        if before.group(g.id()).is_none_or(|old| {
            !same_group(&old, &g)
                || old.times != g.times
                || old.parent().map(|p| p.id()) != g.parent().map(|p| p.id())
        }) {
            groups += 1;
        }
    }
    for e in after.iter_all_entries() {
        if let Some(old) = before.entry(e.id()) {
            let relocated = old.parent().id() != e.parent().id();
            moved += usize::from(relocated);
            let mut prior = old.times.clone();
            if relocated {
                prior.location_changed = e.times.location_changed;
            }
            updated += usize::from(
                !same_entry(&old, &e) || prior != e.times || !attachments::same(&old, &e),
            );
            let (prior, next) = (history(&old), history(&e));
            saved += next.len().saturating_sub(prior.len());
            trimmed += prior.len().saturating_sub(next.len());
            replaced += usize::from(
                prior.len() == next.len()
                    && (!same_history(prior, next) || !attachments::same_past(&old, &e)),
            );
        } else {
            added += 1;
            saved += history(&e).len();
        }
    }
    meta.generator.clone_from(&after.meta.generator);
    meta.last_selected_group = after.meta.last_selected_group;
    meta.last_top_visible_group = after.meta.last_top_visible_group;
    let icons = after
        .num_custom_icons()
        .saturating_sub(before.num_custom_icons());
    let settings = usize::from(meta != after.meta);
    let markers = usize::from(before.deleted_objects != after.deleted_objects);
    if added
        + updated
        + moved
        + saved
        + trimmed
        + replaced
        + deleted
        + groups
        + settings
        + markers
        + icons
        == 0
    {
        return None;
    }
    Some(format!(
        "新增 {added}、更新 {updated}、移動 {moved}、刪除 {deleted} 筆，歷史增加 {saved} 筆、減少 {trimmed} 筆、等量更新 {replaced} 個項目，群組變更 {groups} 個，新增圖示 {icons} 個{}{}",
        if settings == 1 {
            "，更新庫設定"
        } else {
            ""
        },
        if markers == 1 {
            "，更新刪除紀錄"
        } else {
            ""
        }
    ))
}

pub(crate) fn merge(local: &Database, remote: &Database) -> Result<Option<Merged>> {
    if local.root().id() != remote.root().id() {
        return Err("根群組 UUID 不同，無法同步。請選擇同一份資料庫的副本。");
    }
    validate(local)?;
    validate(remote)?;
    let mut db = local.clone();
    let mut source = remote.clone();
    crate::vault::apply_defaults(&mut db);
    crate::vault::apply_defaults(&mut source);
    check_meta(&db.meta, &source.meta)?;
    prepare_icons(&mut db, &mut source)?;
    let local_meta = db.meta.clone();
    let remote_meta = source.meta.clone();
    // 函式庫遇到刪除紀錄會先遞迴刪整群組，並保留較早的時間，與 KeePass 相反。
    let mut deleted = std::mem::take(&mut db.deleted_objects);
    for (id, time) in std::mem::take(&mut source.deleted_objects) {
        deleted
            .entry(id)
            .and_modify(|t| *t = (*t).max(time))
            .or_insert(time);
    }
    let binaries = prepare(&mut db, &mut source)?;
    let log = db.merge(&source).map_err(|_| UNSAFE)?;
    if !log.warnings.is_empty() {
        return Err(UNSAFE);
    }
    drop(source);
    for input in [local, remote] {
        for icon in input.iter_all_custom_icons() {
            let mut result = db.custom_icon_mut(icon.id()).ok_or(ICONS)?;
            if result.data != icon.data || result.name != icon.name {
                return Err(ICONS);
            }
            result.last_modification_time = icon.last_modification_time;
        }
    }
    restore_moves(&mut db, local, remote)?;
    for a in local.iter_all_groups() {
        if let Some(b) = remote.group(a.id()) {
            let mut dest = db.group_mut(a.id()).ok_or(INVALID)?;
            reconcile_times(&mut dest.times, &a.times, &b.times);
        }
    }
    for a in local.iter_all_entries() {
        if let Some(b) = remote.entry(a.id()) {
            let restored = if binaries.contains(&a.id()) {
                let current = db.entry(a.id()).ok_or(INVALID)?;
                attachments::restore(&a, &b, &current)?
            } else {
                versions(&a, &b)
            };
            let mut dest = db.entry_mut(a.id()).ok_or(INVALID)?;
            reconcile_times(&mut dest.times, &a.times, &b.times);
            dest.history = restored;
        }
    }
    attachments::verify_new(&db, local, remote)?;
    db.deleted_objects = deleted;
    apply_deletions(&mut db)?;
    check_scope(local, &db)?;
    check_scope(remote, &db)?;
    check_browser_scope(local, remote, &db)?;
    // 與 KeePass 的 MaintainBackups 相同，合併後連單邊新增的項目也要受保留上限約束。
    let limit = db.meta.history_max_items;
    let max_size = db.meta.history_max_size;
    let ids: Vec<_> = db.iter_all_entries().map(|e| e.id()).collect();
    for id in ids {
        let mut entry = db.entry_mut(id).ok_or(INVALID)?;
        crate::vault::trim_history(&mut entry, limit, max_size);
    }
    if db.num_attachments() != 0 {
        db.remove_unused_attachments();
    }
    let a = changes(local, local_meta, &db);
    let b = changes(remote, remote_meta, &db);
    if a.is_none() && b.is_none() {
        return Ok(None);
    }
    let summary = format!(
        "本機將{}\nWebDAV 將{}",
        a.as_deref().unwrap_or("維持原狀"),
        b.as_deref().unwrap_or("維持原狀")
    );
    Ok(Some(Merged { db, summary }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::{
        DatabaseKey,
        db::{EntryId, GroupId, fields::PASSWORD},
    };
    use std::time::Duration;

    fn fixture() -> (Database, GroupId, EntryId) {
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let id = db.group_mut(group).unwrap().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_protected(PASSWORD, "test-secret");
        entry.set_protected("自訂", "test-field");
        (db, group, id)
    }

    fn merged(a: &Database, b: &Database) -> Database {
        let result = merge(a, b).unwrap().unwrap();
        assert!(result.summary.contains("WebDAV") && !result.summary.contains("test-"));
        assert!(merge(&result.db, &result.db).unwrap().is_none());
        result.db
    }

    #[test]
    fn custom_icons_merge_in_both_directions_including_prior_icon_history() {
        let (mut a, _, id) = fixture();
        let old = a
            .entry_mut(id)
            .unwrap()
            .set_icon_custom_new(vec![1, 2])
            .id();
        let mut b = a.clone();
        let mut entry = b.entry_mut(id).unwrap();
        let new = entry.set_icon_custom_new(vec![3, 4]).id();
        entry.times.last_modification =
            Some(entry.times.last_modification.unwrap() + Duration::from_secs(3));
        for db in [merged(&a, &b), merged(&b, &a)] {
            let current = db.entry(id).unwrap();
            assert_eq!(current.custom_icon().unwrap().id(), new);
            assert_eq!(
                current.historical(0).unwrap().custom_icon().unwrap().id(),
                old
            );
            let key = DatabaseKey::new().with_password("test");
            let mut bytes = vec![];
            db.save(&mut bytes, key.clone()).unwrap();
            let reopened = Database::parse(&bytes, key).unwrap();
            assert!(merge(&db, &reopened).unwrap().is_none());
        }
        b.custom_icon_mut(old).unwrap().data.push(9);
        assert!(matches!(merge(&a, &b), Err(ICONS)));
        assert!(matches!(merge(&b, &a), Err(ICONS)));
    }

    #[test]
    fn preserves_attachment_contents_and_protection_for_each_version() {
        use keepass::db::Value;
        let (mut a, _, id) = fixture();
        let file = a
            .entry_mut(id)
            .unwrap()
            .add_attachment("data", Value::protected(vec![1, 2, 3]))
            .id();
        let mut b = a.clone();
        let mut entry = b.entry_mut(id).unwrap();
        entry.set_protected(PASSWORD, "new");
        entry.times.last_modification =
            Some(entry.times.last_modification.unwrap() + Duration::from_secs(3));
        for db in [merged(&a, &b), merged(&b, &a)] {
            let current = db.entry(id).unwrap();
            assert_eq!(current.get_password(), Some("new"));
            let old = current.historical(0).unwrap();
            assert_eq!(
                old.attachment_by_name("data").unwrap().data,
                Value::protected(vec![1, 2, 3])
            );
            assert_eq!(db.attachment(file).unwrap().entries(true).count(), 2);
        }
        for different in [
            Value::<Vec<u8>>::unprotected(vec![1, 2, 3]),
            Value::protected(vec![4]),
        ] {
            b.attachment_mut(file).unwrap().data = different.clone();
            for db in [merged(&a, &b), merged(&b, &a)] {
                let current = db.entry(id).unwrap();
                let old = current.historical(0).unwrap();
                assert!(current.attachment_by_name("data").unwrap().data == different);
                assert!(
                    old.attachment_by_name("data").unwrap().data == Value::protected(vec![1, 2, 3])
                );
            }
        }
    }

    fn reopened(db: &Database) -> Database {
        let key = DatabaseKey::new().with_password("sample");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key.clone()).unwrap();
        let other = Database::parse(&bytes, key).unwrap();
        assert!(merge(db, &other).unwrap().is_none());
        assert!(merge(&other, db).unwrap().is_none());
        other
    }

    #[test]
    fn attachment_move_and_newer_content_keep_original_location_history() {
        use keepass::db::Value;
        let (mut local, folder, id) = fixture();
        let mut item = local.entry_mut(id).unwrap();
        item.set_unprotected("Title", "原始項目");
        item.set_unprotected("URL", "https://example.org/");
        item.add_attachment("Old", Value::protected(vec![1, 2]));
        let start = item.times.last_modification.unwrap();
        item.times.location_changed = Some(start);
        let original = local.clone();
        let mut item = local.entry_mut(id).unwrap();
        item.track_changes();
        item.set_unprotected("Title", "本機修改");
        item.times.last_modification = Some(start + Duration::from_secs(1));
        let before = item.times.clone();
        let local = reopened(&local);

        for (expires, tracked) in [(true, false), (false, false), (false, true)] {
            let mut remote = original.clone();
            let target = remote.root().id();
            let mut item = remote.entry_mut(id).unwrap();
            if tracked {
                item.track_changes();
            }
            item.move_to(target).unwrap();
            item.times.location_changed = Some(start + Duration::from_secs(3));
            item.times.last_modification = Some(start + Duration::from_secs(4));
            if expires {
                item.times.expires = Some(true);
                item.times.expiry = Times::epoch();
            }
            item.remove_attachment_by_name("Old");
            item.add_attachment("New", Value::protected(vec![3, 4]));
            let remote = reopened(&remote);
            for (a, b) in [(&local, &remote), (&remote, &local)] {
                let saved = reopened(&merged(a, b));
                let live = saved.entry(id).unwrap();
                assert_eq!(live.parent().id(), target);
                assert_eq!(live.previous_parent().unwrap().id(), folder);
                assert_eq!(
                    live.times.location_changed,
                    Some(start + Duration::from_secs(3))
                );
                assert_eq!(live.times.expires == Some(true), expires);
                assert!(
                    live.attachment_by_name("New").unwrap().data == Value::protected(vec![3, 4])
                );
                assert!(live.attachment_by_name("Old").is_none());
                assert_eq!(history(&live).len(), 2);
                let prior = live.historical(1).unwrap();
                assert_eq!(prior.get_title(), Some("本機修改"));
                assert_eq!(prior.times, before);
                assert!(
                    prior.attachment_by_name("Old").unwrap().data == Value::protected(vec![1, 2])
                );
                assert!(prior.attachment_by_name("New").is_none());
            }
        }
    }

    #[test]
    fn attachment_history_add_edit_delete_and_reopen_both_directions() {
        use keepass::db::Value;
        let (mut a, group, id) = fixture();
        let start = a.entry(id).unwrap().times.last_modification.unwrap();
        a.entry_mut(id)
            .unwrap()
            .add_attachment("data", Value::protected(vec![0]));
        let mut b = a.clone();
        for (db, stamp, bytes) in [(&mut a, 1, 1), (&mut b, 2, 2)] {
            let mut item = db.entry_mut(id).unwrap();
            item.track_changes();
            item.remove_attachment_by_name("data");
            item.add_attachment("data", Value::protected(vec![bytes]));
            item.times.last_modification = Some(start + Duration::from_secs(stamp));
        }
        let extra = b.group_mut(group).unwrap().add_entry().id();
        b.entry_mut(extra)
            .unwrap()
            .add_attachment("other", Value::unprotected(vec![1]));
        for db in [merged(&a, &b), merged(&b, &a)] {
            let saved = reopened(&db);
            let current = saved.entry(id).unwrap();
            assert_eq!(history(&current).len(), 2);
            assert!(current.attachment_by_name("data").unwrap().data == Value::protected(vec![2]));
            for (index, byte) in [(0, 0), (1, 1)] {
                let old = current.historical(index).unwrap();
                assert!(
                    old.attachment_by_name("data").unwrap().data == Value::protected(vec![byte])
                );
            }
            assert!(
                saved
                    .entry(extra)
                    .unwrap()
                    .attachment_by_name("other")
                    .unwrap()
                    .data
                    == Value::unprotected(vec![1])
            );
            let mut removed = saved.clone();
            let mut item = removed.entry_mut(id).unwrap();
            item.track_changes();
            item.remove_attachment_by_name("data");
            item.times.last_modification = Some(start + Duration::from_secs(3));
            let result = reopened(&merged(&saved, &removed));
            let live = result.entry(id).unwrap();
            assert_eq!(history(&live).len(), 3);
            assert!(live.attachment_by_name("data").is_none());
            assert!(
                live.historical(2)
                    .unwrap()
                    .attachment_by_name("data")
                    .unwrap()
                    .data
                    == Value::protected(vec![2])
            );
        }
        b.entry_mut(id).unwrap().times.last_modification =
            a.entry(id).unwrap().times.last_modification;
        assert!(matches!(merge(&a, &b), Err(CONFLICT)));
    }

    #[test]
    fn attachments_same_current_different_histories_and_disabled_history() {
        use keepass::db::Value;
        let (mut a, _, id) = fixture();
        let start = a.entry(id).unwrap().times.last_modification.unwrap();
        let mut b = a.clone();
        for (db, old) in [(&mut a, 1), (&mut b, 2)] {
            let mut item = db.entry_mut(id).unwrap();
            item.add_attachment("past", Value::unprotected(vec![old]));
            item.track_changes();
            item.remove_attachment_by_name("past");
            item.add_attachment("now", Value::protected(vec![3]));
            item.times.last_modification = Some(start + Duration::from_secs(1));
        }
        for db in [merged(&a, &b), merged(&b, &a)] {
            let reopened = reopened(&db);
            let current = reopened.entry(id).unwrap();
            assert_eq!(history(&current).len(), 2);
            let first = current.historical(0).unwrap();
            let second = current.historical(1).unwrap();
            assert!(!attachments::same(&first, &second));
        }
        for db in [&mut a, &mut b] {
            db.meta.history_max_items = Some(0);
        }
        let pruned = reopened(&merged(&a, &b));
        assert_eq!(pruned.num_attachments(), 1);
        let current = pruned.entry(id).unwrap();
        assert_eq!(history(&current).len(), 0);
        assert!(current.attachment_by_name("now").unwrap().data == Value::protected(vec![3]));
    }

    #[test]
    fn combines_new_entries_and_newer_fields_with_history_in_either_direction() {
        let (mut a, group, id) = fixture();
        let mut b = a.clone();
        let first = a.root_mut().add_entry().id();
        let nested = b.group_mut(group).unwrap().add_group().id();
        let second = b.group_mut(nested).unwrap().add_entry().id();
        let mut edit = b.entry_mut(id).unwrap();
        edit.set_protected(PASSWORD, "test-new");
        edit.set_unprotected("額外欄位", "test-value");
        edit.times.last_modification =
            Some(edit.times.last_modification.unwrap() + Duration::from_secs(2));
        for db in [merged(&a, &b), merged(&b, &a)] {
            assert!(db.entry(first).is_some());
            assert_eq!(db.entry(second).unwrap().parent().id(), nested);
            let current = db.entry(id).unwrap();
            assert!(
                current.get_password() == Some("test-new") && current.get("額外欄位").is_some()
            );
            assert!(current.fields["自訂"].is_protected());
            assert_eq!(history(&current).len(), 1);
            assert!(history(&current)[0].get_password() == Some("test-secret"));
            let key = || DatabaseKey::new().with_password("test-fixture");
            let mut bytes = vec![];
            db.save(&mut bytes, key()).unwrap();
            let reopened = Database::parse(&bytes, key()).unwrap();
            assert_eq!(history(&reopened.entry(id).unwrap()).len(), 1);
            assert!(merge(&db, &reopened).unwrap().is_none());
        }
    }

    #[test]
    fn keeps_both_histories_even_when_current_versions_match() {
        let (mut a, _, id) = fixture();
        let mut b = a.clone();
        for (db, value) in [(&mut a, "test-one"), (&mut b, "test-two")] {
            let mut old = db.entry(id).unwrap().clone();
            old.times.last_modification = Some(Times::epoch());
            old.set_protected(PASSWORD, value);
            db.entry_mut(id)
                .unwrap()
                .history
                .as_mut()
                .unwrap()
                .add_entry(old);
        }
        let db = merged(&a, &b);
        let entry = db.entry(id).unwrap();
        assert_eq!(history(&entry).len(), 2);
        for value in ["test-one", "test-two"] {
            assert!(
                history(&entry)
                    .iter()
                    .any(|e| e.get_password() == Some(value))
            );
        }
    }

    #[test]
    fn ignores_view_position_and_equivalent_defaults_but_keeps_real_edits() {
        let (a, group, id) = fixture();
        let mut b = a.clone();
        b.meta.recyclebin_enabled = Some(true);
        b.meta.history_max_items = Some(10);
        b.meta.history_max_size = Some(6_291_456);
        b.group_mut(group).unwrap().is_expanded = !a.group(group).unwrap().is_expanded;
        assert!(merge(&a, &b).unwrap().is_none());
        assert!(merge(&b, &a).unwrap().is_none());
        let mut entry = b.entry_mut(id).unwrap();
        entry.set_protected(PASSWORD, "test-later");
        entry.times.last_modification = Some(Times::now() + Duration::from_secs(3));
        for db in [merged(&a, &b), merged(&b, &a)] {
            assert!(db.entry(id).unwrap().get_password() == Some("test-later"));
            assert_eq!(
                db.group(group).unwrap().times,
                a.group(group).unwrap().times
            );
        }
    }

    #[test]
    fn moving_with_history_then_reopening_does_not_retrigger_sync() {
        let (a, _, id) = fixture();
        let mut b = a.clone();
        let bin = b.root_mut().add_group().id();
        let changed = Times::now() + Duration::from_secs(3);
        b.meta.recyclebin_changed = Some(changed);
        b.meta.recyclebin_uuid = Some(bin.uuid());
        let mut entry = b.entry_mut(id).unwrap();
        let old = entry.clone();
        entry.history.as_mut().unwrap().add_entry(old);
        entry.times.last_modification = Some(changed);
        entry.set_protected(PASSWORD, "test-newer");
        entry.move_to(bin).unwrap();
        entry.times.location_changed = Some(changed);
        let db = merged(&a, &b);
        assert_eq!(history(&db.entry(id).unwrap()).len(), 1);
        let key = || DatabaseKey::new().with_password("test-only");
        let mut bytes = Vec::new();
        db.save(&mut bytes, key()).unwrap();
        let parsed = Database::parse(&bytes, key()).unwrap();
        assert!(merge(&db, &parsed).unwrap().is_none());
        assert!(merge(&parsed, &db).unwrap().is_none());
    }

    #[test]
    fn history_comparison_respects_content_time_and_order() {
        let (db, _, id) = fixture();
        let a = db.entry(id).unwrap().clone();
        let mut b = a.clone();
        b.times.last_access = Some(Times::epoch());
        assert!(!same_history(
            std::slice::from_ref(&a),
            std::slice::from_ref(&b)
        ));
        b.times = a.times.clone();
        b.set_protected(PASSWORD, "test-other");
        assert!(!same_history(
            std::slice::from_ref(&a),
            std::slice::from_ref(&b)
        ));
        assert!(!same_history(&[a.clone(), b.clone()], &[b, a]));
    }

    #[test]
    fn merging_a_move_and_an_edit_cannot_expose_a_hidden_browser_login() {
        use keepass::db::fields::URL;

        let (mut local, group, id) = fixture();
        local.group_mut(group).unwrap().enable_searching = Some(false);
        let mut entry = local.entry_mut(id).unwrap();
        entry.set_unprotected(URL, "https://demo.invalid/login");
        entry.set_protected("KPRPC JSON", r#"{"Version":1,"Hide":true}"#);

        let mut remote = local.clone();
        let root = local.root().id();
        let mut moved = local.entry_mut(id).unwrap();
        moved.move_to(root).unwrap();
        moved.times.location_changed = Some(Times::now() + Duration::from_secs(2));
        let mut edited = remote.entry_mut(id).unwrap();
        edited.fields.remove("KPRPC JSON");
        edited.times.last_modification = Some(Times::now() + Duration::from_secs(3));

        let allowed =
            |db: &Database| crate::visibility::matches(db, root, id, "https://demo.invalid");
        for url in [
            None,
            Some("https://other.invalid/login"),
            Some("https://demo.invalid/path"),
            Some("https://demo.invalid/login"),
        ] {
            if let Some(url) = url {
                let mut entry = local.entry_mut(id).unwrap();
                entry.fields.remove("KPRPC JSON");
                entry.set_unprotected(URL, url);
            }
            assert!(!allowed(&remote));
            let was_visible = url.is_some_and(|s| s.starts_with("https://demo.invalid/"));
            assert_eq!(allowed(&local), was_visible);
            for (a, b) in [(&local, &remote), (&remote, &local)] {
                if url == Some("https://demo.invalid/login") {
                    assert!(allowed(&merged(a, b)));
                } else {
                    assert!(matches!(merge(a, b), Err(SCOPE)));
                }
            }
        }
    }

    #[test]
    fn additional_url_from_a_hidden_group_cannot_become_visible_during_sync() {
        let (mut local, group, id) = fixture();
        local.group_mut(group).unwrap().enable_searching = Some(false);
        local
            .entry_mut(id)
            .unwrap()
            .set_unprotected("URL", "https://primary.example");
        let mut remote = local.clone();
        let root = local.root().id();
        let mut moved = local.entry_mut(id).unwrap();
        moved.move_to(root).unwrap();
        moved.times.location_changed = Some(Times::now() + Duration::from_secs(2));
        let mut edited = remote.entry_mut(id).unwrap();
        edited.set_protected("KPRPC JSON", r#"{"AltURLs":["nav.example"]}"#);
        edited.times.last_modification = Some(Times::now() + Duration::from_secs(3));
        for (a, b) in [(&local, &remote), (&remote, &local)] {
            assert!(matches!(merge(a, b), Err(SCOPE)));
        }
    }

    #[test]
    fn cannot_publish_credentials_changed_only_in_a_hidden_group() {
        use keepass::db::fields::{PASSWORD, TITLE, URL, USERNAME};
        let (mut local, group, id) = fixture();
        local.group_mut(group).unwrap().enable_searching = Some(false);
        let mut entry = local.entry_mut(id).unwrap();
        entry.set_unprotected(URL, "https://demo.invalid/login");
        entry.set_protected(PASSWORD, "public-old");
        let hidden = local.clone();
        let root = local.root().id();
        let mut moved = local.entry_mut(id).unwrap();
        moved.move_to(root).unwrap();
        moved.times.location_changed = Some(Times::now() + Duration::from_secs(2));
        let allowed =
            |db: &Database| crate::visibility::matches(db, root, id, "https://demo.invalid");
        assert!(allowed(&local));
        for field in [TITLE, USERNAME, PASSWORD, URL] {
            let mut other = hidden.clone();
            let mut edited = other.entry_mut(id).unwrap();
            edited.set_protected(
                field,
                if field == URL {
                    "https://demo.invalid/secret"
                } else {
                    "private-only"
                },
            );
            edited.times.last_modification = Some(Times::now() + Duration::from_secs(3));
            assert!(!allowed(&other));
            for (a, b) in [(&local, &other), (&other, &local)] {
                assert!(matches!(merge(a, b), Err(SCOPE)));
            }
        }
    }

    #[test]
    fn refuses_search_scope_changes_that_could_unhide_entries() {
        let (mut a, group, _) = fixture();
        let mut b = a.clone();
        a.group_mut(group).unwrap().enable_searching = Some(false);
        b.group_mut(group).unwrap().times.last_modification =
            Some(Times::now() + Duration::from_secs(3));
        assert!(matches!(merge(&a, &b), Err(SCOPE)));
        assert!(matches!(merge(&b, &a), Err(SCOPE)));
        b = a.clone();
        b.meta
            .custom_data
            .insert("KeePassRPC.Config".into(), Default::default());
        assert!(matches!(merge(&a, &b), Err(SCOPE)));
    }

    #[test]
    fn trims_history_after_merge_including_entries_only_in_one_copy() {
        for (limit, size) in [(0, 100_000), (10, 0), (1, 1)] {
            let (mut a, _, id) = fixture();
            a.meta.history_max_items = Some(limit);
            a.meta.history_max_size = Some(size);
            let mut b = a.clone();
            let mut newer = b.entry_mut(id).unwrap();
            newer.set_protected(PASSWORD, "test-new");
            newer.times.last_modification = Some(Times::now() + Duration::from_secs(2));
            let mut root = b.root_mut();
            let mut only = root.add_entry();
            let extra = only.id();
            let backup = only.clone();
            only.history.as_mut().unwrap().add_entry(backup);
            for db in [merged(&a, &b), merged(&b, &a)] {
                assert!(history(&db.entry(id).unwrap()).is_empty());
                assert!(history(&db.entry(extra).unwrap()).is_empty());
            }
        }
    }

    #[test]
    fn detects_same_length_history_replacement_and_shrinkage() {
        let (mut a, _, id) = fixture();
        a.meta.history_max_items = Some(1);
        let mut b = a.clone();
        for (db, secs) in [(&mut a, 1), (&mut b, 2)] {
            let mut backup = db.entry(id).unwrap().clone();
            backup.times.last_modification = Some(Times::epoch() + Duration::from_secs(secs));
            backup.set_protected(PASSWORD, format!("test-{secs}"));
            db.entry_mut(id)
                .unwrap()
                .history
                .as_mut()
                .unwrap()
                .add_entry(backup);
        }
        let mut result = merged(&a, &b);
        let versions = result.entry(id).unwrap();
        assert_eq!(history(&versions).len(), 1);
        assert!(history(&versions)[0].get_password() == Some("test-2"));
        result.meta.history_max_items = Some(0);
        let trimmed = merged(&result, &result);
        assert!(history(&trimmed.entry(id).unwrap()).is_empty());
    }

    #[test]
    fn refuses_independent_bins_or_template_groups_without_exposing_their_entries() {
        for template in [false, true] {
            let (mut a, _, first) = fixture();
            let second = a.root_mut().add_entry().id();
            let mut b = a.clone();
            for (db, id, secs) in [(&mut a, first, 1), (&mut b, second, 2)] {
                let changed = Some(Times::now() + Duration::from_secs(secs));
                let hidden = db.root_mut().add_group().id();
                if template {
                    db.meta.entry_templates_group = Some(hidden.uuid());
                    db.meta.entry_templates_group_changed = changed;
                } else {
                    db.meta.recyclebin_uuid = Some(hidden.uuid());
                    db.meta.recyclebin_changed = changed;
                }
                let mut entry = db.entry_mut(id).unwrap();
                entry.move_to(hidden).unwrap();
                entry.times.location_changed = changed;
            }
            assert!(merge(&a, &b).is_err());
            assert!(merge(&b, &a).is_err());
        }
    }

    #[test]
    fn relocation_is_independent_of_content_and_keeps_original_parent() {
        let (mut a, old, id) = fixture();
        let child = a.group_mut(old).unwrap().add_group().id();
        let mut b = a.clone();
        let parent = b.root_mut().add_group().id();
        let moved = Times::now() + Duration::from_secs(3);
        let mut group = b.group_mut(child).unwrap();
        group.move_to(parent).unwrap();
        group.times.location_changed = Some(moved);
        let mut entry = b.entry_mut(id).unwrap();
        entry.move_to(child).unwrap();
        entry.times.location_changed = Some(moved);
        let mut edit = a.entry_mut(id).unwrap();
        edit.times.last_modification = Some(moved);
        edit.set_protected(PASSWORD, "test-edit");
        for db in [merged(&a, &b), merged(&b, &a)] {
            let g = db.group(child).unwrap();
            assert_eq!(g.parent().unwrap().id(), parent);
            assert_eq!(g.previous_parent().unwrap().id(), old);
            let e = db.entry(id).unwrap();
            assert_eq!(e.parent().id(), child);
            assert_eq!(e.previous_parent().unwrap().id(), old);
            assert!(e.get_password() == Some("test-edit"));
        }
    }

    #[test]
    fn latest_tombstone_deletes_only_older_items_and_empty_groups() {
        let (mut a, group, id) = fixture();
        let when = a.entry(id).unwrap().times.last_modification.unwrap();
        let mut b = a.clone();
        b.group_mut(group).unwrap().remove();
        let deleted = when + Duration::from_secs(5);
        b.deleted_objects.insert(group.uuid(), Some(deleted));
        b.deleted_objects.insert(id.uuid(), Some(deleted));
        let removed = merged(&a, &b);
        assert!(removed.group(group).is_none() && removed.entry(id).is_none());
        assert_eq!(removed.deleted_objects.len(), 2);
        let mut older = b.clone();
        older.deleted_objects.insert(id.uuid(), Some(when));
        let combined = merged(&b, &older);
        assert_eq!(combined.deleted_objects[&id.uuid()], Some(deleted));
        for modified in [deleted, deleted + Duration::from_secs(1)] {
            a.entry_mut(id).unwrap().times.last_modification = Some(modified);
            let live = merged(&b, &a);
            assert!(live.group(group).is_some() && live.entry(id).is_some());
            assert!(live.deleted_objects.is_empty());
        }
    }

    #[test]
    fn refuses_unrelated_databases_ambiguous_edits_and_setting_conflicts() {
        let (a, group, id) = fixture();
        assert!(merge(&a, &Database::new()).is_err());
        let mut b = a.clone();
        b.entry_mut(id)
            .unwrap()
            .set_protected(PASSWORD, "test-different");
        assert!(matches!(merge(&a, &b), Err(CONFLICT)));
        let mut b = a.clone();
        b.group_mut(group).unwrap().name = "test-name".into();
        assert!(matches!(merge(&a, &b), Err(CONFLICT)));
        let mut b = a.clone();
        let root = b.root().id();
        b.entry_mut(id).unwrap().move_to(root).unwrap();
        assert!(matches!(merge(&a, &b), Err(CONFLICT)));
        let mut b = a.clone();
        b.meta.history_max_items = Some(0);
        assert!(matches!(merge(&a, &b), Err(SETTINGS)));
        let mut b = a.clone();
        b.meta.database_name = Some("test-name".into());
        assert!(matches!(merge(&a, &b), Err(CONFLICT)));
        b.meta.database_name_changed = Some(Times::now());
        assert!(merged(&a, &b).meta.database_name == b.meta.database_name);
        let mut b = a.clone();
        b.meta.generator = Some("test-generator".into());
        assert!(merge(&a, &b).unwrap().is_none());
    }
}
