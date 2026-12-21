//! 附件編號只在各自的資料庫內有意義。讓 keepass 負責搬移及重新編號，
//! 再依檔名、保護狀態和完整位元組核對每個版本。
use super::{ATTACHMENTS, CONFLICT, Result, history, same_entry, same_history};
use keepass::{
    Database,
    db::{Entry, EntryRef, History, Times},
};
use std::collections::BTreeMap;

pub(super) fn same(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    a.attachments().count() == b.attachments().count()
        && a.attachments_named().all(|(name, file)| {
            b.attachment_by_name(name).is_some_and(|other| {
                file.data.is_protected() == other.data.is_protected() && file.data == other.data
            })
        })
}

pub(super) fn same_past(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    history(a).len() == history(b).len()
        && (0..history(a).len()).all(|i| {
            a.historical(i)
                .zip(b.historical(i))
                .is_some_and(|(x, y)| same(&x, &y))
        })
}

fn has_files(entry: &EntryRef<'_>) -> bool {
    entry.attachments().next().is_some()
        || (0..history(entry).len()).any(|i| {
            entry
                .historical(i)
                .is_some_and(|v| v.attachments().next().is_some())
        })
}

// keepass 在同秒時會略過一端的歷史，還可能把同秒的不同快照去重。
// 僅在合併用的工作副本裡，依序以秒數編碼本機歷史、遠端歷史、舊現值與新現值。
// 不變更移動、過期或存取時間。還原時所有版本都必須存在且與兩份原件逐一相符。
fn slot(index: usize) -> chrono::NaiveDateTime {
    Times::epoch() + chrono::Duration::seconds(index as i64)
}

fn tag(entry: &mut Entry, offset: usize, current: usize) {
    let mut snapshots = History::default();
    for (i, old) in history(entry).iter().enumerate().rev() {
        let mut copy = old.clone();
        copy.times.last_modification = Some(slot(i + offset));
        snapshots.add_entry(copy);
    }
    entry.history = Some(snapshots);
    entry.times.last_modification = Some(slot(current));
}

pub(super) fn stage(
    a: &mut keepass::db::EntryMut<'_>,
    b: &mut keepass::db::EntryMut<'_>,
) -> Result<bool> {
    if !has_files(&a.as_ref()) && !has_files(&b.as_ref()) {
        return Ok(false);
    }
    if a.times.last_modification == b.times.last_modification && !same(&a.as_ref(), &b.as_ref()) {
        return Err(CONFLICT);
    }
    let local = history(a).len();
    let count = local + history(b).len();
    let newer = b.times.last_modification > a.times.last_modification;
    tag(a, 0, count + usize::from(!newer));
    tag(b, local, count + usize::from(newer));
    Ok(true)
}

pub(super) fn restore(
    a: &EntryRef<'_>,
    b: &EntryRef<'_>,
    current: &EntryRef<'_>,
) -> Result<Option<History>> {
    let (old, winner) = if b.times.last_modification > a.times.last_modification {
        (a, b)
    } else {
        (b, a)
    };
    let local = history(a).len();
    let count = local + history(b).len();
    if current.times.last_modification != Some(slot(count + 1))
        || history(current).len() != count + 1
        || !same(winner, current)
    {
        return Err(ATTACHMENTS);
    }
    let backup = !same_entry(a, b) || !same(a, b);
    let unchanged = !backup && same_history(history(a), history(b)) && same_past(a, b);
    let mut slots = vec![None; count + 1];
    for (i, version) in history(current).iter().enumerate() {
        let timestamp = version.times.last_modification.ok_or(ATTACHMENTS)?;
        let n =
            usize::try_from((timestamp - Times::epoch()).num_seconds()).map_err(|_| ATTACHMENTS)?;
        if slots.get_mut(n).ok_or(ATTACHMENTS)?.replace(i).is_some() {
            return Err(ATTACHMENTS);
        }
    }
    let mut ordered = BTreeMap::new();
    for (n, index) in slots.into_iter().enumerate() {
        let version = current
            .historical(index.ok_or(ATTACHMENTS)?)
            .ok_or(ATTACHMENTS)?;
        let expected = if n < local {
            a.historical(n)
        } else if n < count {
            b.historical(n - local)
        } else {
            old.database().entry(old.id())
        }
        .ok_or(ATTACHMENTS)?;
        let mut copy = version.clone();
        copy.times.last_modification = expected.times.last_modification;
        // keepass 先移動本機項目，再把將被遠端取代的現值存成快照。
        // 僅在該快照確實沿用遠端的新位置時間時，還原移動前的本機時間。
        if n == count
            && b.times.last_modification > a.times.last_modification
            && a.parent().id() != b.parent().id()
            && current.parent().id() == b.parent().id()
            && a.times.location_changed.is_some()
            && b.times.location_changed > a.times.location_changed
            && copy.times.location_changed == b.times.location_changed
        {
            copy.times.location_changed = a.times.location_changed;
        }
        if copy.id() != expected.id()
            || copy.times != expected.times
            || !same_entry(&copy, &expected)
            || !same(&version, &expected)
        {
            return Err(ATTACHMENTS);
        }
        if unchanged || (n == count && !backup) {
            continue;
        }
        let bucket = ordered
            .entry(copy.times.last_modification)
            .or_insert_with(Vec::<(usize, Entry)>::new);
        if !bucket.iter().any(|(idx, existing)| {
            same_entry(existing, &copy)
                && current
                    .historical(*idx)
                    .is_some_and(|prior| same(&prior, &version))
        }) {
            bucket.push((index.ok_or(ATTACHMENTS)?, copy));
        }
    }
    if unchanged {
        return Ok(a.history.clone());
    }
    let mut result = History::default();
    for (_, entry) in ordered.into_values().flatten().rev() {
        result.add_entry(entry);
    }
    Ok(Some(result))
}

pub(super) fn verify_new(merged: &Database, a: &Database, b: &Database) -> Result<()> {
    for (from, other) in [(a, b), (b, a)] {
        if from.num_attachments() == 0 {
            continue;
        }
        for e in from
            .iter_all_entries()
            .filter(|e| other.entry(e.id()).is_none())
        {
            let dest = merged.entry(e.id()).ok_or(ATTACHMENTS)?;
            if !same(&e, &dest) || !same_past(&e, &dest) {
                return Err(ATTACHMENTS);
            }
        }
    }
    Ok(())
}
