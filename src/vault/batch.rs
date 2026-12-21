use super::*;
use crate::{EntryTimes, SelectedEntry, SelectionKind};
use std::collections::HashSet;

pub(super) fn validate_times(times: &EntryTimes) -> Result<()> {
    for value in [times.creation, times.last_modification, times.last_access]
        .into_iter()
        .flatten()
    {
        // KeePass 的日期範圍是西元 1 至 9999 年，KDBX 只儲存整秒。
        if !(-62_135_596_800..=253_402_300_799).contains(&value.and_utc().timestamp())
            || value.and_utc().timestamp_subsec_nanos() != 0
        {
            return Err("時間超出資料庫支援的範圍。");
        }
    }
    Ok(())
}

fn three_times(times: &EntryTimes) -> EntryTimes {
    let mut only = EntryTimes::default();
    only.creation = times.creation;
    only.last_modification = times.last_modification;
    only.last_access = times.last_access;
    only
}

impl Vault {
    pub(super) fn check_batch(&self, ids: &[EntryId]) -> Result<()> {
        let mut visible = self.visible_ids().into_iter().collect::<HashSet<_>>();
        if !self.allows_plugins() || ids.is_empty() || ids.iter().any(|id| !visible.remove(id)) {
            return Err("選取項目已變更，請重新選擇。");
        }
        Ok(())
    }

    pub(crate) fn selected_rows(
        &self,
        ids: &[EntryId],
        kind: SelectionKind,
    ) -> Result<Vec<SelectedEntry>> {
        self.check_batch(ids)?;
        if matches!(kind, SelectionKind::Timestamps | SelectionKind::Edit) && self.read_only() {
            return Err(READ_ONLY);
        }
        ids.iter()
            .map(|&id| {
                let entry = self.db.entry(id).ok_or(MISSING)?;
                let mut record = Record::default();
                let mut times = None;
                record.title = entry.get_title().unwrap_or_default().into();
                match kind {
                    SelectionKind::Edit => {
                        if !self.eligible_detail(id, false) {
                            return Err(MISSING);
                        }
                    }
                    SelectionKind::Export => record = Record::from_entry(&entry),
                    SelectionKind::Credentials => {
                        record.username = entry.get_username().unwrap_or_default().into();
                        record.password = entry.get_password().unwrap_or_default().into();
                    }
                    SelectionKind::Passwords => {
                        record.password = entry.get_password().unwrap_or_default().into()
                    }
                    SelectionKind::Urls => record.url = entry.get(URL).unwrap_or_default().into(),
                    SelectionKind::Timestamps => times = Some(three_times(&entry.times)),
                }
                Ok(SelectedEntry { record, times })
            })
            .collect()
    }

    pub(crate) fn folder_export(
        &self,
        ids: &[EntryId],
    ) -> Result<(Vec<SelectedEntry>, Vec<String>)> {
        let mut rows = self.selected_rows(ids, SelectionKind::Credentials)?;
        let mut folders = Vec::with_capacity(rows.len());
        for (row, &id) in rows.iter_mut().zip(ids) {
            let entry = self.db.entry(id).ok_or(MISSING)?;
            row.record.notes = entry.get(NOTES).unwrap_or_default().into();
            folders.push(entry.parent().name.clone());
        }
        Ok((rows, folders))
    }

    pub(crate) fn apply_edits(
        &mut self,
        ids: &[EntryId],
        edit: &crate::BatchEdit,
        selected: Option<EntryId>,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_batch(ids)?;
        let fields = [TITLE, USERNAME, PASSWORD, URL, NOTES];
        for (name, value) in fields.into_iter().zip(edit.values()) {
            if let Some(value) = value
                && (value.contains('\0')
                    || name != PASSWORD
                        && (name == TITLE || !value.is_empty())
                        && value.trim().is_empty())
            {
                return Err("標題不能留空，欄位也不能只包含空白或無效字元。");
            }
        }
        let mut db = self.db.clone();
        let p = db.meta.memory_protection.clone().unwrap_or_default();
        let defaults = [
            p.protect_title,
            p.protect_username,
            true,
            p.protect_url,
            p.protect_notes,
        ];
        let mut changed = false;
        for &id in ids {
            if !self.eligible_detail(id, false) {
                return Err(MISSING);
            }
            let mut e = db.entry_mut(id).ok_or(MISSING)?;
            let mut saved = false;
            for ((field, default), value) in fields.into_iter().zip(defaults).zip(edit.values()) {
                let Some(value) = value else { continue };
                if e.get(field).unwrap_or_default() == value {
                    continue;
                }
                if !saved {
                    remember_version(
                        &mut e,
                        self.db.meta.history_max_items,
                        self.db.meta.history_max_size,
                    );
                    advance(&mut e.times.last_modification)?;
                    saved = true;
                    changed = true;
                }
                if e.fields
                    .get(field)
                    .map_or(default, |old| old.is_protected())
                {
                    e.set_protected(field, value);
                } else {
                    e.set_unprotected(field, value);
                }
            }
        }
        if !changed {
            return Err("選取項目沒有待寫入的變更。");
        }
        self.commit(db, selected)
    }

    pub(crate) fn apply_times(
        &mut self,
        ids: &[EntryId],
        times: &[EntryTimes],
        selected: Option<EntryId>,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_batch(ids)?;
        if ids.len() != times.len() || times.iter().any(|t| three_times(t) != *t) {
            return Err("外掛提供的時間資料不符，已停止寫入。");
        }
        let mut db = self.db.clone();
        for (&id, values) in ids.iter().zip(times) {
            validate_times(values)?;
            let mut entry = db.entry_mut(id).ok_or(MISSING)?;
            entry.times.creation = values.creation;
            entry.times.last_modification = values.last_modification;
            entry.times.last_access = values.last_access;
        }
        self.commit(db, selected)
    }
}
