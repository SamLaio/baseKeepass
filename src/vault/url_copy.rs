//! 只在供使用者另存的副本中建立欄位，外掛只取得數量。
use super::*;
use crate::{Plugin, egui::Ui, visibility};
use details::Field;
use std::collections::HashSet;

#[derive(Default)]
pub(crate) struct Preview {
    rows: Vec<(EntryId, Vec<Field>)>,
    skipped: usize,
    result: Option<Result<()>>,
}

impl Vault {
    fn preview_urls(&self, prefix: &str) -> Preview {
        let mut plan = Preview::default();
        for id in self.visible_ids() {
            let Some(entry) = self.db.entry(id) else {
                continue;
            };
            let Ok(urls) = aliases::read(&entry) else {
                plan.skipped += 1;
                continue;
            };
            if urls.is_empty() {
                continue;
            }
            let protected = self
                .db
                .meta
                .memory_protection
                .as_ref()
                .is_some_and(|m| m.protect_url)
                || visibility::ENTRY_CONFIGS
                    .iter()
                    .any(|&key| entry.fields.get(key).is_some_and(|v| v.is_protected()));
            let mut seen: HashSet<&str> = entry
                .fields
                .iter()
                .filter(|(key, _)| key.starts_with(prefix))
                .map(|(_, value)| value.as_str())
                .collect();
            let mut numbers = (1..).map(|n| format!("{prefix} {n}")).filter(|name| {
                !entry.fields.contains_key(name) && !entry.custom_data.contains_key(name)
            });
            let mut fields = Vec::new();
            for url in urls.iter() {
                if !visibility::valid_alt_url(url) || !seen.insert(url.as_str()) {
                    plan.skipped += 1;
                    continue;
                }
                fields.push(Field {
                    name: numbers.next().unwrap(),
                    value: url.clone(),
                    protected,
                });
            }
            if !fields.is_empty() {
                plan.rows.push((id, fields));
            }
        }
        plan
    }

    fn save_url_copy(&self, path: &Path, prefix: &str, plan: &Preview) -> Result<()> {
        let key = self.write_key.as_ref().ok_or(READ_ONLY)?;
        if path
            .extension()
            .is_none_or(|s| !s.eq_ignore_ascii_case("kdbx"))
            || path.try_exists().unwrap_or(true)
            || path == self.path
        {
            return Err("請另選尚不存在的 .kdbx 檔名。");
        }
        if !self.allows_plugins()
            || plan.rows.is_empty()
            || plan.rows != self.preview_urls(prefix).rows
        {
            return Err("待轉換項目已變更或為空，請重新預覽。");
        }
        let mut db = self.db.clone();
        for (id, fields) in &plan.rows {
            let mut entry = db.entry_mut(*id).ok_or(MISSING)?;
            // 暫時轉換不套用歷史清理上限，避免移除來源原有的版本。
            remember_version(&mut entry, Some(-1), Some(-1));
            advance(&mut entry.times.last_modification)?;
            for field in fields {
                if field.protected {
                    entry.set_protected(&field.name, &field.value);
                } else {
                    entry.set_unprotected(&field.name, &field.value);
                }
            }
        }
        Self::save_new(path, db, key.clone()).map(|_| ())
    }

    pub(crate) fn url_copy_ui(
        &self,
        ui: &mut Ui,
        plugin: &dyn Plugin,
        prefix: &str,
        state: &mut Option<Preview>,
    ) {
        if prefix.trim().is_empty() || prefix.len() > 96 || prefix.chars().any(char::is_control) {
            ui.label("外掛指定的欄位名稱無效。");
            return;
        }
        ui.label(
            "預覽時只交給外掛統計數量。另存完整的加密副本，沿用原主密碼及金鑰檔，不會修改原庫。",
        );
        if ui.button("預覽額外網址轉換").clicked() {
            *state = Some(self.preview_urls(prefix));
        }
        let Some(plan) = state else { return };
        plugin.url_copy_preview(
            ui,
            plan.rows.len(),
            plan.rows.iter().map(|(_, fields)| fields.len()).sum(),
            plan.skipped,
        );
        if plan.rows.is_empty() {
            return;
        }
        if ui.button("另存加密副本…").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("另存轉換後的資料庫")
                .add_filter("KeePass 資料庫", &["kdbx"])
                .set_file_name("額外網址副本.kdbx")
                .save_file()
        {
            plan.result = Some(self.save_url_copy(&path, prefix, plan));
        }
        if let Some(result) = plan.result {
            ui.label(
                result
                    .err()
                    .unwrap_or("已另存並驗證加密副本，仍在使用原庫。"),
            );
        }
        for (id, fields) in &plan.rows {
            let Some(entry) = self.db.entry(*id) else {
                continue;
            };
            let title = entry
                .fields
                .get(TITLE)
                .filter(|f| !f.is_protected())
                .map_or("未命名或受保護的項目", |f| f.as_str());
            let names = fields
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join("、");
            ui.label(format!("{title}　→　{names}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::CustomDataValue;

    #[test]
    fn url_copy_keeps_source_and_key_and_skips_duplicates() {
        for minor in [0, 1] {
            check_url_copy(minor);
        }
    }

    fn check_url_copy(minor: u16) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.kdbx");
        let copy = dir.path().join("copy.kdbx");
        let key = dir.path().join("key");
        fs::write(&key, [7; 32]).unwrap();
        let credentials = Credentials {
            password: Some("test"),
            file: Some(&key),
        };
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(minor);
        let first = db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected("額外網址 1", "existing");
            entry.set_protected(PASSWORD, "do not copy");
            entry.set_protected("KPRPC JSON", r#"{"AltURLs":["alias.example","alias.example","https://b.example/","","*.example"],"BlockedURLs":["blocked.example"],"RegExURLs":["pattern"]}"#);
        }).id();
        let second = db
            .root_mut()
            .add_entry()
            .edit(|entry| {
                entry
                    .custom_data
                    .entry("KeePassRPC JSON".into())
                    .or_default()
                    .value = Some(CustomDataValue::String(
                    r#"{"version":2,"altUrls":["http://plain.example:81"]}"#.into(),
                ));
            })
            .id();
        let bin = db.root_mut().add_group().id();
        db.meta.recyclebin_uuid = Some(bin.uuid());
        db.group_mut(bin)
            .unwrap()
            .add_entry()
            .set_unprotected("KPRPC JSON", r#"{"AltURLs":["deleted.example"]}"#);
        db.root_mut()
            .add_entry()
            .set_unprotected("KPRPC JSON", "bad");
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected("KPRPC JSON", r#"{"AltURLs":["conflict.example"]}"#);
            entry.set_unprotected("KeePassRPC JSON", "{}");
        });
        fs::write(
            &source,
            encrypted(&db, &credentials.key().unwrap()).unwrap(),
        )
        .unwrap();
        let before = fs::read(&source).unwrap();
        let mut vault = Vault::open(&source, credentials).unwrap();
        let plan = vault.preview_urls("額外網址");
        assert_eq!(plan.rows.len(), 2);
        assert_eq!(plan.skipped, 5);
        assert!(!copy.exists());
        assert!(vault.save_url_copy(&source, "額外網址", &plan).is_err());
        assert!(vault.save_url_copy(&copy, "異動", &plan).is_err());
        vault.save_url_copy(&copy, "額外網址", &plan).unwrap();
        let created = fs::read(&copy).unwrap();
        assert!(vault.save_url_copy(&copy, "額外網址", &plan).is_err());
        assert_eq!(fs::read(&copy).unwrap(), created);
        assert_eq!(fs::read(&source).unwrap(), before);
        assert!(vault.db.entry(first).unwrap().get("額外網址 2").is_none());
        assert!(Vault::open(&copy, "test").is_err());
        let converted = Vault::open(&copy, credentials).unwrap();
        assert_eq!(converted.db.config, db.config);
        assert!(converted.preview_urls("額外網址").rows.is_empty());
        let entry = converted.db.entry(first).unwrap();
        assert_eq!(entry.get("額外網址 1"), Some("existing"));
        assert_eq!(entry.get("額外網址 2"), Some("alias.example"));
        assert_eq!(entry.get("額外網址 3"), Some("https://b.example/"));
        assert!(entry.fields["額外網址 2"].is_protected());
        assert_eq!(
            entry.get("KPRPC JSON"),
            db.entry(first).unwrap().get("KPRPC JSON")
        );
        assert!(entry.historical(0).unwrap().get("額外網址 2").is_none());
        let entry = converted.db.entry(second).unwrap();
        assert_eq!(entry.custom_data, db.entry(second).unwrap().custom_data);
        assert_eq!(entry.get("額外網址 1"), Some("http://plain.example:81"));
        vault.write_key = None;
        assert!(
            vault
                .save_url_copy(&dir.path().join("read-only.kdbx"), "額外網址", &plan)
                .is_err()
        );
    }
}
