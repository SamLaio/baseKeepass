use super::*;
use chrono::{Datelike, NaiveDateTime, Timelike};
use keepass::db::AutoType;

#[derive(Clone, PartialEq)]
pub(crate) struct Properties {
    pub tags: Vec<String>,
    pub expires: Option<bool>,
    pub expiry: NaiveDateTime,
    pub override_url: Option<String>,
    pub extra_urls: Option<Zeroizing<Vec<String>>>,
    pub autotype: Option<AutoType>,
}

impl Default for Properties {
    fn default() -> Self {
        Self {
            tags: Vec::new(),
            expires: Some(false),
            expiry: crate::EntryTimes::now() + chrono::Duration::days(30),
            override_url: None,
            extra_urls: Some(Zeroizing::default()),
            autotype: Some(AutoType {
                enabled: true,
                ..Default::default()
            }),
        }
    }
}

impl Properties {
    pub(crate) fn editable_override(url: &str) -> bool {
        !url.contains(['{', '}']) && crate::plugins::https_origin(url).is_some()
    }

    pub(super) fn validate(&self) -> Result<()> {
        if self
            .tags
            .iter()
            .any(|tag| tag.trim().is_empty() || tag.contains([';', ',', '\r', '\n', '\0']))
        {
            return Err("標籤請以分號或逗號分隔，不可含換行。");
        }
        if !(1..=9999).contains(&self.expiry.year()) || self.expiry.nanosecond() != 0 {
            return Err("到期時間超出資料庫支援的範圍。");
        }
        Ok(())
    }

    pub(super) fn differs(&self, entry: &Entry) -> bool {
        self.tags != entry.tags
            || self.expires != entry.times.expires
            || self.expiry != entry.times.expiry
            || self.override_url != entry.override_url
            || self.autotype != entry.autotype
    }
}

impl Vault {
    pub(crate) fn properties(&self, id: EntryId) -> Option<Properties> {
        let entry = self.db.entry(id)?;
        self.check_group(entry.parent().id()).ok()?;
        Some(Properties {
            tags: entry.tags.clone(),
            expires: entry.times.expires,
            expiry: entry.times.expiry,
            override_url: entry.override_url.clone(),
            extra_urls: aliases::read(&entry).ok(),
            autotype: entry.autotype.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_override_and_expiration_roundtrip_without_changing_the_login_origin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("template.kdbx");
        let mut v = Vault::create(&path, "test", "test").unwrap();
        let mut record = Record::default();
        record.title = "example".into();
        record.url = "https://first.invalid/account".into();
        let Commit::Saved(Some(id)) = v.save(None, &record).unwrap() else {
            panic!()
        };
        let mut props = v.properties(id).unwrap();
        props.expires = Some(true);
        props.expiry = crate::EntryTimes::now() + chrono::Duration::days(10);
        let before = fs::read(&path).unwrap();
        for invalid in [
            "cmd://bad",
            "https://site.invalid/{PASSWORD}",
            "http://site.invalid",
            "https://user:pass@site.invalid",
        ] {
            props.override_url = Some(invalid.into());
            assert!(
                v.save_edit(Some(id), &record, None, None, None, Some(&props))
                    .is_err()
            );
        }
        assert_eq!(fs::read(&path).unwrap(), before);
        props.override_url = Some("https://second.invalid/".into());
        v.save_edit(Some(id), &record, None, None, None, Some(&props))
            .unwrap();
        let mut reopened = Vault::open(&path, "test").unwrap();
        assert!(reopened.properties(id).unwrap() == props);
        assert!(reopened.login_ids("https://second.invalid").is_empty());
        assert_eq!(reopened.login_ids("https://first.invalid"), [id]);
        reopened.restore_version(id, 0).unwrap();
        let old = reopened.properties(id).unwrap();
        assert!(old.override_url.is_none() && old.expires != Some(true));
    }

    #[test]
    fn tags_expiration_and_record_change_in_one_revision_and_restore_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tags.kdbx");
        let mut vault = Vault::create(&path, "test", "test").unwrap();
        let mut record = Record::default();
        record.title = "first".into();
        record.url = "https://example.org/login".into();
        let mut props = Properties {
            tags: vec!["工作".into(), "site".into()],
            ..Default::default()
        };
        let Commit::Saved(Some(id)) = vault
            .save_edit(None, &record, None, None, None, Some(&props))
            .unwrap()
        else {
            panic!()
        };
        let original = props.clone();
        props.tags = vec!["changed".into()];
        props.expires = Some(true);
        props.expiry = crate::EntryTimes::epoch();
        record.title = "second".into();
        vault
            .save_edit(Some(id), &record, None, None, None, Some(&props))
            .unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        assert!(vault.properties(id).unwrap() == props);
        assert_eq!(vault.versions(id).len(), 1);
        assert!(vault.login_ids("https://example.org").is_empty());
        vault.restore_version(id, 0).unwrap();
        let restored = Vault::open(&path, "test").unwrap();
        assert!(restored.properties(id).unwrap() == original);
        assert_eq!(restored.login_ids("https://example.org"), [id]);
    }
}
