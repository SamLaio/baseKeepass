use super::Vault;
use crate::{RpcGroup, RpcSummary, visibility::group_allowed};
use keepass::db::{EntryId, GroupId};

impl Vault {
    pub(crate) fn firefox_search(
        &self,
        keyword: &str,
        selected: Option<&str>,
    ) -> Option<Vec<(crate::Login, bool)>> {
        let query = keyword.trim();
        if !self.allows_plugins()
            || query.is_empty()
            || query.len() > 512
            || keyword.chars().any(char::is_control)
            || selected
                .is_some_and(|id| id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
        let selected = selected
            .map(|id| u128::from_str_radix(id, 16))
            .transpose()
            .ok()?;
        let root = self.rpc_root()?;
        let query = query.to_lowercase();
        let mut results = Vec::new();
        for id in self.visible_ids() {
            if selected.is_some_and(|uuid| uuid != id.uuid().as_u128()) {
                continue;
            }
            let entry = self.db.entry(id)?;
            let Some(url) = crate::visibility::keyword_origin(&self.db, root, &entry, &query)
            else {
                continue;
            };
            let title = entry.get_title().unwrap_or_default();
            let username = entry.get_username().unwrap_or_default();
            if url.len() > 512 || [title, username].iter().any(|s| {
                s.len() > 1024 || s.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{fffe}' | '\u{ffff}')
                })
            }) {
                continue;
            }
            let login = crate::Login {
                id: id.uuid().simple().to_string(),
                title: title.into(),
                username: username.into(),
                url,
                password: selected
                    .and_then(|_| entry.get_password())
                    .unwrap_or_default()
                    .into(),
            };
            results.push((login, true));
            // 第 51 筆只供外掛判斷清單是否截斷。
            if selected.is_some() || results.len() == 51 {
                break;
            }
        }
        Some(results)
    }

    pub(crate) fn rpc_summary(&self, root: GroupId, id: EntryId) -> Option<RpcSummary> {
        let entry = self.db.entry(id)?;
        let origin = crate::plugins::https_origin(entry.get_url()?)?;
        crate::visibility::matches(&self.db, root, id, &origin).then(|| RpcSummary {
            id: id.uuid().simple().to_string(),
            title: entry.get_title().unwrap_or_default().into(),
            origin,
        })
    }

    pub(crate) fn rpc_index(&self) -> Vec<RpcSummary> {
        let Some(root) = self.rpc_root().filter(|_| self.allows_plugins()) else {
            return Vec::new();
        };
        self.visible_ids()
            .into_iter()
            .filter_map(|id| self.rpc_summary(root, id))
            .collect()
    }

    /// 配對識別不含可還原的路徑、伺服器網址、帳號或資料庫金鑰。
    #[cfg(windows)]
    pub(crate) fn pairing_scope(&self) -> Option<([u8; 32], i64)> {
        use sha2::{Digest, Sha256};
        let mut scope = Sha256::new();
        scope.update(b"baseKeepass/KeePassRPC/v1");
        scope.update(self.root_id().uuid().as_bytes());
        if self.is_remote() {
            scope.update(b"remote");
            scope.update(self.remote_identity()?);
        } else {
            scope.update(b"local");
            scope.update(
                self.path
                    .canonicalize()
                    .ok()?
                    .as_os_str()
                    .as_encoded_bytes(),
            );
        }
        let revision = self
            .db
            .meta
            .master_key_changed
            .map_or(i64::MIN, |t| t.and_utc().timestamp());
        Some((scope.finalize().into(), revision))
    }

    pub(crate) fn rpc_destination(&self, uuid: &str) -> Option<GroupId> {
        let root = self.rpc_root()?;
        let id = self
            .db
            .iter_all_groups()
            .find(|group| uuid.eq_ignore_ascii_case(&group.id().uuid().simple().to_string()))?
            .id();
        group_allowed(&self.db, root, id).then_some(id)
    }

    pub(crate) fn rpc_groups(&self) -> Option<RpcGroup> {
        if !self.allows_plugins() {
            return None;
        }
        let root = self.rpc_root()?;
        // 限制深度與回覆大小，超過限制只提供根群組別名，不截斷群組名稱。
        self.rpc_branch(root, root, 0, &mut 256, &mut 32768)
    }

    fn rpc_branch(
        &self,
        root: GroupId,
        id: GroupId,
        depth: usize,
        count: &mut usize,
        bytes: &mut usize,
    ) -> Option<RpcGroup> {
        if depth > 16 {
            return None;
        }
        *count = count.checked_sub(1)?;
        let group = self.db.group(id)?;
        *bytes = bytes.checked_sub(group.name.len())?;
        let mut children = Vec::new();
        for child in group.group_ids() {
            if group_allowed(&self.db, root, child) {
                children.push(self.rpc_branch(root, child, depth + 1, count, bytes)?);
            }
        }
        Some(RpcGroup {
            uuid: id.uuid().simple().to_string(),
            title: group.name.clone(),
            children,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::{Database, DatabaseKey, db::fields::*};

    #[test]
    fn firefox_search_rechecks_visible_entries_without_searching_secrets() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(TITLE, "測試項目");
            entry.set_unprotected(USERNAME, "Someone");
            entry.set_protected(PASSWORD, "excluded-password");
            entry.set_unprotected(NOTES, "excluded-notes");
            entry.set_unprotected("Custom", "excluded-field");
            entry.set_protected("KPRPC JSON", r#"{"AltURLs":["alias.example","http://old.example:443/excluded?hidden=secret"]}"#);
        }).id();
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let mut vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        let uuid = id.uuid().simple().to_string();
        for term in ["項目", "someone", "alias", "OLD.EXAMPLE:443"] {
            let summaries = vault.firefox_search(term, None).unwrap();
            assert_eq!(summaries.len(), 1);
            let (login, manual) = &summaries[0];
            assert!(*manual && login.password.is_empty());
            assert_eq!(login.url, "http://old.example:443");
            assert_eq!(login.id, uuid);
        }
        for term in ["excluded", "secret", "Custom", "*", "o.d"] {
            assert!(vault.firefox_search(term, None).unwrap().is_empty());
            assert!(vault.firefox_search(term, Some(&uuid)).unwrap().is_empty());
        }
        for term in [" ", "some\n", &"a".repeat(513)] {
            assert!(vault.firefox_search(term, None).is_none());
        }
        assert!(vault.firefox_search("alias", Some("invalid")).is_none());
        assert!(vault.login_ids("https://old.example").is_empty());
        for rule in [
            r#"{"Hide":true}"#,
            r#"{"BlockedURLs":["https://example.org"]}"#,
            r#"{"BlockHostnameOnlyMatch":true}"#,
            "invalid",
        ] {
            vault.db.entry_mut(id).unwrap().edit(|entry| {
                entry.set_unprotected(URL, "https://alias.example");
                entry.set_protected("KPRPC JSON", rule);
            });
            assert!(vault.firefox_search("alias", None).unwrap().is_empty());
            assert!(
                vault
                    .firefox_search("alias", Some(&uuid))
                    .unwrap()
                    .is_empty()
            );
        }
        vault.db.entry_mut(id).unwrap().fields.remove("KPRPC JSON");
        assert_eq!(vault.firefox_search("alias", Some(&uuid)).unwrap().len(), 1);
        vault.db.entry_mut(id).unwrap().edit(|entry| {
            entry.times.expires = Some(true);
            entry.times.expiry = crate::EntryTimes::epoch();
        });
        assert!(
            vault
                .firefox_search("alias", Some(&uuid))
                .unwrap()
                .is_empty()
        );
        vault.invalidate();
        assert!(vault.firefox_search("alias", None).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn pairing_scope_separates_copies_and_invalidates_after_rekey() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one.kdbx");
        let other = dir.path().join("two.kdbx");
        let mut vault = Vault::create(&path, "one", "one").unwrap();
        let initial = vault.pairing_scope().unwrap();
        std::fs::copy(&path, &other).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let mut remote = Vault::open_remote(&bytes, "one", &mut None).unwrap();
        assert_eq!(remote.pairing_scope(), None);
        remote.set_remote_identity(Some(
            crate::remote::identity("https://test.invalid/a").unwrap(),
        ));
        let first_remote = remote.pairing_scope().unwrap();
        assert_ne!(first_remote.0, initial.0);
        remote.set_remote_identity(Some(
            crate::remote::identity("webdavs://test.invalid/a").unwrap(),
        ));
        assert_eq!(remote.pairing_scope(), Some(first_remote));
        remote.set_remote_identity(Some(
            crate::remote::identity("https://test.invalid/b").unwrap(),
        ));
        assert_ne!(remote.pairing_scope(), Some(first_remote));
        assert_eq!(
            Vault::open(&path, "one").unwrap().pairing_scope(),
            Some(initial)
        );
        assert_ne!(
            Vault::open(&other, "one")
                .unwrap()
                .pairing_scope()
                .unwrap()
                .0,
            initial.0
        );
        vault.rekey("one".into(), "two".into(), "two").unwrap();
        let current = Vault::open(&path, "two").unwrap().pairing_scope().unwrap();
        assert_eq!(current.0, initial.0);
        assert_ne!(current.1, initial.1);
    }

    #[test]
    fn hidden_and_recycled_groups_can_neither_be_listed_nor_targeted() {
        let mut db = Database::new();
        let visible = db.root_mut().add_group().id();
        let sub = db.group_mut(visible).unwrap().add_group().id();
        let hidden = db.root_mut().add_group().id();
        db.group_mut(hidden).unwrap().enable_searching = Some(false);
        let descendant = db.group_mut(hidden).unwrap().add_group().id();
        let recycled = db.root_mut().add_group().id();
        db.meta.recyclebin_uuid = Some(recycled.uuid());
        let template = db.root_mut().add_group().id();
        db.meta.entry_templates_group = Some(template.uuid());
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let vault = Vault::open_remote(&bytes, "test", &mut None).unwrap();
        let root = vault.rpc_groups().unwrap();
        assert_eq!(root.children.len(), 1);
        let folder = &root.children[0].children[0];
        assert_eq!(vault.rpc_destination(&folder.uuid), Some(sub));
        for id in [hidden, descendant, recycled, template] {
            assert!(
                vault
                    .rpc_destination(&id.uuid().simple().to_string())
                    .is_none()
            );
        }
    }
}
