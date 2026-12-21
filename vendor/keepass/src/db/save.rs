use thiserror::Error;

use crate::{config::DatabaseVersion, db::Database, DatabaseKey, CURRENT_TARGET_DATABASE_VERSION};

impl Database {
    /// 判斷儲存目前內容是否需要 KDBX 4.1，包括歷史項目。
    pub fn requires_kdbx41(&self) -> bool {
        let dated = |item: &crate::db::CustomDataItem| item.last_modification_time.is_some();
        let needs_41 =
            |entry: &crate::db::Entry| !entry.quality_check || entry.custom_data.values().any(dated);
        self.meta.custom_data.values().any(dated)
            || self.custom_icons.values().any(|icon| {
                icon.name.as_ref().is_some_and(|name| !name.is_empty())
                    || icon.last_modification_time.is_some()
            })
            || self
                .groups
                .values()
                .any(|group| !group.tags.is_empty() || group.custom_data.values().any(dated))
            || self.entries.values().any(|entry| {
                needs_41(entry)
                    || entry
                        .history
                        .as_ref()
                        .is_some_and(|h| h.entries.iter().any(needs_41))
            })
    }

    /// Upgrades the database to the current format version supported for saving.
    pub fn upgrade(&mut self) -> Result<(), DatabaseUpgradeError> {
        let can_upgrade = match (&self.config.version, &CURRENT_TARGET_DATABASE_VERSION) {
            (DatabaseVersion::KDB4(current), DatabaseVersion::KDB4(target)) => current < target,
            _ => false,
        };

        if can_upgrade {
            self.config.version = CURRENT_TARGET_DATABASE_VERSION;
            return Ok(());
        }

        if self.config.version == CURRENT_TARGET_DATABASE_VERSION {
            return Ok(());
        }

        Err(DatabaseUpgradeError {
            from_version: self.config.version.clone(),
            to_version: CURRENT_TARGET_DATABASE_VERSION,
        })
    }

    /// Saves the database to the given destination, using the provided key for encryption.
    pub fn save(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<(), DatabaseSaveError> {
        use crate::format::kdbx4::dump_kdbx4;

        match self.config.version {
            DatabaseVersion::KDB(_) => {
                Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone()))
            }
            DatabaseVersion::KDB2(_) => {
                Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone()))
            }
            DatabaseVersion::KDB3(_) => {
                Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone()))
            }
            DatabaseVersion::KDB4(_) => dump_kdbx4(self, &key, destination),
        }
    }
}

/// Error returned when a database cannot be upgraded to the current version.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("Upgrading database from {from_version} to {to_version} is not supported")]
pub struct DatabaseUpgradeError {
    /// Version of the database before the attempted upgrade.
    pub from_version: DatabaseVersion,

    /// Version to which the database would have been upgraded.
    pub to_version: DatabaseVersion,
}

/// Errors that can occur during saving of the database to a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseSaveError {
    /// I/O errors that can occur while writing the database to the destination, such as file system errors
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Errors related to XML serialization of the database
    #[error(transparent)]
    Serialization(#[from] quick_xml::SeError),

    /// Errors related to database key operations
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to encryption operations
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to random number generation
    #[error(transparent)]
    Random(#[from] getrandom::Error),

    /// 資料庫包含 KDBX 4.0 無法完整表示的內容。
    #[error("目前內容需要 KDBX 4.1，無法以 KDBX 4.0 儲存。")]
    Kdbx41Required,

    /// Attempted to save a database with an unsupported version.
    #[error("無法儲存資料庫版本 {0}。")]
    UnsupportedVersion(DatabaseVersion),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_versions_and_incompatible_content_write_nothing() {
        let mut db = Database::new();
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();
        db.config.version = DatabaseVersion::KDB4(2);
        assert!(matches!(
            db.save(&mut output, key.clone()),
            Err(DatabaseSaveError::UnsupportedVersion(_))
        ));
        db.config.version = DatabaseVersion::KDB4(0);
        db.root_mut().tags.push("4.1".into());
        assert!(matches!(
            db.save(&mut output, key),
            Err(DatabaseSaveError::Kdbx41Required)
        ));
        assert!(output.is_empty());
    }

    #[test]
    fn detect_kdbx41_only_data() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let icon = db.entry_mut(id).unwrap().set_icon_custom_new(vec![1]).id();
        assert!(db.requires_kdbx41());
        db.custom_icon_mut(icon).unwrap().last_modification_time = None;
        assert!(!db.requires_kdbx41());
        db.custom_icon_mut(icon).unwrap().name = Some("icon".into());
        assert!(db.requires_kdbx41());
        db.custom_icon_mut(icon).unwrap().name = None;

        let mut old = db.entry(id).unwrap().clone();
        old.quality_check = false;
        db.entry_mut(id).unwrap().history.as_mut().unwrap().add_entry(old);
        assert!(db.requires_kdbx41());
        db.entry_mut(id).unwrap().history = None;
        assert!(!db.requires_kdbx41());
        db.meta
            .custom_data
            .entry("data".into())
            .or_default()
            .last_modification_time = Some(crate::db::Times::now());
        assert!(db.requires_kdbx41());
    }

    #[test]
    fn kdbx40_database_can_be_upgraded_and_saved() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();

        db.root_mut().add_entry().tags.push("4.0".into());
        db.save(&mut output, key.clone()).unwrap();
        let reopened = Database::open(&mut output.as_slice(), key.clone()).unwrap();
        assert_eq!(reopened.config.version, DatabaseVersion::KDB4(0));
        output.clear();

        db.upgrade().unwrap();
        db.save(&mut output, key.clone()).unwrap();

        let reopened = Database::open(&mut output.as_slice(), key).unwrap();
        assert_eq!(reopened.config.version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn upgrade_does_not_downgrade_a_newer_database() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(2);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB4(2));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB4(2));
    }

    #[test]
    fn upgrading_current_database_is_a_noop() {
        let mut db = Database::new();

        db.upgrade().unwrap();

        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn upgrade_does_not_convert_older_major_versions() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB3(1);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB3(1));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB3(1));
    }
}
