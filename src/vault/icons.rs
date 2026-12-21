use super::*;
use image::{ImageFormat, ImageReader, Limits};
use keepass::db::Icon;
use std::io::Cursor;

const INVALID: &str = "圖示格式或大小不符，已停止寫入。";
const PNG_LIMIT: usize = 512 * 1024;

fn clean_png(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > PNG_LIMIT {
        return Err(INVALID);
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Png);
    let mut limits = Limits::default();
    limits.max_image_width = Some(512);
    limits.max_image_height = Some(512);
    limits.max_alloc = Some(8 * 1024 * 1024);
    reader.limits(limits);
    let pixels = reader.decode().map_err(|_| INVALID)?.into_rgba8();
    let mut png = Cursor::new(Vec::new());
    pixels
        .write_to(&mut png, ImageFormat::Png)
        .map_err(|_| INVALID)?;
    if png.get_ref().len() > PNG_LIMIT {
        return Err(INVALID);
    }
    Ok(png.into_inner())
}

impl Vault {
    pub(crate) fn apply_icons(
        &mut self,
        ids: &[EntryId],
        icons: &[Option<Vec<u8>>],
        selected: Option<EntryId>,
    ) -> Result<Commit> {
        if self.read_only() {
            return Err(READ_ONLY);
        }
        self.check_batch(ids)?;
        if ids.len() != icons.len()
            || icons.iter().flatten().map(Vec::len).sum::<usize>() > 8 * 1024 * 1024
        {
            return Err(INVALID);
        }
        let mut db = self.db.clone();
        let mut total = 0;
        let mut changed = false;
        for (&id, data) in ids.iter().zip(icons) {
            let Some(data) = data else { continue };
            let png = if data.is_empty() {
                Vec::new()
            } else {
                clean_png(data)?
            };
            total += png.len();
            if total > 8 * 1024 * 1024 {
                return Err(INVALID);
            }
            let current = db.entry(id).ok_or(MISSING)?;
            if (png.is_empty() && !matches!(current.icon(), Some(Icon::Custom(_))))
                || current.custom_icon().is_some_and(|icon| icon.data == png)
            {
                continue;
            }
            let existing = db
                .iter_all_custom_icons()
                .find(|i| i.data == png)
                .map(|i| i.id());
            let mut entry = db.entry_mut(id).ok_or(MISSING)?;
            remember_version(
                &mut entry,
                self.db.meta.history_max_items,
                self.db.meta.history_max_size,
            );
            advance(&mut entry.times.last_modification)?;
            // 共用圖示可能仍由其他項目或歷史引用，絕不修改既有圖示內容。
            if png.is_empty() {
                entry.set_icon_builtin(0);
            } else if let Some(icon) = existing {
                entry.set_icon_custom(icon).map_err(|_| INVALID)?;
            } else {
                entry.set_icon_custom_new(png).last_modification_time = (self.db.config.version
                    == DatabaseVersion::KDB4(1))
                .then(crate::EntryTimes::now);
            }
            changed = true;
        }
        if !changed {
            return Err("沒有需要變更的圖示。");
        }
        self.commit(db, selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn png(width: u32) -> Vec<u8> {
        let mut png = Cursor::new(Vec::new());
        image::RgbaImage::new(width, 2)
            .write_to(&mut png, ImageFormat::Png)
            .unwrap();
        png.into_inner()
    }
    #[test]
    fn kdbx40_keeps_icons_and_browser_settings_without_41_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icons.kdbx");
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);
        let group = db.root_mut().add_group().id();
        let id = db.group_mut(group).unwrap().add_entry().id();
        let key = DatabaseKey::new().with_password("test");
        fs::write(&path, encrypted(&db, &key).unwrap()).unwrap();
        let mut vault = Vault::open(&path, "test").unwrap();
        vault.set_rpc_root(group).unwrap();
        vault.apply_icons(&[id], &[Some(png(2))], None).unwrap();
        let opened = Vault::open(&path, "test").unwrap();
        assert!(!opened.read_only());
        assert_eq!(opened.db.config, db.config);
        assert_eq!(opened.rpc_root(), Some(group));
        assert!(opened.db.entry(id).unwrap().custom_icon().is_some());
    }

    #[test]
    fn validated_icons_are_shared_and_reset_preserves_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icons.kdbx");
        let mut vault = Vault::create(&path, "demo", "demo").unwrap();
        let mut ids = Vec::new();
        for title in ["a", "b"] {
            let mut rec = Record::default();
            rec.title = title.into();
            let Commit::Saved(Some(id)) = vault.save(None, &rec).unwrap() else {
                panic!()
            };
            ids.push(id);
        }
        let original = fs::read(&path).unwrap();
        for invalid in [vec![0; 10], vec![0; PNG_LIMIT + 1], png(513)] {
            assert!(
                vault
                    .apply_icons(&ids, &[Some(png(2)), Some(invalid)], None)
                    .is_err()
            );
        }
        assert!(
            vault
                .apply_icons(&[ids[0], ids[0]], &[Some(png(2)), None], None)
                .is_err()
        );
        assert!(original == fs::read(&path).unwrap());
        vault
            .apply_icons(&ids, &[Some(png(2)), Some(png(2))], None)
            .unwrap();
        assert_eq!(vault.db.num_custom_icons(), 1);
        vault
            .apply_icons(&ids, &[Some(vec![]), None], None)
            .unwrap();
        let opened = Vault::open(&path, "demo").unwrap();
        let first = opened.db.entry(ids[0]).unwrap();
        let second = opened.db.entry(ids[1]).unwrap();
        assert_eq!(first.icon(), Some(&Icon::BuiltIn(0)));
        assert_eq!(
            first.historical(1).unwrap().custom_icon().unwrap().id(),
            second.custom_icon().unwrap().id()
        );
    }
}
