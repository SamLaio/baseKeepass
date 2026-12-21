//! 只替換 KeePassRPC 設定中的額外網址，其他資料保留原始 JSON。
use super::*;
use crate::visibility::{ALT_URLS, ENTRY_CONFIGS, valid_alt_url};
use keepass::db::CustomDataValue;
use serde::de::{Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::collections::HashSet;

const INVALID: &str = "KeePassRPC 設定衝突或格式不支援，無法修改額外網址。";

fn source(entry: &Entry) -> Result<Option<(&'static str, &str)>> {
    let mut source = None;
    for name in ENTRY_CONFIGS {
        if let Some(value) = entry.get(name)
            && source.replace((name, value)).is_some()
        {
            return Err(INVALID);
        }
        if let Some(item) = entry.custom_data.get(name) {
            let Some(CustomDataValue::String(json)) = &item.value else {
                return Err(INVALID);
            };
            if source.replace((name, json.as_str())).is_some() {
                return Err(INVALID);
            }
        }
    }
    Ok(source)
}

struct UrlField;
impl<'de> Visitor<'de> for UrlField {
    type Value = (u8, Option<&'de str>);
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("KeePassRPC 設定")
    }

    fn visit_map<M: MapAccess<'de>>(
        self,
        mut map: M,
    ) -> std::result::Result<Self::Value, M::Error> {
        let mut seen = HashSet::new();
        let mut version = 1;
        let mut urls = None;
        while let Some(key) = map.next_key::<String>()? {
            let lower = key.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                return Err(M::Error::custom(INVALID));
            }
            match lower.as_str() {
                "version" => version = map.next_value()?,
                "alturls" if ALT_URLS.contains(&key.as_str()) => {
                    urls = Some(map.next_value::<&RawValue>()?.get());
                }
                "alturls" => return Err(M::Error::custom(INVALID)),
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok((version, urls))
    }
}

fn parse(json: &str) -> Result<(u8, Option<&str>)> {
    let mut decoder = serde_json::Deserializer::from_str(json);
    let config = decoder.deserialize_map(UrlField).map_err(|_| INVALID)?;
    decoder.end().map_err(|_| INVALID)?;
    if !matches!(config.0, 1 | 2) {
        return Err(INVALID);
    }
    Ok(config)
}

pub(super) fn read(entry: &Entry) -> Result<Zeroizing<Vec<String>>> {
    let Some((_, json)) = source(entry)? else {
        return Ok(Zeroizing::default());
    };
    let (_, raw) = parse(json)?;
    let urls = serde_json::from_str::<Option<Vec<String>>>(raw.unwrap_or("null"))
        .map_err(|_| INVALID)?
        .unwrap_or_default();
    Ok(Zeroizing::new(urls))
}

pub(super) fn replace(entry: &mut Entry, urls: &[String]) -> Result<()> {
    if !urls.iter().all(|s| valid_alt_url(s)) {
        return Err("請輸入主機名稱、IP 或 HTTP(S) 網址，不可空白或內含帳密。");
    }
    let list = Zeroizing::new(serde_json::to_string(urls).map_err(|_| INVALID)?);
    let Some((name, json)) = source(entry)? else {
        // 1.14 只讀取字串欄位，2.x 同時相容此格式。
        let json = format!(
            r#"{{"version":1,"altURLs":{},"blockDomainOnlyMatch":true}}"#,
            list.as_str()
        );
        entry.set_protected(ENTRY_CONFIGS[0], json);
        return Ok(());
    };
    let (version, raw) = parse(json)?;
    let mut updated = json.to_owned();
    if let Some(raw) = raw {
        serde_json::from_str::<Option<Vec<String>>>(raw).map_err(|_| INVALID)?;
        updated.replace_range(json.substr_range(raw).ok_or(INVALID)?, &list);
    } else {
        let end = json.trim_end().len() - 1;
        let comma = if json[..end].trim_end().ends_with('{') {
            ""
        } else {
            ","
        };
        let key = if version == 2 { "altUrls" } else { "altURLs" };
        updated.insert_str(end, &format!(r#"{comma}"{key}":{}"#, list.as_str()));
    }
    if let Some(value) = entry.fields.get(name) {
        if value.is_protected() {
            entry.set_protected(name, updated);
        } else {
            entry.set_unprotected(name, updated);
        }
    } else {
        let item = entry.custom_data.get_mut(name).ok_or(INVALID)?;
        item.value = Some(CustomDataValue::String(updated));
        if item.last_modification_time.is_some() {
            item.last_modification_time = Some(crate::EntryTimes::now());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_keep_unknown_settings_and_reject_conflicts() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut entry = db.entry_mut(id).unwrap();
        let urls = ["new.example".to_owned()];
        let name = "KeePassRPC JSON";
        let json = r#" { "version":2, "fields":[{"altUrls":null,"n":123456789123456789123456789}], "altUrls": null } "#;
        let value = |s: &str| Some(CustomDataValue::String(s.to_owned()));
        entry.custom_data.entry(name.into()).or_default().value = value(json);
        replace(&mut entry, &urls).unwrap();
        assert_eq!(
            entry.custom_data[name].value,
            value(&json.replace(": null", r#": ["new.example"]"#))
        );
        assert_eq!(read(&entry).unwrap().as_slice(), urls);
        entry.set_unprotected(name, "{}");
        assert!(read(&entry).is_err());
        assert!(replace(&mut entry, &[]).is_err());
        entry.custom_data.clear();
        for original in [r#"{"Version":1}"#, r#"{}"#, r#"{"AltURLs":[]}"#] {
            entry.set_unprotected(name, original);
            replace(&mut entry, &urls).unwrap();
            assert!(!entry.fields[name].is_protected());
            assert_eq!(read(&entry).unwrap().as_slice(), urls);
        }
        for json in [
            r#"{"altUrls":[],"AltURLs":[]}"#,
            r#"{"unknown":1,"unknown":2}"#,
            r#"{"version":3}"#,
            r#"{"altURLs":[0]}"#,
            r#"{"altURLs":true}"#,
            r#"{} invalid"#,
        ] {
            entry.set_protected(name, json);
            assert!(read(&entry).is_err());
            assert!(replace(&mut entry, &[]).is_err());
            assert_eq!(entry.get(name), Some(json));
        }
    }
}
