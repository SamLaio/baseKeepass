//! 瀏覽器查詢只讀取符合現有 KeePassRPC 可見性設定的已儲存項目。
use base64::{Engine, engine::general_purpose::STANDARD};
use keepass::{
    Database,
    db::{CustomDataItem, CustomDataValue, Entry, EntryId, EntryRef, GroupId, Times},
};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

fn string(item: &CustomDataItem) -> Option<&str> {
    match item.value.as_ref()? {
        CustomDataValue::String(value) => Some(value),
        CustomDataValue::Binary(_) => None,
    }
}

// 主程式只知道來源，無法核對完整路徑。精確比對與自訂規則保守排除。
fn origin_sufficient(value: &Value) -> bool {
    value.is_null()
        || matches!(value.as_u64(), Some(0 | 1))
        || value
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("domain") || s.eq_ignore_ascii_case("hostname"))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Config {
    #[serde(alias = "version")]
    version: Option<u8>,
    #[serde(rename = "RootUUID", alias = "rootUUID", alias = "rootUuid")]
    root: Option<String>,
    #[serde(alias = "defaultMatchAccuracy", default)]
    default_match_accuracy: Value,
    #[serde(
        rename = "MatchedURLAccuracyOverrides",
        alias = "matchedURLAccuracyOverrides"
    )]
    overrides: Option<HashMap<String, Value>>,
    #[serde(
        rename = "DefaultPlaceholderHandling",
        alias = "defaultPlaceholderHandling"
    )]
    _placeholders: Option<IgnoredAny>,
}

pub(crate) const LEGACY: &str = "KeePassRPC.KeeFox.rootUUID";
pub(crate) const MODERN: &str = "KeePassRPC.Config";

fn legacy_uuid(item: &CustomDataItem) -> Option<String> {
    // keepass 0.18.9 會把任何符合標準 Base64 的自訂欄位讀為 Binary。
    // 僅此舊欄位還原原文，32 位十六進位字串解碼後固定為 24 位元組。
    match item.value.as_ref()? {
        CustomDataValue::String(text) => Some(text.clone()),
        CustomDataValue::Binary(bytes) if bytes.len() == 24 => Some(STANDARD.encode(bytes)),
        _ => None,
    }
}

fn configured_group(db: &Database, uuid: &str) -> Option<GroupId> {
    if uuid.len() != 32 || !uuid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let raw = u128::from_str_radix(uuid, 16).ok()?;
    db.iter_all_groups()
        .find(|g| g.id().uuid().as_u128() == raw)
        .map(|g| g.id())
}

// 只供刪除及範本設定檢查。兩個來源有衝突或查詢規則太嚴時，仍保護各自指定的群組。
pub(crate) fn protected_roots(db: &Database) -> impl Iterator<Item = GroupId> {
    let data = &db.meta.custom_data;
    let legacy = data.get(LEGACY).and_then(legacy_uuid);
    let modern = data
        .get(MODERN)
        .and_then(string)
        .and_then(|json| serde_json::from_str::<Config>(json).ok())
        .and_then(|config| config.root);
    [legacy, modern]
        .into_iter()
        .flatten()
        .filter_map(|uuid| configured_group(db, &uuid))
}

pub fn root(db: &Database) -> Option<GroupId> {
    let data = &db.meta.custom_data;
    let mut configured = None;
    if let Some(item) = data.get(MODERN) {
        let json = string(item)?;
        if !json.trim_start().starts_with('{') {
            return None;
        }
        let config: Config = serde_json::from_str(json).ok()?;
        if !matches!(config.version, None | Some(1..=3))
            || !origin_sufficient(&config.default_match_accuracy)
            || config
                .overrides
                .is_some_and(|values| !values.values().all(origin_sufficient))
        {
            return None;
        }
        configured = config.root.filter(|s| !s.is_empty());
    }
    if let Some(item) = data.get(LEGACY) {
        let legacy = legacy_uuid(item)?;
        if configured
            .as_ref()
            .is_some_and(|s| !s.eq_ignore_ascii_case(&legacy))
        {
            return None;
        }
        configured = Some(legacy);
    }
    let Some(uuid) = configured else {
        return Some(db.root().id());
    };
    configured_group(db, &uuid)
}

pub(crate) fn config_with_root(db: &Database, target: GroupId) -> Option<String> {
    let mut config = match db.meta.custom_data.get(MODERN) {
        Some(item) => serde_json::from_str::<Value>(string(item)?).ok()?,
        None => serde_json::json!({ "Version": 3 }),
    };
    let fields = config.as_object_mut()?;
    fields.remove("rootUUID");
    fields.remove("rootUuid");
    fields.insert(
        "RootUUID".into(),
        format!("{:X}", target.uuid().simple()).into(),
    );
    Some(config.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Matcher {
    #[serde(alias = "matcherType")]
    matcher_type: Value,
    #[serde(alias = "urlMatchMethod", default)]
    url_match_method: Value,
    #[serde(alias = "customMatcher")]
    custom_matcher: Option<IgnoredAny>,
    #[serde(alias = "actionOnMatch")]
    action_on_match: Option<IgnoredAny>,
    #[serde(alias = "actionOnNoMatch")]
    action_on_no_match: Option<IgnoredAny>,
    #[serde(rename = "Weight", alias = "weight")]
    _weight: Option<i32>,
}

impl Matcher {
    fn allows(&self) -> bool {
        // EntryMatcherType.Url = 2；Hide = 1，自訂與不明類型也不回傳。
        (self.matcher_type.as_u64() == Some(2)
            || self
                .matcher_type
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("url") || s == "2"))
            && origin_sufficient(&self.url_match_method)
            && self.custom_matcher.is_none()
            && self.action_on_match.is_none()
            && self.action_on_no_match.is_none()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EntryConfig {
    #[serde(alias = "version")]
    version: Option<u8>,
    #[serde(alias = "hide", default)]
    hide: bool,
    #[serde(alias = "AltURLs", alias = "altURLs", alias = "altUrls")]
    alt_urls: Option<Vec<String>>,
    #[serde(alias = "matcherConfigs")]
    matcher_configs: Option<Vec<Matcher>>,
    #[serde(alias = "blockedUrls", alias = "BlockedURLs", alias = "blockedURLs")]
    blocked_urls: Option<Vec<IgnoredAny>>,
    #[serde(
        rename = "RegExBlockedUrls",
        alias = "regExBlockedUrls",
        alias = "RegExBlockedURLs",
        alias = "regExBlockedURLs"
    )]
    regex_blocked: Option<Vec<IgnoredAny>>,
    #[serde(default, alias = "blockHostnameOnlyMatch")]
    block_hostname_only_match: bool,
    #[serde(flatten)]
    other: HashMap<String, IgnoredAny>,
}

fn allowed(config: &EntryConfig) -> bool {
    matches!(config.version, None | Some(1 | 2))
        && !config.hide
        && !config.block_hostname_only_match
        && config.blocked_urls.as_ref().is_none_or(Vec::is_empty)
        && config.regex_blocked.as_ref().is_none_or(Vec::is_empty)
        && config
            .matcher_configs
            .as_ref()
            .is_none_or(|rules| rules.iter().all(Matcher::allows))
        && config.other.keys().all(|key| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "formactionurl"
                    | "httprealm"
                    | "formfieldlist"
                    | "alwaysautofill"
                    | "neverautofill"
                    | "alwaysautosubmit"
                    | "neverautosubmit"
                    | "priority"
                    | "regexurls"
                    | "blockdomainonlymatch"
                    | "authenticationmethods"
                    | "behaviour"
                    | "fields"
            )
        })
}

pub(crate) const ENTRY_CONFIGS: [&str; 2] = ["KPRPC JSON", "KeePassRPC JSON"];
pub(crate) const ALT_URLS: [&str; 4] = ["AltURLs", "AltUrls", "altURLs", "altUrls"];

fn configs(entry: &Entry) -> impl Iterator<Item = Option<EntryConfig>> {
    ENTRY_CONFIGS.into_iter().flat_map(|name| {
        let parse = |json: &str| {
            if !json.trim_start().starts_with('{') {
                return None;
            }
            serde_json::from_str(json).ok()
        };
        entry.get(name).map(parse).into_iter().chain(
            entry
                .custom_data
                .get(name)
                .map(|value| string(value).and_then(parse)),
        )
    })
}

pub(crate) fn valid_alt_url(value: &str) -> bool {
    if value
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        return alt_origin(&format!("https://{}", &value[7..])).is_some();
    }
    alt_origin(value).is_some()
}

// 額外網址可省略通訊協定，僅將明確的裸主機與連接埠視作 HTTPS。
fn alt_origin(value: &str) -> Option<String> {
    if value.contains(['*', '{', '}', '\\']) {
        return None;
    }
    let url = if value
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        value.to_owned()
    } else {
        let host = value.strip_suffix('/').unwrap_or(value);
        if host.contains(['/', '?', '#']) {
            return None;
        }
        format!("https://{host}")
    };
    let authority = url[8..].split(['/', '?', '#']).next()?;
    if authority.contains('%') {
        return None;
    }
    let parsed = crate::plugins::https_url(&url)?;
    match parsed.host()? {
        url::Host::Domain(domain) => {
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            if domain.len() > 253
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return None;
            }
        }
        url::Host::Ipv4(_) => {
            // URL 解析器會將單一數字、八進位或縮寫正規化成不同的 IP。
            authority
                .split(':')
                .next()?
                .parse::<std::net::Ipv4Addr>()
                .ok()?;
        }
        url::Host::Ipv6(_) => {}
    }
    Some(parsed.origin().ascii_serialization())
}

pub(crate) fn manual_only(entry: &Entry) -> bool {
    use serde::de::{Deserializer, MapAccess, Visitor};
    struct FillPolicy;
    impl<'de> Visitor<'de> for FillPolicy {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("登入項目設定")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<bool, M::Error> {
            // 逐欄檢查，避免重複欄位以後面的 false 覆蓋先前的 true。
            let mut manual = false;
            while let Some(key) = map.next_key::<String>()? {
                if key.eq_ignore_ascii_case("NeverAutoFill") {
                    manual |= map.next_value::<bool>()?;
                } else if key.eq_ignore_ascii_case("Behaviour") {
                    let value = map.next_value::<Value>()?;
                    manual |= !(value.is_null()
                        || matches!(value.as_u64(), Some(0 | 2..=5))
                        || value.as_str().is_some_and(|v| {
                            matches!(
                                v.to_ascii_lowercase().as_str(),
                                "" | "default"
                                    | "neverautosubmit"
                                    | "alwaysautofillalwaysautosubmit"
                                    | "alwaysautofill"
                                    | "alwaysautofillneverautosubmit"
                            )
                        }));
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(manual)
        }
    }
    let manual = |json: &str| {
        serde_json::Deserializer::from_str(json)
            .deserialize_map(FillPolicy)
            .unwrap_or(true)
    };
    ENTRY_CONFIGS.into_iter().any(|name| {
        entry.get(name).is_some_and(manual)
            || entry
                .custom_data
                .get(name)
                .and_then(string)
                .is_some_and(manual)
    })
}

pub(crate) fn visible(entry: &Entry) -> bool {
    allowed_aliases(entry, alt_origin).is_some()
}

fn allowed_aliases(entry: &Entry, resolve: fn(&str) -> Option<String>) -> Option<HashSet<String>> {
    if ["KeeFox Hide", "KPRPC Hide"]
        .iter()
        .any(|&name| entry.fields.contains_key(name) || entry.custom_data.contains_key(name))
    {
        return None;
    }
    let mut aliases: Option<HashSet<String>> = None;
    for config in configs(entry) {
        let rule = config.filter(allowed)?;
        let origins = rule
            .alt_urls
            .unwrap_or_default()
            .iter()
            .filter_map(|url| resolve(url))
            .collect::<HashSet<_>>();
        // 新舊設定並存時，只採用共同授權的來源，避免舊設定復活。
        if let Some(previous) = &mut aliases {
            previous.retain(|origin| origins.contains(origin));
        } else {
            aliases = Some(origins);
        }
    }
    Some(aliases.unwrap_or_default())
}

fn in_scope(db: &Database, root: GroupId, entry: &EntryRef<'_>) -> bool {
    !(entry.times.expires == Some(true) && entry.times.expiry <= Times::now())
        && group_allowed(db, root, entry.parent().id())
}

// 舊的 HTTP 網址僅供手動查詢，不加入自動填入或同步使用的 HTTPS 來源。
fn search_origin(value: &str) -> Option<String> {
    if value
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        if !valid_alt_url(value) {
            return None;
        }
        return Some(url::Url::parse(value).ok()?.origin().ascii_serialization());
    }
    alt_origin(value)
}

pub(crate) fn keyword_origin(
    db: &Database,
    root: GroupId,
    entry: &EntryRef<'_>,
    query: &str,
) -> Option<String> {
    if !in_scope(db, root, entry) {
        return None;
    }
    let aliases = allowed_aliases(entry, search_origin)?;
    let primary = entry.get_url().and_then(search_origin);
    // 僅比對摘要欄位，避免利用搜尋結果推測網址中的路徑、參數或其他欄位。
    let found = [entry.get_title(), entry.get_username(), primary.as_deref()]
        .into_iter()
        .flatten()
        .chain(aliases.iter().map(String::as_str))
        .any(|s| s.to_lowercase().contains(query));
    if !found {
        return None;
    }
    primary.or_else(|| aliases.into_iter().min())
}

pub(crate) fn origins(db: &Database, root: GroupId, id: EntryId) -> HashSet<String> {
    let Some(entry) = db.entry(id).filter(|entry| in_scope(db, root, entry)) else {
        return HashSet::new();
    };
    let Some(mut origins) = allowed_aliases(&entry, alt_origin) else {
        return HashSet::new();
    };
    origins.extend(entry.get_url().and_then(crate::plugins::https_origin));
    origins
}

pub fn matches(db: &Database, root: GroupId, id: EntryId, origin: &str) -> bool {
    origins(db, root, id).contains(origin)
}

pub(crate) fn group_allowed(db: &Database, root: GroupId, group: GroupId) -> bool {
    let now = Times::now();
    let expired = |times: &Times| times.expires == Some(true) && times.expiry <= now;
    let mut current = Some(group);
    let mut in_scope = false;
    while let Some(id) = current {
        let Some(group) = db.group(id) else {
            return false;
        };
        if db.meta.recyclebin_uuid == Some(id.uuid())
            || db.meta.entry_templates_group == Some(id.uuid())
            || group.enable_searching == Some(false)
            || expired(&group.times)
        {
            return false;
        }
        in_scope |= id == root;
        current = group.parent().map(|parent| parent.id());
    }
    in_scope
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vault;
    use keepass::DatabaseKey;
    use std::fs;

    fn item(text: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(text.to_owned())),
            ..Default::default()
        }
    }

    fn encrypted(db: &Database) -> Vec<u8> {
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("fixture"))
            .unwrap();
        bytes
    }

    #[test]
    fn additional_hosts_reject_ambiguous_addresses_and_cannot_upgrade_http() {
        for invalid in [
            "",
            "https:///example.org",
            "https://user:pass@example.org",
            "host.invalid/path",
            "host.invalid?query",
            "https://%65xample.org",
            "*.example.org",
            "a..example.org",
            "host.invalid:",
            "host.invalid:65536",
            "192.0.2",
            "192.000.2.1",
            "https://host.invalid\\@other.invalid",
            "ftp://example.org",
            "https://example.org\n",
        ] {
            assert!(!valid_alt_url(invalid), "{invalid}");
        }
        assert!(valid_alt_url("http://example.org:5001"));
        assert!(alt_origin("http://example.org:5001").is_none());
        assert_eq!(
            alt_origin("[2001:db8::1]:443").as_deref(),
            Some("https://[2001:db8::1]")
        );
    }

    #[test]
    fn never_auto_fill_keeps_matching_logins_available_for_manual_selection() {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("URL", "https://example.org");
        assert!(!manual_only(&entry));
        for name in ENTRY_CONFIGS {
            entry.set_protected(name, r#"{"NeverAutoFill":true}"#);
            entry
                .custom_data
                .insert(name.into(), item(r#"{"neverAutoFill":false}"#));
            assert!(visible(&entry) && manual_only(&entry));
            entry.set_protected(name, r#"{"NeverAutoFill":false}"#);
            assert!(visible(&entry) && !manual_only(&entry));
            for json in [
                r#"{"NEVERAUTOFILL":true}"#,
                r#"{"neverautofill":true,"neverautofill":false}"#,
                r#"{"NeverAutofill":"true"}"#,
                r#"{"behaviour":"NeverAutoFillNeverAutoSubmit"}"#,
                r#"{"behaviour":1}"#,
                r#"{"behaviour":"newer-setting"}"#,
            ] {
                entry.set_protected(name, json);
                assert!(visible(&entry) && manual_only(&entry));
            }
            for json in [
                r#"{"behaviour":"Default"}"#,
                r#"{"Behaviour":2}"#,
                r#"{"behaviour":null}"#,
            ] {
                entry.set_protected(name, json);
                assert!(visible(&entry) && !manual_only(&entry));
            }
            entry.set_protected(name, r#"{"NEVERAUTOFILL":false}"#);
            assert!(visible(&entry) && !manual_only(&entry));
            entry
                .custom_data
                .insert(name.into(), item(r#"{"neverAutoFill":true}"#));
            assert!(visible(&entry) && manual_only(&entry));
            entry.set_protected(name, r#"{"Hide":true}"#);
            assert!(!visible(&entry));
            entry.fields.remove(name);
            entry.custom_data.remove(name);
        }
    }

    #[test]
    fn persisted_rpc_root_limits_logins_and_protects_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scope.kdbx");
        let mut db = Database::new();
        let parent = db.root_mut().add_group().id();
        let group = db.group_mut(parent).unwrap().add_group().id();
        let inside = db.group_mut(group).unwrap().add_entry().id();
        let outside = db.group_mut(parent).unwrap().add_entry().id();
        for id in [inside, outside] {
            db.entry_mut(id)
                .unwrap()
                .set_unprotected("URL", "https://example.org/");
        }
        let uuid = group.uuid().simple().to_string();
        let config = format!(
            r#"{{"Version":3,"rootUuid":"{}","DefaultMatchAccuracy":1}}"#,
            uuid.to_ascii_uppercase()
        );
        for (legacy, modern) in [(true, false), (false, true), (true, true)] {
            db.meta.custom_data.clear();
            if legacy {
                db.meta.custom_data.insert(LEGACY.into(), item(&uuid));
            }
            if modern {
                db.meta.custom_data.insert(MODERN.into(), item(&config));
            }
            let original = encrypted(&db);
            fs::write(&path, &original).unwrap();
            let mut vault = Vault::open(&path, "fixture").unwrap();
            assert!(!vault.read_only());
            assert_eq!(vault.rpc_root(), Some(group));
            assert_eq!(vault.login_ids("https://example.org"), [inside]);
            let candidates = vault.firefox_search("example", None).unwrap();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].0.id, inside.uuid().simple().to_string());
            assert!(
                vault
                    .firefox_search("example", Some(&outside.uuid().simple().to_string()))
                    .unwrap()
                    .is_empty()
            );
            for id in [vault.root_id(), parent, group] {
                assert!(vault.set_template_group(Some(id)).is_err());
                assert!(vault.delete_folder(id).is_err());
            }
            assert!(fs::read(&path).unwrap() == original);
            assert!(vault.set_rpc_root(group).is_err());
            vault.set_rpc_root(parent).unwrap();
            let bytes = fs::read(&path).unwrap();
            let updated =
                Database::parse(&bytes, DatabaseKey::new().with_password("fixture")).unwrap();
            let data = &updated.meta.custom_data;
            let json: Value = serde_json::from_str(string(&data[MODERN]).unwrap()).unwrap();
            let uuid = format!("{:X}", parent.uuid().simple());
            assert_eq!(root(&updated), Some(parent));
            assert_eq!(json["Version"], 3);
            assert_eq!(json["RootUUID"], uuid);
            assert_eq!(
                json.get("DefaultMatchAccuracy"),
                modern.then_some(&Value::from(1))
            );
            assert_eq!(
                data.get(LEGACY).and_then(legacy_uuid),
                legacy.then_some(uuid)
            );
        }
    }

    #[test]
    fn strict_rules_and_conflicting_roots_protect_groups_without_enabling_queries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("strict.kdbx");
        let mut db = Database::new();
        let parent = db.root_mut().add_group().id();
        let group = db.group_mut(parent).unwrap().add_group().id();
        let other = db.root_mut().add_group().id();
        let unrelated = db.root_mut().add_group().id();
        let uuid = group.uuid().simple().to_string();
        let config = format!(r#"{{"Version":3,"RootUUID":"{uuid}","DefaultMatchAccuracy":2}}"#);
        db.meta.custom_data.insert(MODERN.into(), item(&config));
        db.group_mut(group)
            .unwrap()
            .add_entry()
            .set_unprotected("URL", "https://example.org/");
        for conflict in [false, true] {
            if conflict {
                db.meta
                    .custom_data
                    .insert(LEGACY.into(), item(&other.uuid().simple().to_string()));
            }
            let original = encrypted(&db);
            fs::write(&path, &original).unwrap();
            let mut vault = Vault::open(&path, "fixture").unwrap();
            assert!(!vault.read_only());
            assert!(vault.rpc_root().is_none());
            assert!(vault.set_rpc_root(unrelated).is_err());
            assert!(vault.login_ids("https://example.org").is_empty());
            assert!(vault.check_template_group(unrelated).is_ok());
            for id in [group, parent].into_iter().chain(conflict.then_some(other)) {
                assert!(vault.set_template_group(Some(id)).is_err());
                assert!(vault.delete_folder(id).is_err());
            }
            assert!(fs::read(&path).unwrap() == original);
        }
    }

    #[test]
    fn invalid_or_conflicting_persisted_roots_never_fall_back() {
        let mut db = Database::new();
        let group = db.root_mut().add_group().id();
        let uuid = group.uuid().simple().to_string();
        for invalid in ["0".repeat(32), "z".repeat(32), "a".repeat(28)] {
            db.meta.custom_data.insert(LEGACY.into(), item(&invalid));
            let bytes = encrypted(&db);
            let reopened =
                Database::parse(&bytes, DatabaseKey::new().with_password("fixture")).unwrap();
            assert!(matches!(
                reopened.meta.custom_data[LEGACY].value,
                Some(CustomDataValue::Binary(_))
            ));
            assert!(root(&reopened).is_none());
        }
        db.meta.custom_data.insert(LEGACY.into(), item(&uuid));
        let other = db.root().id().uuid().simple().to_string();
        for invalid in [format!(r#"{{"RootUUID":"{other}"}}"#), uuid] {
            db.meta.custom_data.insert(MODERN.into(), item(&invalid));
            let bytes = encrypted(&db);
            let reopened =
                Database::parse(&bytes, DatabaseKey::new().with_password("fixture")).unwrap();
            assert!(root(&reopened).is_none());
        }
    }
}
