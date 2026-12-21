//! 只解析 KDBX 設定，不把替代後的欄位值再當成指令。
use crate::Workspace;
use keepass::db::{DataTransferObfuscation, Entry, EntryId};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(super) enum Step<'a> {
    Text(&'a str),
    Tab,
    Enter,
    Wait(u16),
}

pub(super) struct Choice {
    pub tab: usize,
    pub id: EntryId,
    pub signature: Zeroizing<[u8; 32]>,
}

impl Choice {
    pub fn new(tab: usize, id: EntryId, steps: &[Step<'_>]) -> Self {
        // 使用者核准後，若 RPC 或其他操作更新了項目，就必須重新確認。
        let mut h = Sha256::new();
        for step in steps {
            match step {
                Step::Text(s) => {
                    h.update([0]);
                    h.update(s.len().to_le_bytes());
                    h.update(s.as_bytes());
                }
                Step::Tab => h.update([1]),
                Step::Enter => h.update([2]),
                Step::Wait(ms) => {
                    h.update([3]);
                    h.update(ms.to_le_bytes());
                }
            }
        }
        Self {
            tab,
            id,
            signature: Zeroizing::new(h.finalize().into()),
        }
    }
}

// 依原版 SimplePatternMatch 處理星號，不執行庫中的規則運算式。
fn wildcard(window: &str, pattern: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let Some((first, last)) = pattern.split_once('*') else {
        return window == pattern;
    };
    let Some(mut rest) = window.strip_prefix(first) else {
        return false;
    };
    let mut parts = last.split('*');
    let tail = parts.next_back().unwrap_or_default();
    for part in parts {
        let Some((_, after)) = rest.split_once(part) else {
            return false;
        };
        rest = after;
    }
    rest.ends_with(tail)
}

pub(super) fn matched<T>(
    ws: &Workspace,
    id: EntryId,
    window: &str,
    apply: impl FnOnce(&[Step<'_>]) -> T,
) -> Option<T> {
    if ws.rekey.is_some()
        || ws.sync.is_some()
        || ws.deleting
        || ws.unsaved()
        || !ws.vault.eligible_detail(id, false)
    {
        return None;
    }
    let db = ws.vault.auto_type_db();
    let entry = db.entry(id)?;
    let config = entry.autotype.as_ref();
    if config
        .is_some_and(|a| !a.enabled || a.data_transfer_obfuscation != DataTransferObfuscation::None)
        || entry.fields.contains_key("_etm_template")
        || entry.fields.get("Title").is_some_and(|v| v.is_protected())
    {
        return None;
    }

    let mut enabled = None;
    let mut sequence = config
        .and_then(|a| a.default_sequence.as_deref())
        .filter(|s| !s.is_empty());
    let mut current = Some(entry.parent().id());
    let mut inherited = None;
    while let Some(group) = current.and_then(|g| db.group(g)) {
        if Some(group.id().uuid()) == db.meta.entry_templates_group {
            return None;
        }
        enabled = enabled.or(group.enable_autotype);
        if sequence.is_none() && inherited.is_none() {
            inherited = group
                .default_autotype_sequence
                .as_ref()
                .filter(|s| !s.is_empty())
                .cloned();
        }
        current = group.parent().map(|g| g.id());
    }
    if enabled == Some(false) {
        return None;
    }
    let mut matched = false;
    if let Some(a) = config {
        for assoc in &a.associations {
            if assoc.window.starts_with("//") || assoc.window.contains(['{', '}']) {
                return None;
            }
            if wildcard(window, &assoc.window) {
                matched = true;
                if !assoc.sequence.is_empty() {
                    sequence = Some(&assoc.sequence);
                }
                break;
            }
        }
    }
    let title = entry.get_title().unwrap_or_default().trim();
    if !matched && (title.is_empty() || !window.contains(&title.to_lowercase())) {
        return None;
    }
    let steps = parse(
        &entry,
        sequence
            .or(inherited.as_deref())
            .unwrap_or(if title == "<TAN>" {
                "{PASSWORD}"
            } else {
                "{USERNAME}{TAB}{PASSWORD}{ENTER}"
            }),
    )?;
    Some(apply(&steps))
}

fn parse<'a>(entry: &'a Entry, source: &'a str) -> Option<Vec<Step<'a>>> {
    parse_fields(source, |key| entry.get(key))
}

pub(crate) fn editable(config: &keepass::db::AutoType) -> bool {
    let supported = |s: &str| s.is_empty() || parse_fields(s, |_| Some("x")).is_some();
    config.data_transfer_obfuscation == DataTransferObfuscation::None
        && config.default_sequence.as_deref().is_none_or(supported)
        && config.associations.len() <= 128
        && config.associations.iter().all(|a| {
            !a.window.trim().is_empty()
                && a.window.len() <= 1024
                && !a.window.starts_with("//")
                && !a.window.contains(['{', '}'])
                && !a.window.chars().any(char::is_control)
                && supported(&a.sequence)
        })
}

fn parse_fields<'a>(
    mut source: &'a str,
    field: impl Fn(&str) -> Option<&'a str>,
) -> Option<Vec<Step<'a>>> {
    if source.len() > 4096 {
        return None;
    }
    let mut steps = vec![];
    let mut total = 0;
    let mut wait = 0;
    while !source.is_empty() {
        if steps.len() >= 64 {
            return None;
        }
        let step = if let Some(rest) = source.strip_prefix('{') {
            let (key, tail) = rest.split_once('}')?;
            source = tail;
            match key.to_ascii_uppercase().as_str() {
                "USERNAME" => Step::Text(field("UserName").unwrap_or_default()),
                "PASSWORD" => Step::Text(field("Password")?),
                "TITLE" => Step::Text(field("Title")?),
                "URL" => Step::Text(field("URL")?),
                "NOTES" => Step::Text(field("Notes")?),
                "TAB" => Step::Tab,
                "ENTER" | "RETURN" => Step::Enter,
                "SPACE" => Step::Text(" "),
                s if s.starts_with("S:")
                    && !key[2..].trim().is_empty()
                    && !key.contains('{')
                    && !key.chars().any(char::is_control) =>
                {
                    Step::Text(field(&key[2..])?)
                }
                s if s.starts_with("DELAY ") => {
                    let ms = s[6..].parse::<u16>().ok()?;
                    wait += u32::from(ms);
                    if wait > 1000 {
                        return None;
                    }
                    Step::Wait(ms)
                }
                _ => return None,
            }
        } else {
            let (text, tail) = source.split_at(source.find('{').unwrap_or(source.len()));
            source = tail;
            if text.contains(['}', '+', '^', '%', '~', '(', ')']) {
                return None;
            }
            Step::Text(text)
        };
        match step {
            Step::Text(s) => {
                total += s.len();
                if total > 4096 || s.chars().any(char::is_control) {
                    return None;
                }
            }
            Step::Enter if !source.is_empty() => return None,
            _ => {}
        }
        steps.push(step);
    }
    (total > 0).then_some(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vault;
    use keepass::{
        Database, DatabaseKey,
        db::{AutoType, AutoTypeAssociation, Times},
    };

    #[test]
    fn settings_survive_reopen_and_hidden_entries_stay_out_of_both_tabs() {
        let mut db = Database::new();
        let mut add = |flag| {
            let group = db.root_mut().add_group().id();
            let mut g = db.group_mut(group).unwrap();
            if flag == 1 {
                g.enable_autotype = Some(false);
            }
            if flag == 2 {
                g.enable_searching = Some(false);
            }
            if flag == 3 {
                g.default_autotype_sequence = Some("{PASSWORD}".into());
            }
            let mut entry = g.add_entry();
            entry.set_unprotected("Title", "Demo");
            entry.set_unprotected("UserName", "Test");
            entry.set_protected("Password", "A{TAB}B");
            match flag {
                4 => entry.autotype = Some(AutoType::default()),
                5 => {
                    entry.set_unprotected("TestField", "Qa");
                    entry.autotype = Some(AutoType {
                        enabled: true,
                        default_sequence: Some("{USERNAME}".into()),
                        associations: vec![AutoTypeAssociation {
                            window: "*EXAMPLE*Login*".into(),
                            sequence: "{S:TestField}{DELAY 7}{PASSWORD}".into(),
                        }],
                        ..Default::default()
                    });
                }
                6 => entry.set_unprotected("KPRPC Hide", "true"),
                7 => {
                    entry.times.expires = Some(true);
                    entry.times.expiry = Times::epoch();
                }
                8 => entry.set_protected("Title", "Demo"),
                11 => {
                    entry.autotype = Some(AutoType {
                        enabled: true,
                        data_transfer_obfuscation: DataTransferObfuscation::UseClipboard,
                        ..Default::default()
                    })
                }
                _ => {}
            }
            (group, entry.id())
        };
        let entries = (0..12).map(&mut add).collect::<Vec<_>>();
        db.meta.recyclebin_uuid = Some(entries[9].0.uuid());
        db.meta.entry_templates_group = Some(entries[10].0.uuid());
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("test"))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qa.kdbx");
        std::fs::write(&path, &bytes).unwrap();
        let mut tabs = [
            Workspace::new(Vault::open(&path, "test").unwrap()),
            Workspace::new(Vault::open_remote(&bytes, "test", &mut None).unwrap()),
        ];
        for (tab, ws) in tabs.iter_mut().enumerate() {
            let id = entries[0].1;
            let selection = matched(ws, id, "demo sign in", |steps| {
                assert!(matches!(
                    steps,
                    [
                        Step::Text("Test"),
                        Step::Tab,
                        Step::Text("A{TAB}B"),
                        Step::Enter
                    ]
                ));
                Choice::new(tab, id, steps)
            })
            .unwrap();
            assert_eq!(selection.tab, tab);
            assert!(matched(ws, id, "other", |_| ()).is_none());
            assert_ne!(
                selection.signature,
                Choice::new(tab, id, &[Step::Text("updated")]).signature
            );
            for n in [1, 2, 4, 6, 7, 8, 9, 10, 11] {
                assert!(
                    matched(ws, entries[n].1, "demo", |_| ()).is_none(),
                    "flag {n}"
                );
            }
            assert!(
                matched(ws, entries[3].1, "demo", |s| matches!(
                    s,
                    [Step::Text("A{TAB}B")]
                ))
                .unwrap()
            );
            assert!(
                matched(ws, entries[5].1, "demo", |s| matches!(
                    s,
                    [Step::Text("Test")]
                ))
                .unwrap()
            );
            assert!(
                matched(ws, entries[5].1, "test example login", |s| matches!(
                    s,
                    [Step::Text("Qa"), Step::Wait(7), Step::Text("A{TAB}B")]
                ))
                .unwrap()
            );
            ws.dirty = true;
            assert!(matched(ws, id, "demo", |_| ()).is_none());
        }
    }

    #[test]
    fn unsafe_sequences_are_not_partially_sent() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        db.entry_mut(id).unwrap().set_protected("Password", "a\tb");
        let e = db.entry(id).unwrap();
        for seq in [
            "{PASSWORD}",
            "{UNKNOWN}",
            "{DELAY 1001}test",
            "ok{ENTER}text",
            "{S:missing}",
            "^v",
            "{TAB",
        ] {
            assert!(parse(&e, seq).is_none());
        }
        assert!(wildcard("test login", "Te*t Lo*in"));
        assert!(!wildcard("test login", "tes*log"));
    }
}
