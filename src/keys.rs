//! 在本機解析 KeePass 的金鑰檔。解鎖後只保留儲存或同步所需的 DatabaseKey。
use base64::{Engine, engine::general_purpose::STANDARD};
use keepass::DatabaseKey;
use quick_xml::{Reader, events::Event};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const READ_ERROR: &str = "無法讀取金鑰檔，請確認檔案及權限。";
const INVALID: &str = "XML 金鑰檔格式或版本錯誤。";
const HASH_ERROR: &str = "金鑰檔驗證碼不符，請確認檔案完整。";
const MAX_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Credentials<'a> {
    // Some("") 與不加入密碼的 None 是兩種不同的 KeePass 組合金鑰。
    pub password: Option<&'a str>,
    pub file: Option<&'a Path>,
}

impl<'a> From<&'a str> for Credentials<'a> {
    fn from(password: &'a str) -> Self {
        Self {
            password: Some(password),
            file: None,
        }
    }
}

impl Credentials<'_> {
    pub(crate) fn confirm(self, confirmation: &str) -> Result<()> {
        if self.file.is_none() && self.password.is_none_or(|s| s.trim().is_empty()) {
            return Err("請設定主密碼。");
        }
        if self.password.unwrap_or_default() != confirmation {
            return Err("兩次輸入的主密碼不同。");
        }
        Ok(())
    }

    pub fn key(self) -> Result<DatabaseKey> {
        let mut key = DatabaseKey::new();
        if let Some(password) = self.password {
            key = key.with_password(password);
        } else if self.file.is_none() {
            return Err("請選取金鑰檔或使用主密碼。");
        }
        if let Some(path) = self.file {
            let file = File::open(path).map_err(|_| READ_ERROR)?;
            let meta = file.metadata().map_err(|_| READ_ERROR)?;
            if !meta.is_file() || meta.len() > MAX_SIZE {
                return Err("請選擇不超過 64 MiB 的一般金鑰檔。");
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
            file.take(MAX_SIZE + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| READ_ERROR)?;
            if bytes.len() as u64 != meta.len() {
                return Err(READ_ERROR);
            }
            let raw = normalize(&bytes)?;
            key = key
                .with_keyfile(&mut raw.as_slice())
                .map_err(|_| READ_ERROR)?;
        }
        Ok(key)
    }
}

fn normalize(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if matches!(
        bytes,
        [0x03, 0xd9, 0xa2, 0x9a, 0x65..=0x67, 0xfb, 0x4b, 0xb5, ..]
    ) {
        return Err("選到的是 KeePass 資料庫，請改選金鑰檔。");
    }
    let mut raw = Zeroizing::new([0; 32]);
    let decoded = utf16_xml(bytes)?;
    let xml = decoded.as_ref().map_or(bytes, |s| s.as_bytes());
    let start = xml
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(xml)
        .trim_ascii_start();
    if start.starts_with(b"<") && start.windows(8).any(|w| w == b"<KeyFile") {
        parse_xml(xml, &mut raw)?;
    } else if bytes.len() == 32 {
        raw.copy_from_slice(bytes);
    } else if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        hex::decode_to_slice(bytes, &mut raw[..]).map_err(|_| INVALID)?;
    } else {
        raw.copy_from_slice(&Sha256::digest(bytes));
    }
    Ok(raw)
}

// 避免把一般二進位檔的 BOM 或其他內容重新編碼後拿去雜湊。只有具備
// UTF-16 XML KeyFile 特徵的資料才轉成 quick-xml 使用的 UTF-8。
fn utf16_xml(bytes: &[u8]) -> Result<Option<Zeroizing<String>>> {
    let (body, little) = match bytes {
        [0xff, 0xfe, body @ ..] => (body, true),
        [0xfe, 0xff, body @ ..] => (body, false),
        [b'<', 0, ..] => (bytes, true),
        [0, b'<', ..] => (bytes, false),
        _ => return Ok(None),
    };
    let marker = if little {
        b"<\0K\0e\0y\0F\0i\0l\0e\0"
    } else {
        b"\0<\0K\0e\0y\0F\0i\0l\0e"
    };
    if !body.windows(marker.len()).any(|w| w == marker) {
        return Ok(None);
    }
    let (words, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(INVALID);
    }
    let units = words.iter().map(|&word| {
        if little {
            u16::from_le_bytes(word)
        } else {
            u16::from_be_bytes(word)
        }
    });
    let mut decoded = Zeroizing::new(String::with_capacity(body.len() / 2));
    for c in char::decode_utf16(units) {
        decoded.push(c.map_err(|_| INVALID)?);
    }
    Ok(Some(decoded))
}

// keepass 0.18.9 不驗證 XML KeyFile 的 Hash。依 KcpKeyFile.Xml.cs 檢查
// v1 的 Base64、v2 的十六進位和選填的 SHA-256 前 4 位元組。
fn parse_xml(bytes: &[u8], raw: &mut [u8; 32]) -> Result<()> {
    let mut reader = Reader::from_reader(bytes);
    let mut stack = Vec::new();
    let mut seen = Vec::new();
    let mut version = String::new();
    let mut data = Zeroizing::new(String::new());
    let mut hash = None;
    loop {
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(tag) => {
                let name = match (stack.last().copied(), tag.name().as_ref()) {
                    (None, "KeyFile") => "KeyFile",
                    (Some("KeyFile"), "Meta") => "Meta",
                    (Some("Meta"), "Version") => "Version",
                    (Some("KeyFile"), "Key") => "Key",
                    (Some("Key"), "Data") => "Data",
                    _ => return Err(INVALID),
                };
                if seen.contains(&name) {
                    return Err(INVALID);
                }
                for attr in tag.attributes() {
                    let attr = attr.map_err(|_| INVALID)?;
                    match (name, attr.key.as_ref()) {
                        ("Data", "Hash") if !attr.value.is_empty() => {
                            let mut expected = [0; 4];
                            hex::decode_to_slice(attr.value.as_bytes(), &mut expected)
                                .map_err(|_| HASH_ERROR)?;
                            hash = Some(expected);
                        }
                        ("Data", "Hash") => {}
                        ("KeyFile", ns) if ns.starts_with("xmlns:") => {}
                        _ => return Err(INVALID),
                    }
                }
                seen.push(name);
                stack.push(name);
            }
            Event::End(_) => {
                stack.pop().ok_or(INVALID)?;
            }
            Event::Text(value) => match stack.last().copied() {
                Some("Version") => version.push_str(&value),
                Some("Data") => data.extend(value.chars().filter(|c| !c.is_whitespace())),
                _ if value.trim().is_empty() => {}
                _ => return Err(INVALID),
            },
            Event::Decl(_) if seen.is_empty() => {}
            Event::Comment(_) => {}
            Event::Eof if stack.is_empty() => break,
            _ => return Err(INVALID),
        }
    }
    let mut parts = version.trim().split('.');
    let major = parts.next().ok_or(INVALID)?;
    if parts.any(|part| part.parse::<u16>().is_err()) {
        return Err(INVALID);
    }
    match major {
        "1" if STANDARD
            .decode_slice(data.as_bytes(), raw)
            .map_err(|_| INVALID)?
            == 32 => {}
        "2" => hex::decode_to_slice(data.as_bytes(), raw).map_err(|_| INVALID)?,
        _ => return Err(INVALID),
    }
    if hash.is_some_and(|expected| Sha256::digest(raw)[..4] != expected) {
        return Err(HASH_ERROR);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml(version: &str, data: &str, hash: &str) -> String {
        format!(
            "\u{feff}<?xml version=\"1.0\"?>\r\n<KeyFile><Meta><Version>{version}</Version></Meta><Key><Data{hash}>\n\t{data}\r\n</Data></Key></KeyFile>"
        )
    }

    #[test]
    fn legacy_formats_and_database_mistakes() {
        let raw = [0xab; 32];
        assert_eq!(*normalize(&raw).unwrap(), raw);
        assert_eq!(*normalize(hex::encode_upper(raw).as_bytes()).unwrap(), raw);
        for file in [b"an ordinary file".as_slice(), &[b'x'; 64]] {
            assert_eq!(&*normalize(file).unwrap(), Sha256::digest(file).as_slice());
        }
        for second in 0x65..=0x67 {
            assert!(normalize(&[3, 0xd9, 0xa2, 0x9a, second, 0xfb, 0x4b, 0xb5]).is_err());
        }
    }

    #[test]
    fn utf16_key_files_preserve_both_versions_and_validate_checksums() {
        let raw = [0x7b; 32];
        for (version, data) in [("1.00", STANDARD.encode(raw)), ("2.0", hex::encode(raw))] {
            for endian in [u16::to_le_bytes, u16::to_be_bytes] {
                let encode = |checksum: &str| {
                    xml(version, &data, &format!(" Hash=\"{checksum}\""))
                        .replace("?>", " encoding=\"utf-16\"?>")
                        .encode_utf16()
                        .flat_map(endian)
                        .collect::<Vec<u8>>()
                };
                let valid = encode(&hex::encode(&Sha256::digest(raw)[..4]));
                assert_eq!(*normalize(&valid).unwrap(), raw);
                assert_eq!(*normalize(&valid[2..]).unwrap(), raw);
                assert!(normalize(&valid[..valid.len() - 1]).is_err());
                assert_eq!(normalize(&encode("00000000")).err(), Some(HASH_ERROR));
            }
        }
    }

    #[test]
    fn xml_v1_and_v2_verify_optional_checksum_and_reject_corruption() {
        let raw = [0x42; 32];
        let checksum = hex::encode_upper(&Sha256::digest(raw)[..4]);
        let correct = format!(" Hash=\"{checksum}\"");
        for (version, data) in [("1.00", STANDARD.encode(raw)), ("2.0", hex::encode(raw))] {
            let split = format!("{} \n{}", &data[..8], &data[8..]);
            for hash in ["", " Hash=\"\"", &correct] {
                assert_eq!(
                    *normalize(xml(version, &split, hash).as_bytes()).unwrap(),
                    raw
                );
            }
            for hash in [" Hash=\"00000000\"", " Hash=\"ZZ\""] {
                assert_eq!(
                    normalize(xml(version, &data, hash).as_bytes()).err(),
                    Some(HASH_ERROR)
                );
            }
            assert!(normalize(xml(version, "00", "").as_bytes()).is_err());
        }
        assert!(normalize(b"<KeyFile>").is_err());
        assert!(normalize(xml("3.0", &hex::encode(raw), "").as_bytes()).is_err());
    }
}
