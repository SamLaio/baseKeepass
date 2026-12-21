//! WebDAV 資料庫讀寫。網址可能含分享權杖，錯誤訊息一律不帶入請求內容。
use keepass::config::DatabaseVersion;
use reqwest::{
    Client, Method, RequestBuilder, Response, StatusCode,
    header::{ETAG, HeaderValue, IF_MATCH},
    redirect, retry,
};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::oneshot,
};
use url::{Host, Url};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const INVALID: &str =
    "請輸入完整的 HTTP、HTTPS、WebDAV 或 WebDAVS 檔案網址，勿包含帳號、密碼或錨點。";
const CLEAR_TEXT: &str = "HTTP 會以明文傳送帳號、密碼和檔案。請改用 HTTPS 或明確允許 HTTP。";
const OVERSIZE: &str = "遠端資料庫超過 64 MiB，已停止下載。";
const REDIRECT: &str = "伺服器要求重新導向。請確認目的地後輸入直接下載網址。";
const AUTH: &str = "伺服器拒絕存取。請確認帳號、密碼與讀取權限。";
const INVALID_FILE: &str = "下載內容缺少 KDBX 3.1 或 4 檔頭。請確認連結指向資料庫檔案。";
const CONFLICT: &str = "遠端檔案已變更或發生衝突，未覆寫。請重新開啟資料庫。";
const UNVERIFIED: &str = "無法確認伺服器支援條件式更新，未上傳檔案。";
const UNKNOWN: &str = "無法確認儲存結果。請重新開啟遠端資料庫確認內容，再決定是否重試。";

pub(crate) fn insecure(url: &str) -> bool {
    url.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("webdav")
    })
}

// 網址可能含分享權杖。分頁及配對只保留正規化後的指紋。
pub(crate) fn identity(input: &str) -> Result<[u8; 32]> {
    Ok(Sha256::digest(endpoint(input, true)?.as_str().as_bytes()).into())
}

fn endpoint(input: &str, allow_http: bool) -> Result<Url> {
    let (scheme, rest) = input.split_once("://").ok_or(INVALID)?;
    let scheme = if insecure(input) {
        if !allow_http {
            return Err(CLEAR_TEXT);
        }
        "http"
    } else if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("webdavs") {
        "https"
    } else {
        return Err(INVALID);
    };
    let location = rest.split('?').next().ok_or(INVALID)?;
    let mut segments = location.split('/');
    let authority = segments.next().ok_or(INVALID)?;
    // URL 解析器會自動修正多餘斜線、空白、路徑中的 . 與 ..，須在解析前排除。
    if authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
        || rest.contains(['#', '\\'])
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
        || segments.any(|s| {
            matches!(
                s.replace("%2e", ".").replace("%2E", ".").as_str(),
                "." | ".."
            )
        })
    {
        return Err(INVALID);
    }
    let violation = Cell::new(false);
    let url = Url::options()
        .syntax_violation_callback(Some(&|_| violation.set(true)))
        .parse(&Zeroizing::new(format!("{scheme}://{rest}")))
        .map_err(|_| INVALID)?;
    if violation.get() || url.port() == Some(0) {
        return Err(INVALID);
    }
    match url.host().ok_or(INVALID)? {
        Host::Ipv4(ip) if authority.split(':').next() != Some(ip.to_string().as_str()) => {
            Err(INVALID)
        }
        Host::Domain(name) if name.starts_with('.') || name.contains("..") => Err(INVALID),
        _ => Ok(url),
    }
}

struct Connection {
    url: Zeroizing<String>,
    user: Zeroizing<String>,
    password: Zeroizing<String>,
    probed: AtomicBool,
}

impl Connection {
    fn request(&self, client: &Client, method: Method) -> RequestBuilder {
        let request = client
            .request(method, self.url.as_str())
            .header("Cache-Control", "no-cache, no-store")
            .header("Accept-Encoding", "identity");
        if self.user.is_empty() {
            request
        } else {
            request.basic_auth(self.user.as_str(), Some(self.password.as_str()))
        }
    }
}

pub(crate) struct Session {
    connection: Arc<Connection>,
    etag: HeaderValue,
    digest: [u8; 32],
}

pub(crate) type Download = Job<(Vec<u8>, Option<Session>)>;
pub(crate) type Upload = Job<Option<Session>>;

pub(crate) struct Job<T> {
    runtime: Option<Runtime>,
    reply: oneshot::Receiver<Result<T>>,
}

impl Download {
    pub(crate) fn start(
        url: &str,
        username: &str,
        password: &str,
        allow_http: bool,
    ) -> Result<Self> {
        let url = endpoint(url, allow_http)?;
        if (username.is_empty() && !password.is_empty())
            || username.contains(':')
            || username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
        {
            return Err("請確認 WebDAV 帳號與密碼。使用密碼時須提供帳號，帳號不可包含冒號。");
        }
        let connection = Arc::new(Connection {
            url: Zeroizing::new(url.into()),
            user: Zeroizing::new(username.to_owned()),
            password: Zeroizing::new(password.to_owned()),
            probed: AtomicBool::new(false),
        });
        Self::run(fetch(connection, None))
    }
}

impl Session {
    pub(crate) fn matches_download(&self, bytes: &[u8]) -> bool {
        Sha256::digest(bytes)[..] == self.digest
    }

    pub(crate) fn upload(&self, bytes: Vec<u8>) -> Result<Upload> {
        validate(&bytes)?;
        Upload::run(put(
            self.connection.clone(),
            self.etag.clone(),
            self.digest,
            bytes,
        ))
    }
}

impl<T: Send + 'static> Job<T> {
    fn run(work: impl Future<Output = Result<T>> + Send + 'static) -> Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| "無法啟動背景傳輸。")?;
        let (send, reply) = oneshot::channel();
        runtime.spawn(async move {
            let _ = send.send(work.await);
        });
        Ok(Self {
            runtime: Some(runtime),
            reply,
        })
    }

    pub(crate) fn poll(&mut self) -> Option<Result<T>> {
        match self.reply.try_recv() {
            Ok(result) => Some(result),
            Err(oneshot::error::TryRecvError::Closed) => {
                Some(Err("傳輸中斷。請重新開啟遠端資料庫確認內容。"))
            }
            Err(oneshot::error::TryRecvError::Empty) => None,
        }
    }
}

impl<T> Drop for Job<T> {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn download_error(err: reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "下載逾時。請檢查網路後重試。"
    } else if err.is_connect() {
        "無法連線。請檢查網址、網路及伺服器憑證。"
    } else {
        "下載失敗或資料不完整。請檢查連線及伺服器設定。"
    }
}

fn client() -> Result<Client> {
    Client::builder()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| "無法建立 WebDAV 連線。")
}

// 強 ETag 須只有一個值，雙引號之間不允許空白、控制字元或其他雙引號。
fn strong_etag(response: &Response) -> Option<HeaderValue> {
    let mut values = response.headers().get_all(ETAG).iter();
    let mut tag = values.next()?.clone();
    let inner = tag.as_bytes().strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if values.next().is_some() || inner.iter().any(|b| matches!(b, 0..=32 | 34 | 127)) {
        return None;
    }
    tag.set_sensitive(true);
    Some(tag)
}

async fn fetch(
    connection: Arc<Connection>,
    expected: Option<&HeaderValue>,
) -> Result<(Vec<u8>, Option<Session>)> {
    let mut request = connection.request(&client()?, Method::GET);
    if let Some(etag) = expected {
        request = request.header(IF_MATCH, etag.clone());
    }
    let mut response = request.send().await.map_err(download_error)?;
    match response.status() {
        StatusCode::OK => {}
        status if expected.is_some() => return Err(failure(status, UNVERIFIED)),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(AUTH),
        StatusCode::NOT_FOUND => return Err("找不到遠端檔案。請確認 WebDAV 檔案位置。"),
        status if status.is_redirection() => return Err(REDIRECT),
        _ => return Err("伺服器未提供完整檔案。請確認直接下載網址與服務狀態。"),
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BYTES as u64)
    {
        return Err(OVERSIZE);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(download_error)? {
        if chunk.len() > MAX_BYTES - data.len() {
            return Err(OVERSIZE);
        }
        data.extend_from_slice(&chunk);
    }
    validate(&data)?;
    let session = strong_etag(&response).map(|etag| Session {
        connection,
        etag,
        digest: Sha256::digest(&data).into(),
    });
    Ok((data, session))
}

fn validate(data: &[u8]) -> Result<()> {
    if data.len() > MAX_BYTES {
        return Err(OVERSIZE);
    }
    match DatabaseVersion::parse(data) {
        Ok(DatabaseVersion::KDB3(1) | DatabaseVersion::KDB4(_)) => Ok(()),
        _ => Err(INVALID_FILE),
    }
}

fn failure(status: StatusCode, other: &'static str) -> &'static str {
    match status {
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT | StatusCode::NOT_FOUND => CONFLICT,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => AUTH,
        StatusCode::LOCKED => "遠端檔案已被鎖定，請稍後再試。",
        status if status.is_redirection() => REDIRECT,
        _ => other,
    }
}

async fn put(
    connection: Arc<Connection>,
    previous: HeaderValue,
    previous_digest: [u8; 32],
    bytes: Vec<u8>,
) -> Result<Option<Session>> {
    let client = client()?;
    // 先用不匹配的版本做唯讀探測，擋下忽略條件的服務。真正寫入仍須由伺服器原子比對版本。
    if !connection.probed.load(Ordering::Relaxed) {
        let probe = format!("\"basekeepass-{:032x}\"", rand::random::<u128>());
        let status = connection
            .request(&client, Method::GET)
            .header(IF_MATCH, probe)
            .send()
            .await
            .map_err(|_| UNVERIFIED)?
            .status();
        if status != StatusCode::PRECONDITION_FAILED {
            return Err(failure(status, UNVERIFIED));
        }
        connection.probed.store(true, Ordering::Relaxed);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    // 某些伺服器的 ETag 精度僅到秒，同秒同大小可能重複。寫入前另比對目前密文。
    let current = fetch(connection.clone(), Some(&previous))
        .await?
        .1
        .ok_or(UNVERIFIED)?;
    if current.etag != previous || current.digest != previous_digest {
        return Err(CONFLICT);
    }
    let response = connection
        .request(&client, Method::PUT)
        .header(IF_MATCH, previous.clone())
        .header("Content-Type", "application/octet-stream")
        .body(bytes)
        .send()
        .await
        .map_err(|_| UNKNOWN)?;
    if !matches!(response.status(), StatusCode::OK | StatusCode::NO_CONTENT) {
        return Err(failure(response.status(), UNKNOWN));
    }
    if let Some(etag) = strong_etag(&response).filter(|tag| tag != previous) {
        return Ok(Some(Session {
            connection,
            etag,
            digest,
        }));
    }
    drop(response);
    // 部分 WebDAV 服務只在讀取時提供版本。僅在密文完全一致時採用讀回的版本。
    let (saved, session) = fetch(connection, None).await.map_err(|_| UNKNOWN)?;
    let verified = session
        .as_ref()
        .map_or_else(|| Sha256::digest(saved).into(), |s| s.digest);
    if verified != digest {
        return Err(UNKNOWN);
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, ErrorKind, Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::Instant,
    };

    const HEADER: &[u8] = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00";
    const WAIT: Duration = Duration::from_secs(5);
    const AUTH_HEADER: &str = "authorization: Basic dXNlcjpwYXNz";

    fn wait<T: Send + 'static>(mut job: Job<T>) -> Result<T> {
        let start = Instant::now();
        loop {
            if let Some(result) = job.poll() {
                return result;
            }
            assert!(start.elapsed() < WAIT);
            thread::sleep(Duration::from_millis(2));
        }
    }

    struct Server(TcpListener);

    impl Server {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            Self(listener)
        }

        fn start(&self, auth: bool) -> Download {
            let url = format!(
                "WeBdAv://{}/庫%201.kdbx?token=mock%2B",
                self.0.local_addr().unwrap()
            );
            let (user, password) = if auth { ("user", "pass") } else { ("", "") };
            Download::start(&url, user, password, true).unwrap()
        }

        fn read(&self, method: &str) -> (TcpStream, String, Vec<u8>) {
            let start = Instant::now();
            let stream = loop {
                match self.0.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < WAIT);
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
            }
            assert!(headers.starts_with(&format!(
                "{method} /%E5%BA%AB%201.kdbx?token=mock%2B HTTP/1.1\r\n"
            )));
            let len = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |s| s.parse::<usize>().unwrap());
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            (reader.into_inner(), headers, body)
        }

        fn respond(&self, method: &str, code: u16, extra: &str, body: &[u8]) -> (String, Vec<u8>) {
            let (mut socket, headers, request) = self.read(method);
            write!(
                socket,
                "HTTP/1.1 {code} Mock\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(body).unwrap();
            (headers, request)
        }

        fn open(&self) -> Session {
            let job = self.start(true);
            let (headers, _) = self.respond("GET", 200, "ETag: \"one\"\r\n", HEADER);
            assert!(headers.contains(AUTH_HEADER));
            let (data, session) = wait(job).unwrap();
            assert_eq!(data, HEADER);
            session.unwrap()
        }

        fn probe(&self) {
            let (headers, _) = self.respond("GET", 412, "", &[]);
            assert!(headers.contains(AUTH_HEADER));
            assert!(headers.contains("if-match: \"basekeepass-"));
        }

        fn preflight(&self, tag: &str, data: &[u8]) {
            let (headers, _) = self.respond("GET", 200, &format!("ETag: \"{tag}\"\r\n"), data);
            assert!(headers.contains(AUTH_HEADER));
            assert!(headers.contains("cache-control: no-cache"));
            assert!(headers.contains(&format!("if-match: \"{tag}\"")));
        }
    }

    #[test]
    fn url_and_auth_policy() {
        assert!(insecure("WebDAV://example.org"));
        assert!(!insecure("WebDAVS://example.org"));
        assert_eq!(
            endpoint("HTTP://example.org", false).err(),
            Some(CLEAR_TEXT)
        );
        assert_eq!(
            endpoint("webdav://example.org", false).err(),
            Some(CLEAR_TEXT)
        );
        assert_eq!(
            endpoint("WebDAVS://[::1]:8443/庫%20庫", false)
                .unwrap()
                .scheme(),
            "https"
        );
        for url in [
            "https:/bad",
            "https:///bad",
            "https:////bad",
            "file:///x",
            "ftp://bad/x",
            "https://@host",
            "https://host@other",
            "https://u:p@host",
            "https://host/#",
            " https://host",
            "https://host\\dir",
            "https://host:/x",
            "https://host:0/",
            "https://host/%zz",
            "https://host/../x",
            "https://host/.%2e/x",
            "https://ho\nst",
            "https://127.1",
            "https://%68ost/",
            "https://example..org/",
        ] {
            assert!(endpoint(url, true).is_err());
        }
        for (u, p) in [("", "p"), ("a:b", "p"), ("a", "p\n")] {
            assert!(Download::start("https://invalid.example/", u, p, false).is_err());
        }
    }

    #[test]
    fn anonymous_download_requires_one_strong_tag_to_write() {
        let server = Server::new();
        for tag in [
            "",
            "ETag: W/\"weak\"\r\n",
            "ETag: *\r\n",
            "ETag: \"bad value\"\r\n",
            "ETag: \"one\", \"two\"\r\n",
            "ETag: \"one\"\r\nETag: \"two\"\r\n",
        ] {
            let job = server.start(false);
            let (headers, _) = server.respond("GET", 200, tag, HEADER);
            assert!(!headers.contains("authorization:"));
            let (data, session) = wait(job).unwrap();
            assert_eq!(data, HEADER);
            assert!(session.is_none());
        }
    }

    #[test]
    fn rejects_redirects_errors_invalid_files_and_oversized_responses() {
        let server = Server::new();
        for (status, headers, err) in [
            (302, "Location: /redirect\r\n", REDIRECT),
            (401, "", AUTH),
            (403, "", AUTH),
            (200, "", INVALID_FILE),
        ] {
            let job = server.start(true);
            server.respond("GET", status, headers, b"fake");
            assert_eq!(wait(job).err(), Some(err));
        }
        let job = server.start(true);
        server.respond("GET", 206, "", HEADER);
        assert!(wait(job).is_err());
        let job = server.start(true);
        let (mut socket, _, _) = server.read("GET");
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BYTES + 1
        )
        .unwrap();
        assert_eq!(wait(job).err(), Some(OVERSIZE));
    }

    #[test]
    fn dropping_job_closes_connection() {
        let server = Server::new();
        let mut job = server.start(true);
        let (mut socket, _, _) = server.read("GET");
        assert!(job.poll().is_none());
        drop(job);
        match socket.read(&mut [0]) {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) => {}
            _ => panic!("取消後連線未關閉"),
        }
    }

    #[test]
    fn conditional_saves_follow_new_etags_and_preserve_credentials() {
        let server = Server::new();
        let mut session = server.open();
        let mut previous = HEADER.to_vec();
        for (old, new, status) in [("one", "two", 200), ("two", "three", 204)] {
            let bytes = [HEADER, new.as_bytes()].concat();
            let job = session.upload(bytes.clone()).unwrap();
            if old == "one" {
                server.probe();
            }
            server.preflight(old, &previous);
            let (headers, body) =
                server.respond("PUT", status, &format!("ETag: \"{new}\"\r\n"), &[]);
            assert_eq!(body, bytes);
            assert!(headers.contains(AUTH_HEADER));
            assert!(headers.contains(&format!("if-match: \"{old}\"")));
            session = wait(job).unwrap().unwrap();
            assert_eq!(session.etag, format!("\"{new}\""));
            previous = bytes;
        }
    }

    #[test]
    fn missing_put_etag_requires_matching_readback() {
        let server = Server::new();
        let session = server.open();
        let bytes = [HEADER, b"new"].concat();
        for (i, (status, tag, body, expected)) in [
            (200, "ETag: \"new\"\r\n", bytes.as_slice(), Ok(true)),
            (200, "ETag: \"new\"\r\n", HEADER, Err(UNKNOWN)),
            (200, "ETag: \"one\"\r\n", bytes.as_slice(), Ok(true)),
            (200, "ETag: W/\"new\"\r\n", bytes.as_slice(), Ok(false)),
            (200, "", bytes.as_slice(), Ok(false)),
            (200, "", HEADER, Err(UNKNOWN)),
            (500, "", HEADER, Err(UNKNOWN)),
        ]
        .into_iter()
        .enumerate()
        {
            let job = session.upload(bytes.clone()).unwrap();
            if i == 0 {
                server.probe();
            }
            server.preflight("one", HEADER);
            server.respond("PUT", 204, "", &[]);
            server.respond("GET", status, tag, body);
            assert_eq!(wait(job).map(|session| session.is_some()), expected);
        }
    }

    #[test]
    fn repeated_etag_checks_ciphertext_before_every_save() {
        let server = Server::new();
        let mut session = server.open();
        let mut latest = HEADER.to_vec();
        for value in [b"a", b"b"] {
            let data = [HEADER, value].concat();
            let job = session.upload(data.clone()).unwrap();
            if value == b"a" {
                server.probe();
            }
            server.preflight("one", &latest);
            let (_, sent) = server.respond("PUT", 204, "ETag: \"one\"\r\n", &[]);
            assert_eq!(sent, data);
            server.respond("GET", 200, "ETag: \"one\"\r\n", &data);
            session = wait(job).unwrap().unwrap();
            latest = data;
        }
        let job = session.upload(HEADER.to_vec()).unwrap();
        server.preflight("one", &[HEADER, b"c"].concat());
        assert_eq!(wait(job).err(), Some(CONFLICT));
        let job = session.upload(HEADER.to_vec()).unwrap();
        server.respond("GET", 412, "", &[]);
        assert_eq!(wait(job).err(), Some(CONFLICT));
        assert!(server.0.accept().is_err());
    }

    #[test]
    fn ignored_condition_conflicts_and_uncertain_saves_fail_closed() {
        let server = Server::new();
        let session = server.open();
        assert!(session.upload(b"invalid".to_vec()).is_err());
        let job = session.upload(HEADER.to_vec()).unwrap();
        server.respond("GET", 200, "", HEADER);
        assert_eq!(wait(job).err(), Some(UNVERIFIED));
        for (i, (status, error)) in [
            (412, CONFLICT),
            (409, CONFLICT),
            (401, AUTH),
            (403, AUTH),
            (423, "遠端檔案已被鎖定，請稍後再試。"),
            (307, REDIRECT),
            (201, UNKNOWN),
            (202, UNKNOWN),
            (500, UNKNOWN),
        ]
        .into_iter()
        .enumerate()
        {
            let job = session.upload(HEADER.to_vec()).unwrap();
            if i == 0 {
                server.probe();
            }
            server.preflight("one", HEADER);
            server.respond("PUT", status, "Location: /redirect\r\n", &[]);
            assert_eq!(wait(job).err(), Some(error));
        }
        let job = session.upload(HEADER.to_vec()).unwrap();
        server.preflight("one", HEADER);
        drop(server.read("PUT"));
        assert_eq!(wait(job).err(), Some(UNKNOWN));
    }
}
