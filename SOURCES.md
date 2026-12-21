# 上游專案與第三方來源

[baseKeepass](https://github.com/SamLaio/baseKeepass) 與 [baseKeepassPlugin](https://github.com/SamLaio/baseKeepassPlugin) 的自製程式碼採 GNU GPL 第 3 版（GPL-3.0-only）。這是獨立的 Rust 實作。以下分列功能參考、相容性測試、直接使用的函式庫與外部服務。各上游保留原作者及授權。

## KeePass 與資料庫格式

- Dominik Reichl 的 [KeePass Password Safe](https://keepass.info/) 與 [SourceForge 專案](https://sourceforge.net/projects/keepass/)。以 [KeePass 2.62 原始碼](https://sourceforge.net/projects/keepass/files/KeePass%202.x/2.62/KeePass-2.62-Source.zip/download) 的資料庫交易、主視窗、項目編輯、鎖定及同步流程為參考，另用 [KeePass 2.49](https://sourceforge.net/projects/keepass/files/KeePass%202.x/2.49/) 的 KeePassLib 交叉讀寫測試庫。可攜版來源見 [KeePass Professional Portable](https://portableapps.com/apps/utilities/keepass_pro_portable)。
- 格式與操作依據包括 [KDBX 4.1](https://keepass.info/help/kb/kdbx_4.1.html)、[金鑰](https://keepass.info/help/base/keys.html)、[自動輸入](https://keepass.info/help/base/autotype.html)、[從網址開啟](https://keepass.info/help/v2/ioconnect.html)、[同步](https://keepass.info/help/v2/sync.html)與[多人使用](https://keepass.info/help/base/multiuser.html)。
- 直接使用 Stefan Seemayer 及貢獻者的 [keepass-rs](https://github.com/sseemayer/keepass-rs)（[keepass 0.18.9](https://crates.io/crates/keepass/0.18.9)，MIT）。[本專案修訂](https://github.com/SamLaio/baseKeepass/tree/v0.11.9/vendor/keepass)支援依原版本寫回並檢查 4.1 專用資料。套件原始碼保留上游 LICENSE，Windows 壓縮包另附 keepass-LICENSE.txt。
- 介面採 [egui 和 eframe](https://github.com/emilk/egui)。主程式的 [Cargo.toml](https://github.com/SamLaio/baseKeepass/blob/v0.11.9/Cargo.toml) 與 [Cargo.lock](https://github.com/SamLaio/baseKeepass/blob/v0.11.9/Cargo.lock) 及各外掛目錄的同名檔案列出其他 Rust 相依套件與版本。發行包的 THIRD-PARTY.md 彙整 Windows 建置、測試及執行所涉 Rust 套件的來源與授權。

## 原版外掛對照

這 12 項涵蓋原版外掛參考來源。發行包提供其中 11 項的 Rust 實作，加上本專案的 BaseFirefox。舊版 KeePassRPC 只保留移植原始碼和資料格式相容處理。選用的 KeePassUrlConverter 另外安裝。

對照 [KeePass 官方外掛列表](https://keepass.info/plugins.html)、本機 PLGX 的 `AssemblyFileVersion` 與專案原始碼。表中雜湊是查閱時上游入口檔案的 Git blob 縮寫，並非原始外掛安裝檔的版本或雜湊。DLL 版本由檔案版本資訊辨識。本表列出參考來源，不代表已移植所有功能。

| 名稱 | 本機版本 | 上游參考 | 入口檔案或位置 |
| --- | --- | --- | --- |
| SimpleSelectionExport | 1.0.0.0 | [markjszy/SimpleSelectionExport](https://github.com/markjszy/SimpleSelectionExport) | [`SimpleSelectionExport.cs`](https://github.com/markjszy/SimpleSelectionExport/blob/HEAD/SimpleSelectionExport/SimpleSelectionExport.cs) `e58392c6b` |
| HaveIBeenPwned | 1.3.6.0 | [andrew-schofield/keepass2-haveibeenpwned](https://github.com/andrew-schofield/keepass2-haveibeenpwned) | [`HaveIBeenPwnedExt.cs`](https://github.com/andrew-schofield/keepass2-haveibeenpwned/blob/HEAD/HaveIBeenPwned/HaveIBeenPwnedExt.cs) `f0d2ef70f` |
| HIBPOfflineCheck | 1.7.10.0 | [mihaifm/HIBPOfflineCheck](https://github.com/mihaifm/HIBPOfflineCheck) | [`HIBPOfflineCheckExt.cs`](https://github.com/mihaifm/HIBPOfflineCheck/blob/HEAD/HIBPOfflineCheck/HIBPOfflineCheckExt.cs) `350467329` |
| KeeAgent | 0.12.1.0 | [dlech/KeeAgent](https://github.com/dlech/KeeAgent) | [`KeeAgentExt.cs`](https://github.com/dlech/KeeAgent/blob/HEAD/KeeAgent/KeeAgentExt.cs) `0e64ea655` |
| KeeAnywhere | 2.0.3.0 | [Kyrodan/KeeAnywhere](https://github.com/Kyrodan/KeeAnywhere) | [`KeeAnywhereExt.cs`](https://github.com/Kyrodan/KeeAnywhere/blob/HEAD/KeeAnywhere/KeeAnywhereExt.cs) `eed1a9f23` |
| KeePassRPC | 1.14.0.0 | [kee-org/keepassrpc](https://github.com/kee-org/keepassrpc) | [`KeePassRPCExt.cs`](https://github.com/kee-org/keepassrpc/blob/HEAD/KeePassRPC/KeePassRPCExt.cs) `2f436fa52` |
| KeePassTimestampChanger | 1.0.2.0 | [JanisEst/KeePassTimestampChanger](https://github.com/JanisEst/KeePassTimestampChanger) | [`KeePassTimestampChangerExt.cs`](https://github.com/JanisEst/KeePassTimestampChanger/blob/HEAD/KeePassTimestampChangerExt.cs) `751522c04` |
| KPEntryTemplates | 8.0.0.0 | [mitchcapper/KPEntryTemplates](https://github.com/mitchcapper/KPEntryTemplates) | [`KPEntryTemplates.cs`](https://github.com/mitchcapper/KPEntryTemplates/blob/HEAD/KPEntryTemplates/KPEntryTemplates.cs) `990ce3f86` |
| YetAnotherFaviconDownloader | 1.2.5.0 | [navossoc/KeePass-Yet-Another-Favicon-Downloader](https://github.com/navossoc/KeePass-Yet-Another-Favicon-Downloader) | [`YetAnotherFaviconDownloaderExt.cs`](https://github.com/navossoc/KeePass-Yet-Another-Favicon-Downloader/blob/HEAD/YAFD/YetAnotherFaviconDownloaderExt.cs) `7714b0646` |
| KPEnhancedEntryView | 2.4.1.0 | [SourceForge](https://sourceforge.net/p/kpenhentryview/src/ci/main/tree/) | 本機 PLGX 及上游專案樹 |
| theVaultExport | 2.0.0.0 | [官方原始碼 2.7](https://keepass.info/extensions/v2/thevault/TheVaultExport-2.7-Source.zip) | `V200/CSVExporter.cs` |
| SourceForgeUpdateChecker | 0.4.0.0 | [KPSourceForgeUpdateChecker](https://sourceforge.net/p/kpsfupdatechecker/code/HEAD/tree/) | 本機 PLGX 及上游 SVN r7 |

KeePassRPC 的組件版本雖為 `2.0.34.*`，原始碼的 `PluginVersion` 明定為 `1.14.0`。另比對 [KeePassRPC 2.1.0](https://github.com/kee-org/keepassrpc/tree/v2.1.0) 和 [Kee 瀏覽器擴充套件](https://github.com/kee-org/browser-addon) 的配對與查詢介面。

上游專案各自適用其原始授權。Rust 版本依功能與通訊介面重新實作，不執行原始外掛，不攜入 C# 程式、商標圖示、API 金鑰或外部 DLL。

## 瀏覽器、轉換與外部工具

- [KeePassRPC](https://github.com/kee-org/keepassrpc)、[Kee](https://github.com/kee-org/browser-addon) 與 [Kee 社群論壇](https://forum.kee.pm/t/all-mozilla-firefox-extensions-broken/2439) 是舊版通訊、查詢操作與相容性參考。BaseFirefox 使用 [Mozilla WebExtensions 原生訊息](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)，以 [web-ext](https://github.com/mozilla/web-ext) 檢查擴充套件，採 [Mozilla 自行分發簽署](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/)。SamUGet 僅供本機簽署流程參考，未使用其程式或憑證。
- [KeePassUrlConverter](https://github.com/SamLaio/baseKeepassPlugin/tree/v0.11.9/KeePassUrlConverter) 與 [Converter](https://github.com/SamLaio/baseKeepassPlugin/tree/v0.11.9/Converter) 為本專案工具。前者處理 KeePassRPC 額外網址，後者比對原版外掛指紋並產出已有的 Rust 移植範本。[CsvHelper](https://github.com/JoshClose/CsvHelper) 為原版 SimpleSelectionExport 使用的函式庫。
- HaveIBeenPwned 和 HIBPOfflineCheck 參考 [Have I Been Pwned API](https://haveibeenpwned.com/API/v3) 與 [Pwned Passwords](https://haveibeenpwned.com/Passwords)。KeeAnywhere 使用外部 [rclone](https://rclone.org/docs/)，KeeAgent 串接 [Windows OpenSSH](https://github.com/PowerShell/Win32-OpenSSH)。使用者可選的網站圖示來源包括網站本身、DuckDuckGo、Google 與 Yandex。
- Windows 整合參考 [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) 與 [Windows API](https://learn.microsoft.com/en-us/windows/win32/api/)。WebDAV 測試曾用 [WsgiDAV](https://github.com/mar10/wsgidav)。開發工具及外部服務各由上游提供。
