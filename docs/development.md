# 開發與驗證

在 Windows 使用 Rust 2024 edition 與 MSVC 工具鏈，並安裝含 `rc.exe` 的 Windows SDK。獨立版和外掛整合版共用 [build.rs](../build.rs)，將 [鎖頭圖示](../assets/basekeepass.ico) 嵌入各自的執行檔。從專案根目錄執行下列指令。

```powershell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
.\target\release\basekeepass.exe
```

本機建置未設定 Authenticode 簽章。發版前依 [AGENTS.md](../AGENTS.md) 核對版本、附件與授權。

## KDBX 版本驗證

主程式與 KeeAnywhere 都使用 [keepass 0.18.9 本機修訂](../vendor/keepass/README.md)。4.0 和 4.1 的檔頭由同一套寫入程式依來源版本產生。寫入前會檢查 4.1 專用資料，遇到無法表示的內容就停止。發行包須保留第三方授權 `vendor/keepass/LICENSE`。

在 Windows 將下列路徑改為可信任的 KeePass 2.49 執行檔。測試透過 Windows PowerShell 載入 KeePassLib，在暫存目錄建立兩版測試庫，交由主程式修改，再由 KeePassLib 驗證檔頭、標題、密碼、歷史與群組標籤。

```powershell
$env:BASEKEEPASS_TEST_KEEPASS_EXE = 'C:\PortableApps\KeePassProPortable\KeePass.exe'
cargo test --locked --lib keepass_interoperability -- --ignored --nocapture
```

## 額外網址及選用的轉換工具

`src/vault/aliases.rs` 讀取 KeePassRPC 的一般額外網址。原有欄位使用 serde_json 的 RawValue 取出陣列範圍，保留其餘 JSON。新建時使用 1.14 能讀取的受保護字串。快搜由 `vault/details.rs` 篩選一般外掛文字，瀏覽器由 `visibility.rs` 獨立判斷來源，雙向同步也逐一驗證合併後的來源。

`src/vault/url_copy.rs` 負責預覽、去重、欄位保護和另存驗證。KeePassUrlConverter 宣告欄位前綴並繪製統計。外掛不接收資料庫金鑰或原始 JSON。請分別執行 `cargo test --locked --lib additional_`、`cargo test --locked --lib aliases_`、`cargo test --locked --lib url_copy`。選用外掛的打包方式見外掛專案的建置說明。檢查正式版宿主時，分別將 BASEKEEPASS_TEST_PACKAGES 指向 PluginPackages 與 OptionalPlugins。

## KeePass 參考來源

參考 [SourceForge 的 KeePass 2.62 原始碼](https://sourceforge.net/projects/keepass/files/KeePass%202.x/2.62/KeePass-2.62-Source.zip/download)。來源壓縮檔的 SHA-256 與[官方公布值](https://keepass.info/integrity.html)相符，為 `9c07b0539a013ee5e22b26fd806e472c1858bc2f3f7b3b4406f4404774263ac0`。

| 上游檔案 | 本機實作採用的行為 |
| --- | --- |
| `KeePassLib/PwDatabase.cs`、`KeePassLib/Serialization/FileTransactionEx.cs` | 建立、開啟與儲存分開處理，先完成暫存檔再替換資料庫。 |
| `KeePass/Forms/PwEntryForm.cs` | 使用標題、帳號、密碼、網址、備註五個標準欄位。 |
| `KeePass/Forms/MainForm_Functions.cs` 的 `LockAllDocuments` | 鎖定後關閉資料庫，保留檔案位置供重新解鎖。 |

上游 C# 檔案標示 GPL 第 2 版或更新版本。本專案以 Rust 實作上述流程，沿用本專案的 GPL 第 3 版授權，未納入上游程式碼或圖示。KDBX 讀寫使用 [keepass 0.18.9](https://docs.rs/keepass/0.18.9/keepass/)，[套件作者](https://github.com/sseemayer/keepass-rs)將 KDBX 4.1 寫入列為實驗性功能。

允許寫入前檢查版本、附件、圖示、自訂資料、XML 欄位與加密往返結果。請只開啟可信來源的檔案。儲存時先在同目錄寫入加密暫存檔，取得獨佔鎖定檔後，比對原檔的 SHA-256。若原檔已變更，停止替換。此機制無法阻止其他程式在比對後寫入。

## 相容性檢查

僅使用拋棄式測試資料。建立新檔，填寫五個欄位並儲存。鎖定後先以錯誤密碼嘗試解鎖，再以正確密碼重開，比對所有欄位。在 KeePass 2.62 開啟測試檔副本核對內容，不要覆寫原檔。新庫依官方預設記錄主密碼變更時間、保護設定與歷史上限。舊庫缺少必要的變更時間時，因無法確定實際值，與官方重存的版本可能無法合併。

另以 KeePass 建立包含子群組與資源回收筒的測試庫。將測試副本設為唯讀，以 baseKeepass 開啟，核對群組內的正常項目可搜尋，已刪除項目不顯示。嘗試寫入必須失敗，操作前後的原檔雜湊應相同。

## Rust 外掛介面

外掛清單預設隨視窗伸縮。先排好上方可換行的工具列，再用 `basekeepass::list_height(ui, 1)` 為下方一列按鈕保留空間，將回傳值傳給 `ScrollArea::max_height`。下方沒有按鈕時可直接使用剩餘高度。若操作列會換行，請依實際高度留位，並確認縮小視窗後仍能捲到所有按鈕。

兩個入口均使用 `basekeepass::run(&[])`。Windows 原生套件各有一份 `plugin.json` 和一份 `plugin.dll`。外掛清單來自執行檔旁的 `PluginPackages` 與使用者安裝目錄。只有按下「啟用」才載入程式碼。原版 PLGX 和 .NET DLL 不能直接使用。

建立外掛時，將 Rust 函式庫編譯為 `cdylib`，在套件根模組加入 `basekeepass::export_plugin!(DESCRIPTOR);`。說明檔使用 UTF-8，`name` 必須與描述元一致，`description`、`usage` 和 `permissions` 分別說明用途、使用步驟及資料存取。打包時加入 `version`、`host_version` 與 DLL 的 `sha256`。

在 `plugin.json` 的 `menus` 陣列宣告選單位置與繁體中文功能名稱。每個位置最多一筆，分別是 `file`（檔案）、`export`（匯出）、`entry`（項目與項目右鍵）、`group`（群組右鍵）及 `tools`（工具）。未指定工具命令時會使用套件名稱。選單開啟只需說明檔，套件仍須安裝、啟用及取得分享授權。

```json
{
  "menus": [
    { "location": "entry", "label": "匯出選取項目為 TXT 或 CSV" },
    { "location": "export", "label": "匯出選取項目為 TXT 或 CSV" }
  ]
}
```

外掛的 Rust 物件和 egui 控制項會跨越模組邊界。請以相同來源版本、相依套件、Rust 工具鏈、架構和建置設定編譯主程式與外掛。載入時檢查建置相容性，無法保證任意 Rust 二進位檔相容。使用者確認的信任範圍涵蓋整份原生程式碼。

1. 以 `PluginDescriptor` 宣告顯示名稱和啟動函式。啟動函式成功時交回 `Box<dyn Plugin>`，失敗時回傳不含機密的正體中文訊息。
2. `Plugin` 提供狀態、選用的配對碼與更新間隔。`poll` 應立即回傳，不可讓主視窗等待網路。停用或鎖定時，外掛應在 `Drop` 中停止背景工作、關閉連線並釋放機密。
3. 每個 `LoginRequest` 只代表一個 HTTPS 來源。回報來源與有效期限後，等候主程式處理本次請求。不可重用先前授權，請求被丟棄時應取消等待。
4. BaseFirefox 的讀取授權以啟用為單位。每次請求重新檢查目前來源、儲存狀態、範圍、期限與可見性，透過 `respond_with_fill_policy` 逐筆傳回 `manualOnly`。已授權但查無資料時，空陣列會轉為 `empty` 及 `noMatch: true`。被拒絕時呼叫 `respond` 傳空陣列，BaseFirefox 回覆 `denied`。其餘外掛保留逐次核准後經 `respond` 回覆的流程。每筆 `Login` 僅含識別碼、網址、標題、帳號與密碼。空結果不會自動擴大查詢範圍。

   BaseFirefox 的 `find` 只接受精確的 HTTPS 來源。面板輸入文字才使用 `search`，以 `LoginRequest::keyword` 查詢瀏覽器範圍內的已儲存摘要。搜尋階段的 `Login.password` 必須為空，原生訊息只帶一次性識別碼、標題、帳號、來源及手動填入標記。使用者核對後，`confirm` 以一次性識別碼取得原查詢及 `search_id`，再次檢查工作階段、目的網站、項目可見性及摘要。回覆只供這次填入，不能拿來更新項目。
5. 本機工具可透過 `Plugin::ui` 在外掛管理視窗繪製介面，需要目前項目時才啟用 `uses_draft`。分享前會收到 `None`。使用者同意後才可在當次呼叫借用 `Record`，不要留存副本。更新草稿後回傳 `true`，交由使用者決定是否儲存。
6. 調整時間的外掛固定宣告 `uses_timestamps`，由 `timestamps_ui` 接收選用的 `EntryTimes`，只提供及寫入建立、最後修改與最後存取的 UTC 整秒。此模式不會取得 `Record`。外掛執行中不得變更所需的分享種類。
7. 返回重選或撤銷分享時，主程式先丟棄持有舊授權的工具實例，再用同一個已載入的 `PluginDescriptor` 建立新實例。外掛應在 `Drop` 中取消作業並釋放資料。若支援不同批次範圍，請用 `restore_selection_kind` 還原模式。重建失敗或範圍不符時停止工具。新實例必須等候使用者再次授權。
8. `selection_kind` 宣告批次所需欄位。主程式核對清單順序與項目識別碼後，以 `selection_ui` 分享已儲存內容。時間與圖示各有不同的回傳通道，主視窗需核對筆數、權限和使用者確認，整批交由原儲存流程處理。圖示使用 `take_icons`，其中空陣列代表重設，`None` 代表略過該筆。
9. `src/plugin_details.rs` 管理自訂欄位與範本授權。附件只提供名稱及大小，輸出由主程式負責。範本依原庫的範本群組及明確指定的定義讀取。
10. `LoginWriter` 在可寫資料庫取得明確授權後才能提出 `WriteRequest`。核准及成功儲存分開回覆，在 WebDAV 提交前不能回覆成功。拒絕、逾時、停用或錯誤不得以舊資料當成寫入成功。

11. 並行時 `Host::active` 保存瀏覽器外掛 BaseFirefox，`Host::tool` 供單一工具使用。工具啟動時暫停瀏覽器寫入。切庫、換金鑰、鎖定及進入同步畫面會清除兩個外掛。重新啟用後須再次允許寫入。

### 最近清單與解鎖隔離

`src/recent.rs` 以 Windows 目前使用者範圍加密整份清單。只在成功開啟後更新，或由使用者手動移除。遠端連線只經 `Server` 傳遞網址、帳號和伺服器密碼，不得加入 `keys::Credentials` 或金鑰檔路徑。測試以隔離暫存路徑執行 `cargo test --locked --lib recent::tests`，覆蓋真實 DPAPI、回填後變更端點、解鎖失敗、缺少金鑰檔及損壞檔案。執行 `cargo test --locked --lib sync_form_uses_available_width` 確認同步畫面按鈕可見。

### Windows 配對與分頁

重新配對時先結束舊服務並清除舊連線授權。以本機測試用戶端驗證新碼可配對、舊碼無效、連接埠被占用後能重試。測試實際分享外掛時，先將 `BASEKEEPASS_TEST_PACKAGES` 指向同一版自行建置的 `PluginPackages` 完整路徑，再從主專案執行 `cargo test --release --locked --lib eight_sharing_plugins_reselect_without_reactivation -- --ignored --nocapture`。此測試會載入原生 DLL，請只使用可信的建置產物。

`App.workspace` 持有作用中的分頁，`Tabs.others` 依序保存其他工作區。切換前清除暫時授權、工具、編輯復原與剪貼簿狀態。測試分頁切換時要涵蓋未存草稿、待核准的查詢及上傳中的 WebDAV 工作。

保留的 KeePassRPC 轉換範本不隨主程式發行。它使用 `LoginWriter::bind_pairing` 接收資料庫位置和根 UUID 的指紋、主金鑰變更時間及使用者同意。預設新配對不落盤。選用永久配對時，使用 [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) 的目前使用者範圍，擴充套件仍需通過 Kee 雙向驗證。以獨立程序的暫存 `LOCALAPPDATA` 進行保存、冷啟動、撤銷及錯誤目標測試。測試用密碼庫需為合成資料。

全域自動輸入的視窗比對與序列解析放在 `src/auto_type/sequence.rs`。Windows 熱鍵、焦點與輸入由 `src/auto_type/windows.rs` 負責。原生單元測試使用專屬的隱藏 EDIT 控制項，避免向桌面目前的應用程式發送測試資料。

外掛與主程式在同一行程內執行。介面只限制正常資料流，無法隔離惡意原生程式碼。沒有符合的項目時，主程式會直接回覆空結果，呼叫端可能從回應時間推知是否有符合的項目。請只載入審查過且可信任的 Rust 外掛，不得將配對碼、密碼或完整請求寫入紀錄。

## WebDAV 讀寫

參考 [KeePass 的網址開啟說明](https://keepass.info/help/v2/ioconnect.html) 和 2.62 原始碼的 `KeePass/Forms/IOConnectionForm.cs`、`KeePassLib/Serialization/IOConnection.cs`。本版以 reqwest 與 Tokio 在背景讀取 HTTP(S) 檔案，保留伺服器憑證驗證，禁止跟隨轉址。支援匿名和 Basic，沒有記憶帳密、FTP、SFTP、互動式登入或自動同步。

- `App` 在取得 KDBX 檔頭後才進入主密碼畫面。讀取和儲存透過 `remote::Download`、`remote::Upload` 非同步進行。鎖定時釋放工作階段，已送出的請求可能仍由伺服器完成。
- `Vault` 分開處理本機路徑和遠端工作階段。遠端只有在使用者勾選寫回、取得強 ETag、通過版本及結構檢查時才允許修改。寫入保留 4.0 或 4.1。同步預覽會檢查合併內容，並為兩份副本分別還原原有的格式及加密設定。上傳前先加密候選資料庫並重新解鎖，比對 keepass 函式庫能表示的資料。拒絕不支援的 XML 內容，仍應保存原始備份。
- 首次儲存會以不符的 [If-Match](https://www.rfc-editor.org/rfc/rfc9110.html#name-if-match) 發出 GET，預期 HTTP 412。每次寫回前再以原 ETag 讀取、核對密文 SHA-256，最後以相同條件 PUT。若成功但無新強 ETag，讀回確認內容一致才視為成功。若仍無強 ETag，切換為唯讀。伺服器必須正確執行條件式寫入，若標記被重用，最後一次檢查到寫入之間仍有競爭風險。
- 測試僅使用本機迴路及虛構資料。以 `cargo test --locked --lib remote::` 檢查傳輸層，再用 `cargo test --locked --lib webdav` 檢查解鎖、版本衝突、編輯、刪除與鎖定。另以 KeePass 2.62 產生的分組檔案放入拋棄式 WebDAV 服務，交叉確認修改後可由官方程式庫讀回，回收筒與其他欄位維持不變。

## KeePass 2.62 的網址開啟與同步

[從網址開啟](https://keepass.info/help/v2/ioconnect.html)是直接編輯遠端檔案，儲存的目標為原網址。[與網址同步](https://keepass.info/help/v2/sync.html)會將目前開啟的資料庫和另一份副本合併，再把合併結果寫回兩邊，快捷鍵為 `Ctrl+Shift+R`。官方說明中「遠端開啟時停用同步」的段落與[官方 2.26 更新紀錄](https://keepass.info/news/n140413_2.26.html)及 2.62 實作不符。

以下行號來自前述 2.62 原始碼壓縮檔。

| 來源 | 核對結果 |
| --- | --- |
| `Docs/History.txt` 第 2856 行 | 自 2.26 起支援遠端資料庫同步。 |
| `KeePass/Forms/MainForm_Functions.cs` 第 649、1056、3448 行 | 以資料庫開啟狀態啟用同步選單，指定「與網址同步」快捷鍵。 |
| `KeePass/Forms/MainForm.cs` 第 1413 行，`KeePass/DataExchange/ImportUtil.cs` 第 164、192、204、234、244–261、310 行 | 選擇另一個網址，使用相同主金鑰讀入，呼叫 `MergeIn`，儲存主庫後按來源和目標寫回。主庫位於遠端時也有處理分支。 |
| `KeePass/Forms/MainForm_Functions.cs` 的 `PreSaveValidate` | [儲存遇到其他人變更](https://keepass.info/help/base/multiuser.html)時，依設定提示同步、覆蓋或取消，亦可由設定強制同步。 |

從可寫本機庫啟動「與網址同步」，目標是同一庫的既有 WebDAV 副本。直接從網址開啟時仍只支援條件式寫回。尚無遠端對遠端合併、自動同步或衝突時強制覆寫。0.8.0 的 `src/sync/attachments.rs` 在工作副本設定暫時的版本順序，合併後逐版還原時間並比對檔名、位元組與保護狀態。同秒不同現值或同識別碼圖示有衝突時中止。附件 ID 是庫內索引，儲存時可重新編號，`src/vault/files.rs` 另外檢查每一版的參照。版本差異與實測見[移轉差異](移轉差異.md)。

- `src/sync_ui.rs` 在進入同步前拒絕未存草稿，卸載外掛。下載後驗證主密碼與兩份資料庫的可寫條件，僅顯示兩端變更統計，取消預覽不寫入。
- `src/sync.rs` 以 KeePassLib 的 `PwDatabase.MergeIn` 和 `PwEntry` 為對照，檢查根群組 UUID 和設定。以 keepass 的合併功能處理群組和項目，另行整合歷史與刪除紀錄。刪除時間必須晚於最後修改時間，從最深的群組開始，僅移除已空的群組。相同修改時間的不同現值會中止同步。若兩端各自建立不同回收筒、範本群組或出現可能擴大 KeePassRPC 可見範圍的設定差異，也會停止。合併後的瀏覽器查詢須有至少一份原庫允許查詢，且該庫同一 UUID 的完整網址、標題、帳號與密碼皆與合併結果相同，避免兩端分別移動與解除隱藏後擴大權限。群組捲動位置與歷史快照內未序列化的父群組不計為內容變更。
- `src/vault/transaction.rs` 確認後分別保留兩端的加密設定，驗證輸出可重新解密，保留兩份原始密文。先以 If-Match 更新遠端，再確認本機檔案未變更才替換。兩端無法原子提交。遠端若已成功、本機卻未寫入，需保存兩端現有檔案和備份，重新開啟再核對。
- 驗證時執行 `cargo test --locked --lib sync`。另以同一份合成資料庫建立兩個分支，各自新增、修改、移動或刪除。將官方程式庫用 `PwMergeMethod.Synchronize` 合併的結果，與本機 WebDAV 測試兩端的 UUID、欄位、群組、歷史及刪除紀錄逐項比對。

## WebDAV 外掛授權

- `Vault::allows_plugins` 允許已解鎖的本機與遠端唯讀或可寫工作階段。開始同步時撤銷外掛授權。傳輸期間不開放外掛操作。唯讀時只分享授權範圍內的副本，不將修改回填至草稿，禁止時間編輯、圖示及瀏覽器寫入。
- `visibility.rs` 對已儲存的項目及其祖先群組檢查過期、停用搜尋、資源回收筒、範本群組和 KeePassRPC 的群組範圍。參考 [KeePassRPC 2.1.0](https://github.com/kee-org/keepassrpc/tree/v2.1.0/KeePassRPC) 的 `Extensions.cs`、`DatabaseConfig.cs`、`EntryConfigv1.cs`、`EntryConfigv2.cs` 及 `EntryMatcherType.cs`。檢查舊版欄位和新版自訂資料中的 `KPRPC JSON`。僅有 HTTPS 來源時，不能確認完整路徑或自訂規則的項目不提供給瀏覽器。
- 授權前重新檢查來源、符合的識別碼、期限及可見性。上傳期間拒絕待處理或排隊的登入請求，不把尚未確認的候選資料庫交給瀏覽器。伺服器連線資訊不屬於外掛介面。以 `cargo test --locked --lib webdav` 與 `cargo test --locked --lib remote_login_scope` 核對遠端操作及範圍。

## Windows 發行建置

將兩個倉庫的同版標籤取出到相鄰的 baseKeepass 與 baseKeepassPlugin 目錄。從主程式根目錄的同一個 PowerShell 工作階段建置全部原生產物，以保持外掛相容。公開版採以下路徑映射，避免將使用者目錄寫入執行檔。編譯參數隨建置指紋一併核對。

```powershell
$env:RUSTFLAGS="--remap-path-prefix=$env:USERPROFILE=builder --remap-path-prefix=$(Split-Path $pwd -Parent)=project -C link-arg=/PDBALTPATH:%_PDB%"
cargo build --release --locked
```

依[外掛建置文件](https://github.com/SamLaio/baseKeepassPlugin/blob/v0.11.9/Host/README.md)和 [BaseFirefox 文件](https://github.com/SamLaio/baseKeepassPlugin/blob/v0.11.9/BaseFirefox/SIGNING.md)完成其餘產物。兩包皆附 SOURCES.md、GPLv3、keepass 原授權與 THIRD-PARTY.md。第三方清單依各套件的 Cargo metadata、來源版本及授權檔整理，包含字型目錄的授權原文。公開前解壓比對並排除本機登錄檔與個人資料。簽署過的 XPI 另行分發。
