# baseKeepass 專案慣例

本專案使用 Rust 2024，Cargo 套件名為 `basekeepass`，程式入口為 `src/main.rs`。採用 GNU GPL 第 3 版（`GPL-3.0-only`），根目錄 `LICENSE` 存放完整授權原文。

## 文件語言

所有自行撰寫的說明、文件、介面文字及使用者回覆一律使用正體中文（臺灣用語），包含 README、慣例檔、技能文件、release notes、操作說明與進度訊息。程式識別字、API、檔名、外部產品名稱與第三方授權可保留原文。使用者當次明確指示優先。

## Orca 四角色協作（單一對話）

每項專案任務先由外層 Codex 依 `switch-orca` 判斷是否需要 Orca。能安全獨力完成的簡單工作直接處理並驗證，不載入角色或版本。需要分工才選 Plus 或 Pro 100，交由原對話的 Mai 統籌。一般問答直接回答。子代理不再選版或派工，不另開一般對話。若缺少選版技能，說明限制，勿省略複雜或高風險工作的分工與驗收。

## 文件分工

- README 僅說明產品功能、安裝與使用方式，可連結其他文件。開發、建置、測試與簽章說明放在 `docs/development.md`。
- 根目錄 `CHANGELOG.md` 隨原始碼維護，記錄新增、調整、修正及遷移。發版時由對應版本整理 release notes，不得只在被忽略的檔案保留變更紀錄。
- 兩者固定採「版本、日期、新增／修改／刪除內容」格式。將已完成且提交的具體變更列入對應版本，不加發行狀態標籤或免責敘述。測試紀錄、內部操作歷程及待辦事項另存。整理紀錄不代表已獲 GitHub 發布授權。

## Git 操作授權

可讀取狀態、修改工作檔案、建置、測試與產出本機檔案。只有當前最新使用者訊息明確要求時，才可於授權範圍內變更暫存區、歷史、分支或遠端。commit、push、tag、建立或更新 release、上傳附件須分別獲得授權。先前授權不自動延用，撰寫本檔不授權上述操作。

## Commit 前檢查

- 核對需求範圍、差異、已暫存檔案與相關文件。隨程式碼維護 `Cargo.lock`，排除建置產物、發版檔案、真實密碼資料庫、金鑰與其他機密。
- Rust 變更執行 `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --locked`，並驗證受影響的行為。純文件修改核對內容即可。

## Push 前檢查

完成 Commit 前檢查，另核對目標遠端、分支、待推送的 commits、版本及相關文件，確認全數在授權範圍內。

## EXE 產出前版本檢查

- 以 `Cargo.toml` 的 `[package].version` 為準，核對 `Cargo.lock` 的 `basekeepass` 版本與發版紀錄。有程式或執行行為變更時才評估升版，使用者明確指定的版本優先。
- 若只整理操作說明、授權、壓縮包內容或發布附件，沿用原版號與已驗證的 EXE，確認 SHA-256 不變，不移動既有程式碼 tag。僅在獲授權後更新同版附件與發布說明。

## Release 前檢查

核對來源 commit、版本、對應 tag（如有）、變更紀錄與 release notes。完成程式驗證，在 Windows 使用 `cargo build --release --locked` 建置新版，實際執行 `target/release/basekeepass.exe` 並檢查附件內容。僅更新附件時沿用原執行檔。本機打包與遠端發布分別處理。

## Release 輸出慣例

約定將 EXE、`release-notes.md` 與選用的 `basekeepass-<版本>.zip` 集中於 `dist/<版本>/`。`target/` 與 `dist/` 不提交。ZIP 須包含已驗證的 EXE 及根目錄 `LICENSE` 的完整授權原文，另可附必要的使用說明與第三方授權文件。解壓後逐項比對清單與來源檔的 SHA-256。

## 簽章設定慣例

目前未設定 Windows Authenticode，正式發版是否需要簽章待確認。未經授權不建立金鑰或憑證。只記錄秘密的位置與用途，不讀取、輸出或提交私鑰與密碼內容。
