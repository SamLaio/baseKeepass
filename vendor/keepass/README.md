# keepass 0.18.9 的本機修訂

來源為 [crates.io 的 keepass 0.18.9](https://crates.io/crates/keepass/0.18.9)，原始碼依 [MIT 授權](LICENSE) 使用。原始套件 SHA-256 為 `e303e46dcd05900df6faee121650bfcdaf993aa8dbcd7eda87096cdcd4b45bbb`。保留函式庫，略去獨立命令列程式、範例及未使用的開發相依套件。

- `src/format/kdbx4/dump.rs` 依既有版本寫出 KDBX 4.0 或 4.1，沿用原套件產生檔頭與完整性驗證的流程。
- `src/db/save.rs` 在寫入前檢查 [4.1 專用資料](https://keepass.info/help/kb/kdbx_4.1.html)，含歷史項目。4.0 無法表示時回傳錯誤，保留原版本。
- `src/format/xml_db/entry.rs` 與 `meta.rs` 省略採預設值的品質檢查和未設定的圖示名稱。
- `src/db/mod.rs` 改用記憶體樣本測試 XML，因為原始套件未附上游測試資料庫。

更新套件時請重跑函式庫、主程式與 KeePass 跨版本讀寫測試，確認仍能原版寫回並拒絕不相容的內容。
