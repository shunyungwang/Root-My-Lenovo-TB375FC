# SKILL — Root My Lenovo（TB375FC）

[English](SKILL.md) | [繁體中文](SKILL.zh-TW.md)

給接手這個 repo 的 AI 代理閱讀的操作指南。動手前先讀本檔與 `README.md`／
`README.zh-TW.md`；修改設定檔相關內容時再讀 `docs/PROFILE_GUIDE.zh-TW.md`。

## 專案概觀

- App：`Root My Lenovo`（`com.shunyung.rootmylenovo.tb375fc`），Android 一鍵 Root APK。
- 作者：`Shunyung Wang`；倉庫：`shunyungwang/Root-My-Lenovo-TB375FC`，主要分支 `main`。
- 兩種漏洞：
  - CVE-2026-98260：POSIX CPU timer UAF（App 用 `app/native/cve98260.c` +
    `src/` 的程式碼）。
  - CVE-2026-99491：Wacom HID UAF（`poc/99491/src/`，建置成 `cve99491`）。
- 共同 Root 流程：從已安裝的 KernelSU 系列管理器 APK 取出 `ksud` 與
  `kernelsu.ko`，用 `ko-syms-<release>.txt` 修補模組，`finit_module(...,
  "allow_shell=1")` 載入，安裝 `ksud`、還原 SELinux、開啟管理器。
- 目前唯一內建設定檔：`app/assets/profiles/tb375fc-6.1.172.profile`
  （kernel release `6.1.172-android14-11-g1c369adfa332-ab16037590`）。

## 目錄重點

- `app/src/com/shunyung/rootmylenovo/MainActivity.java`：大部分 UI 與流程都在這裡
  （直接維護，沒有產生器）。`JobService.java`、`JobState.java`：前景工作狀態。
- `app/assets/run.sh`：部署到裝置後的入口腳本。設定檔解析／`CVE_PROFILE`
  匯出在主程式碼區塊前段（早於「模組已載入」檢查），不要任意搬動順序。
- `app/assets/profiles/*.profile`：App 會自動載入此目錄下所有 `.profile`。
  範本不可放在這裡（範本在 `docs/`）。
- `app/native/`：`libmagicroot.so`（98260）、`magicroot`、`cve99491` 與
  `build_native.sh`；`ko_patch.c` 負責模組修補與符號表解析。
- `src/`：98260 共用原始碼，包括 `kernel_profile.h`（98260 設定檔解析器）、
  `exp.c`、`poc.c`、`trace_ids.h`、`lifecycle.h`、`uid0.c`、`vuln_precheck.h`。
- `poc/99491/`：99491 原始碼；`src/lenovo_profile.h`（99491 設定檔解析器）、
  `src/lenovo_runtime.h`、`src/exp.c`（由 `patch_exp.py` 從外部基準產生，
  本 repo 直接編譯 `src/`）。說明見 `poc/99491/README.md`。
- `src/kernel_profile.h` 與 `poc/99491/src/lenovo_profile.h`、Java、`run.sh`
  是四個設定檔解析器，欄位必須保持一致。
- `tests/test_profiles.py`：設定檔格式／解析器一致性／範本鍵集／`run.sh`
  設定檔區塊模擬測試。
- `tools/version.py`：版本檢查與遞增（`check` / `bump`）。
- `docs/`：設定檔指南與範本（英文＋繁體中文）。
- `CHANGELOG.md`：版本控制中的 release notes（已不再使用未追蹤的
  `.build/release-notes.md`）。
- `build_apk.sh`、`pack_apk.py`：APK 建置與打包。
- `dist/`、`.build/` 為 gitignored 的輸出／本機建置區。

## 設定檔系統（重要規則）

- 格式：每行一個 `key=value`，註解 `#` 只能單獨成行，值延伸到行尾。數值可用
  十進位或 `0x` 十六進位。未知鍵會被忽略。
- 沒有寫死的預設偏移或 release。`CVE_PROFILE` 必須存在、有效，且 `release=`
  與 `uname -r` 完全相同；否則兩種漏洞都拒絕執行。
- 必填鍵：45 個。識別鍵 `id`、`device`、`display_name`、`release`、`syms`、
  `exploits`、`verified_98260`、`verified_99491`；98260 與 99491 所有偏移鍵。
  所有偏移鍵必須存在且非 0，只有 `addr_kdp_enable`、`addr_creds_hash` 可為 0。
- `cred_req`、`cred_alloc`、`cred_cap_eff` 由兩種漏洞共用，在設定檔只列一次。
- 各解析器讀取的鍵：
  - App（Java `parseProfile`）：只讀識別鍵（8 個）。
  - 98260（C）：`release` + 98260 偏移共 15 個必填，另接受別名
    `label`、`verified`；忽略 99491 專用鍵。
  - 99491（C）：`release` + 99491 偏移共 25 個必填（兩個可為 0 的鍵仍須
    存在）。
  - `run.sh`：`release`、`exploits`、`syms`。
- `exploits=` 控制可用漏洞（`98260,99491`）。`verified_*` 控制 App 顯示的
  「已實機驗證／未實機驗證」；未驗證時 App 會先警告。尚未實測前保持 0。
- About 對話框的裝置名稱來自使用中設定檔的 `device=`，驗證狀態來自
  `verified_*`；不要重新寫死裝置名稱或驗證宣稱。
- `run.sh` 失敗代碼：`missing_profile`、`profile_mismatch`、
  `exploit_not_in_profile`、`missing_ko_syms`（另有 `parked_state` 等流程代碼）。
- 新增核心：先看 `docs/PROFILE_GUIDE.zh-TW.md`，複製
  `docs/profile-template.zh-TW.profile` 到 `app/assets/profiles/<id>.profile`，
  填入所有值，符號表放 `app/assets/<syms>`。不要只改範本而忘了讓四個解析器與
  測試同步；若新增／改名任何鍵，必須同時更新四個解析器、兩份範本
  （`docs/profile-template.profile`、`docs/profile-template.zh-TW.profile`）、
  兩份 README 與 `tests/test_profiles.py`。
- `app/assets/boot-info.txt` 已移除（不再被程式讀取），不要加回來。

## 版本與 release notes

- 版本號必須一致的地方（共 5 處 + CHANGELOG）：
  1. `app/AndroidManifest.xml` 的 `android:versionName`（與遞增的 `versionCode`）
  2. `app/src/com/shunyung/rootmylenovo/MainActivity.java` 的 `VERSION`
  3. `build_apk.sh` 的預設 `OUT` 檔名（`dist/RootMyLenovo-TB375FC-v<ver>.apk`）
  4. `README.md`（APK 檔名與 `version <ver>`）
  5. `README.zh-TW.md`（APK 檔名與 `版本 <ver>`）
  6. `CHANGELOG.md` 最新區段標題必須是 `## v<ver>`
- 指令：
  - 檢查：`python tools/version.py check`
  - 遞增版本：`python tools/version.py bump <x.y.z>`（驗證新版本大於舊版本，
    更新上述 5 處、`versionCode` +1，並在 `CHANGELOG.md` 頂端插入
    `## v<x.y.z>` 區段與 `TODO`）。
- 發版前先填好 `CHANGELOG.md` 新區段，再跑 `python tools/version.py check`。
- release notes 以 `CHANGELOG.md` 為準，不要再使用 `.build/release-notes.md`。

## 建置與檢查（Windows Git Bash）

- 需求：JDK 17、Android SDK（build-tools `37.0.0`、platform `android-37.0`）、
  Android NDK `29.0.14206865`、Python 3、`deps/libs/` 的 Shizuku jars。
- 完整建置：`bash build_apk.sh`（預設輸出 `dist/RootMyLenovo-TB375FC-v<ver>.apk`）。
  需要本機簽章金鑰時，腳本會建立 `.build/shunyung.keystore`。
- 只想檢查編譯、不想覆蓋 `dist/` 已發佈的 APK 時，用
  `OUT="$PWD/.build/check/RootMyLenovo-check.apk" bash build_apk.sh`，
  檢查完把 `.build/check/` 等暫存輸出刪掉。
- 設定檔與解析器檢查：`python tests/test_profiles.py`
  （會檢查 tb375fc 必填鍵與數值、四個解析器鍵集一致、兩份範本鍵集、模擬
  `run.sh` 設定檔區塊的各種成功／失敗情境）。
- 版本一致性：`python tools/version.py check`。
- 只改文件時，至少確認指令、路徑與相對連結存在；有改程式碼時才跑對應建置／
  測試。不要為了小改動跑無關的完整檢查。
- 這台工作環境沒有連接裝置或模擬器（`adb devices` 通常為空）。不要聲稱已做
  實機或 UI 驗證；只能報告實際跑過的靜態檢查、建置與測試結果。

## 發版（僅在使用者要求時）

1. `python tools/version.py bump <x.y.z>`，填寫 `CHANGELOG.md`，跑
   `python tools/version.py check` 與 `python tests/test_profiles.py`。
2. `bash build_apk.sh` 產生 `dist/RootMyLenovo-TB375FC-v<ver>.apk` 與對應
   `.sha256`。
3. 用 GitHub CLI 建立新 release（`--target main`），notes 取自
   `CHANGELOG.md` 對應版本區段（先寫成暫存 notes 檔，使用 `--notes-file`，
   不要用 heredoc 直接塞入）：
   `gh release create v<ver> dist/<apk> dist/<apk>.sha256 --title "Root My Lenovo v<ver>" --notes-file <notes檔> --target main`
4. 同版本需要替換資產時用 `gh release upload <tag> ... --clobber` 與
   `gh release edit <tag> --notes-file <notes檔>`。**不要覆蓋舊版本 release。**

## 文件與用語慣例

- 文件雙語：`README.md`（英文）與 `README.zh-TW.md`（繁體中文）要同步更新；
  設定檔指南與範本也各有英文與繁體中文版（`docs/PROFILE_GUIDE.md`／
  `.zh-TW.md`、`docs/profile-template.profile`／`.zh-TW.profile`），本
  skill 檔也有 `SKILL.md`／`SKILL.zh-TW.md` 兩版。
- 驗證狀態用語（App、About、README 一致）：
  - 英文：`verified`、`unverified`、`not in profile`、`kernel not supported`
  - 繁體中文：`已實機驗證`、`未實機驗證`、`此設定檔不支援`、`不支援目前核心`
- 裝置資訊以使用中設定檔為準；不要在各文件重新加入寫死的「已在 Lenovo
  TB375FC 驗證」宣稱，改用設定檔與狀態用語說明。
- 使用者以繁體中文溝通時，回覆用精簡的繁體中文；不要聲稱未實際觀察到的行為。

## 協作紀律

- 只做使用者要求的修改，維持 diff 精簡；不要順手重構無關程式碼。
- 不要修改或刪除與本次任務無關的既有檔案、分支、金鑰或 `.build/` 資料。
- 暫存檔放系統 temp 或 gitignored 的 `.build/`，完成後清理。
- **Git 提交／推送只有在使用者明確要求時才做。** 保持作者為 `Shunyung Wang`，
  不要在 commit、文件或程式碼加入 Freebuff／AI／`Co-Authored-By` 署名。
- 執行指令前後確認退出碼與結果；看到警告（例如 `MainActivity.java` 的 CRLF
  換行）不要忽略，維持檔案原有換行風格。
