# Root My Lenovo

[English](README.md) | [繁體中文](README.zh-TW.md)

適用於支援之 Lenovo 核心的 Android 一鍵 Root APK。每個核心設定檔定義裝置、
目標核心、支援的漏洞，以及 App 與「關於」對話框顯示的各漏洞驗證狀態。

內建設定檔的目標為 Lenovo Tab Plus（TB375FC）目標 `boot.img` 核心，提供兩種
漏洞：

- **CVE-2026-98260** — Linux kernel POSIX CPU timer use-after-free（v1.x
  流程）。
- **CVE-2026-99491** — Wacom HID use-after-free（2.0.0 新增）。

兩種漏洞都沿用 Lenovo 的 Root 取得方式：從已安裝的 KernelSU 系列管理器
APK 取出 `ksud` 與核心模組，為本次開機修補模組，以
`finit_module(..., "allow_shell=1")` 載入，取得 root、安裝 `ksud`
使用者空間、還原 SELinux Enforcing，再開啟管理器。

## 支援核心

- Release：`6.1.172-android14-11-g1c369adfa332-ab16037590`
- 來源：目標 `boot.img`（SHA-256
  `368ce817cc24fe3cc5f3a4f3dd1c2daa65b43eef20a7516cbdbb785f85ce5e4a`）
- 核心剖面由 `boot.img` 推導：還原 kallsyms、反組譯呼叫點、確認結構偏移。

由 `boot.img` 取得的偏移（CVE-2026-98260）：

| 項目 | 值 |
|---|---|
| `timer_site`（`do_timer_create` bl `kmem_cache_alloc` 回傳位址） | `0xffffffc008192f80` |
| `task_site`（`dup_task_struct` bl `kmem_cache_alloc_node` 回傳位址） | `0xffffffc0080aba1c` |
| `cred_low21`（`prepare_creds` bl `kmem_cache_alloc` 回傳位址 & 0x1fffff） | `0x0e4b4c` |
| `selinux_state` | `0xffffffc00a27c848` |
| `root_user` | `0xffffffc00a0505c0` |
| `init_user_ns` | `0xffffffc00a050330` |
| `init_groups` | `0xffffffc00a0518e0` |
| `init_ucounts` | `0xffffffc00a051e48` |
| `struct cred` 大小 / uid 偏移 / cap_effective 偏移 | `0xb0` / `+4` / `+0x38` |
| `struct k_itimer` 大小 / rb node 偏移 / 每個 order-1 slab 物件數 | `0x108` / `+0x78` / 31 |

由 `boot.img` 取得的常數（CVE-2026-99491 移植）：

| 項目 | 值 |
|---|---|
| `input_allocate_device` kmalloc 呼叫點回傳位址（slide 洩漏） | `0xffffffc008a88600` |
| `input_dev` kmalloc 請求 / 配置大小 | `1608` / `2048` |
| `prepare_creds` kmem_cache_alloc 呼叫點回傳位址 | `0xffffffc0080e4b4c` |
| `struct cred` 請求 / 配置大小 | `176` / `192` |
| `struct signal_struct` 大小（kcmp 凍結目標） | `704` |
| `input_dev` evbit / swbit / swstate / num / max / vals 偏移 | `0x28` / `0xc8` / `0x1d0` / `0x5f0` / `0x5f4` / `0x5f8` |
| `struct cred` uid / euid / fsuid 偏移 | `0x4` / `0x14` / `0x1c` |
| `struct cred` cap_inh / prm / eff / bset / amb 偏移 | `0x28` / `0x30` / `0x38` / `0x40` / `0x48` |
| `sysctl_perf_event_paranoid`（控制寫入） | `0xffffffc00a02b3bc` |
| `selinux_state` | `0xffffffc00a27c848` |
| `kptr_restrict` | `0xffffffc00a03ce78` |

## 核心設定檔

核心支援是資料驅動的：每個支援的核心對應 `app/assets/profiles/<id>.profile`
一個 `key=value` 設定檔，加上其 `ko-syms-<release>.txt` 符號表。App 啟動時
列出所有設定檔，選擇 `release` 與 `uname -r` 相符的一筆；沒有相符設定檔時
會鎖定「一鍵 Root」按鈕。`run.sh` 會驗證設定檔的 release 與 `exploits`
清單、匯出 `CVE_PROFILE`，並從 `syms=` 讀取符號表檔名；98260 程式庫與
99491 漏洞程式都從 `CVE_PROFILE` 載入偏移。日後支援其他 TB375FC 韌體或
裝置，只需新增設定檔與符號表。

程式內已沒有寫死的預設偏移或 release。若 `CVE_PROFILE` 未設定、無效，或
release 與 `uname -r` 不符，兩種漏洞都會拒絕執行（98260 的 precheck 會
失敗，99491 則在碰核心之前先比對設定檔 release）。不經 App 直接執行程式時
必須設定 `CVE_PROFILE`，或透過 `run.sh` 匯出。

設定檔欄位：

- 識別：`id`、`device`、`display_name`、`release`、`syms`、
  `exploits`（例如 `98260,99491`）、`verified_98260`、`verified_99491`
- CVE-2026-98260 偏移：`timer_site`、`timer_low21`、`task_site`、
  `task_low21`、`cred_low21`、`selinux_state`、`root_user`、`init_user_ns`、
  `init_groups`、`init_ucounts`、`timer_alloc`、`cred_req`、`cred_alloc`、
  `cred_cap_eff`
- CVE-2026-99491 偏移：`site_slide_input`、`site_cred`、`site_paranoid`、
  `addr_selinux_state`、`addr_kptr_restrict`、`addr_kdp_enable`、
  `addr_creds_hash`、`input_dev_req`、`input_dev_alloc`、`cred_req`、
  `cred_alloc`、`signal_struct_size`、`dev_evbit`、`dev_swbit`、`dev_swstate`、
  `dev_num`、`dev_max`、`dev_vals`、`cred_uid`、`cred_euid`、`cred_fsuid`、
  `cred_cap_inh`、`cred_cap_prm`、`cred_cap_eff`、`cred_cap_bset`、`cred_cap_amb`

上述偏移欄位皆為必填（非 0），但 `addr_kdp_enable` 與 `addr_creds_hash`
可為 0。99491 的 capability 偏移讀自 `cred_cap_inh`、`cred_cap_prm`、
`cred_cap_eff`、`cred_cap_bset`、`cred_cap_amb`；98260 程式庫讀取
`cred_cap_eff`。未知欄位會被忽略。模組與 `ksud` 仍從已安裝的 SU 管理器
APK 抽取，不需要在設定檔寫名稱。

App 會從使用中的設定檔讀取裝置名稱與驗證旗標。「關於」對話框顯示的
`裝置` 來自 `device=`，並顯示目標核心與 App 其他位置一致使用的各漏洞狀態：
「已實機驗證」（`verified_98260=1` 或 `verified_99491=1`）、「未實機驗證」
（`verified_*=0`）、「此設定檔不支援」或「不支援目前核心」。內建設定檔設定
`device=Lenovo Tab Plus (TB375FC)`，並將兩種漏洞標記為已實機驗證
（`verified_98260=1`、`verified_99491=1`）。

從新的 `boot.img` 取得偏移與符號表的完整步驟見設定檔指南（[English](docs/PROFILE_GUIDE.md) |
[繁體中文](docs/PROFILE_GUIDE.zh-TW.md)），含註解的範例設定檔見範本（[English](docs/profile-template.profile) |
[繁體中文](docs/profile-template.zh-TW.profile)）。

## APK

請從 **Releases** 頁面下載：
[RootMyLenovo-TB375FC-v2.2.0.apk](https://github.com/shunyungwang/Root-My-Lenovo-TB375FC/releases/latest)

- 套件：`com.shunyung.rootmylenovo.tb375fc`
- 應用程式名稱：`Root My Lenovo`（版本 2.2.0）
- 介面語言：預設英文，右上角可切換繁體中文
- 介面：深色版面，含狀態卡（Root 狀態、Shizuku 狀態）、漏洞選單、SU
  管理器選單、主要按鈕、清理／匯出日誌與即時日誌面板
- Root 成功後自動開啟所選的 SU 管理器

「關於」對話框顯示的裝置與驗證狀態來自使用中的設定檔（見「核心設定檔」）。

## SU 管理器支援

App 內建管理器選單，可自動偵測或手動選擇（兩種漏洞使用相同的管理器）：

- KernelSU（`me.weishu.kernelsu`、`.pr`）
- KernelSU Next（`com.rifsxd.ksunext`、`.pr`）
- FinaSU（`me.yuki.fina`、`.pr`；相容 `libsud.so`）
- BakaSU / ReSukiSU（`com.resukisu.resukisu`、`.pr`、`org.bakasu.bakasu`）
- SukiSU Ultra（`com.sukisu.ultra`、`.pr`；隨機命名 ksud 程式庫）
- YukiSU（`org.rouyashiki.yukisu`、`com.anatdx.yukisu`；內嵌 XZ 模組包）
- SukiSU Nova（`com.sukisu.nova`、`.pr`；隨機命名 ksud 程式庫）

流程：從已安裝的管理器 APK 取出 `ksud`（`libksud.so`、`libsud.so`，或
SukiSU 隨機命名的最大 `lib*.so`），以 `ksud debug extract-binary` 取出
`android14-6.1` KMI 模組（YukiSU v1.9+ 改為解開內嵌 XZ 模組包），用
`boot.img` 符號表（`ko-syms-6.1.172-...txt`）修補模組，以
`finit_module(..., "allow_shell=1")` 載入，安裝 `ksud` 使用者空間、還原
SELinux Enforcing，再開啟所選管理器。

漏洞選單決定載入模組前取得權限的方式：

- `CVE-2026-98260`：POSIX CPU timer UAF 流程（v1.x）。
- `CVE-2026-99491`：Wacom HID UAF 流程。從 `input_allocate_device` 的
  kmalloc trace 洩漏 KASLR slide，以 `kcmp` 凍結正在 `execve` 的 victim，
  用偽造的 `input_dev` 報告覆寫 victim 的 `struct cred` 能力欄位，接著由
  cap 檢查子程序載入已修補的模組。

## 使用方式

1. 安裝並啟動 Shizuku（ADB 或無線偵錯授權）。
2. 安裝任一支援的 SU 管理器 APK。
3. 安裝 `RootMyLenovo-TB375FC-v2.2.0.apk`。
4. 開啟 Root My Lenovo，選擇漏洞與管理器（或維持「自動偵測」），按
   「一鍵 Root」。
5. 授權 Shizuku 後，流程會自動部署資產、提權、載入模組並開啟管理器。

## 從原始碼建置

在 Windows Git Bash 執行：

```bash
bash build_apk.sh
```

輸出：`dist/RootMyLenovo-TB375FC-v2.2.0.apk`

版本號由 `tools/version.py` 保持一致：

```bash
python tools/version.py check
python tools/version.py bump <x.y.z>
```

`check` 會檢查 `app/AndroidManifest.xml`、`MainActivity.java`、
`build_apk.sh`、兩份 README 與 `CHANGELOG.md`。`bump` 會更新五處版本
位置、遞增 `versionCode`，並在 `CHANGELOG.md` 加入新版本的區段。

需求：

- JDK 17
- Android SDK（build-tools 37.0.0、platform `android-37.0`）
- Android NDK 29.0.14206865
- Python 3
- `deps/libs/` 內的 Shizuku API jars（已隨專案提供）

若 SDK／NDK 不在預設位置，請設定 `SDK` 或 `ANDROID_NDK_HOME`。建置腳本
會在 `.build/shunyung.keystore` 不存在時自動產生本機簽章金鑰。
`app/native/build_native.sh` 會從 `poc/99491/src/` 建置靜態 PIE 的
`cve99491`，並建置 `libmagicroot.so` 與 `magicroot`。

## 注意事項

- 只支援 `uname -r` 等於
  `6.1.172-android14-11-g1c369adfa332-ab16037590` 的核心；其他核心會被
  App 與漏洞程式拒絕。
- 請保留原廠 `boot.img` 並自行評估風險後再使用。
- 部分核心設定（例如 16 KiB 頁面大小、`k_itimer` slab 佈局不同）會讓
  工具安全中止，不會強制執行。
- Root 流程在凍結／寫入階段後發生致命失敗時，App 會寫入本次開機的
  `PARKED` 標記（兩種漏洞皆同），同一開機內拒絕再次執行並彈出重新開機
  提示。請重新開機後再試。
- 僅供在自己的裝置或已獲授權的裝置上測試。

## 致謝與授權

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  原始 CVE-2026-98260 提權流程、App 骨架與建置結構（MIT）。
- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) —
  CVE-2026-99491 PoC/EXP 與 Linux 5.15 參考流程（GPL-2.0，見
  `licenses/CVE-2026-99491-GPL-2.0.txt`）。本倉庫 `poc/99491/` 原始碼以
  GPL-2.0 散布。
- [jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26)（CVE-2026-99491
  PoC/EXP、kcmp hold 與 endgame 設計）— MIT。
- [kpgc10kai/Shark-en](https://github.com/kpgc10kai/Shark-en) payload 符號表與
  上游符號表 — 用於建立 `ko-syms` 符號名稱集合。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（RikkaApps）— shell 執行 API。
- [KernelSU](https://github.com/tiann/KernelSU)、
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next)、
  [FinaSU](https://github.com/LyraVoid/FinaSU)、
  [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU)、
  [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra)、
  [YukiSU](https://github.com/Rouyashiki/YukiSU)、
  [SukiSU Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) — SU 管理器、
  `ksud` 與核心模組。

詳見 `THIRD_PARTY_NOTICES.md`。
