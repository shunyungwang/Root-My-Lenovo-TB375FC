# TimerRoot

[English](README.md) | [繁體中文](README.zh-TW.md)

適用於目標 `boot.img` 核心的 Android 一鍵 Root APK。透過 CVE-2026-98260
（Linux kernel POSIX CPU timer use-after-free），從已安裝的 KernelSU 系列
管理器 APK 取出核心模組並載入，完成後自動開啟管理器。

## 支援核心

- Release：`6.1.172-android14-11-g1c369adfa332-ab16037590`
- 來源：目標 `boot.img`（SHA-256
  `368ce817cc24fe3cc5f3a4f3dd1c2daa65b43eef20a7516cbdbb785f85ce5e4a`）
- 核心剖面由 `boot.img` 推導：還原 kallsyms、反組譯呼叫點、確認結構偏移。

由 `boot.img` 取得的偏移：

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

## APK

請從 **Releases** 頁面下載：`TimerRoot-TB375FC-v1.1.apk`

- 套件：`com.shunyung.cve98260`
- 應用程式名稱：`TimerRoot`（版本 1.1）
- 介面語言：預設繁體中文，右上角可切換英文
- 介面：淺色紙張風格，含狀態卡、Root 狀態、SU 管理器選單、主要按鈕與即時日誌
- Root 成功後自動開啟所選的 SU 管理器

## SU 管理器支援

App 內建管理器選單，可自動偵測或手動選擇：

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

## 使用方式

1. 安裝並啟動 Shizuku（ADB 或無線偵錯授權）。
2. 安裝任一支援的 SU 管理器 APK。
3. 安裝 `TimerRoot-TB375FC-v1.1.apk`。
4. 開啟 TimerRoot，選擇管理器（或維持「自動偵測」），按「一鍵 Root」。
5. 授權 Shizuku 後，流程會自動部署資產、提權、載入模組並開啟管理器。

## 從原始碼建置

在 Windows Git Bash 執行：

```bash
bash build_apk.sh
```

輸出：`dist/TimerRoot-TB375FC-v1.1.apk`

需求：

- JDK 17
- Android SDK（build-tools 37.0.0、platform `android-37.0`）
- Android NDK 29.0.14206865
- Python 3
- `deps/libs/` 內的 Shizuku API jars（已隨專案提供）

若 SDK／NDK 不在預設位置，請設定 `SDK` 或 `ANDROID_NDK_HOME`。建置腳本
會在 `.build/shunyung.keystore` 不存在時自動產生本機簽章金鑰。

## 注意事項

- 只支援 `uname -r` 等於
  `6.1.172-android14-11-g1c369adfa332-ab16037590` 的核心；其他核心會被
  App 與 `run.sh` 拒絕。
- 請保留原廠 `boot.img` 並自行評估風險後再使用。
- 部分核心設定（例如 16 KiB 頁面大小、`k_itimer` slab 佈局不同）會讓
  工具安全中止，不會強制執行。
- 僅供在自己的裝置或已獲授權的裝置上測試。

## 致謝

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  原始 CVE-2026-98260 提權流程、App 骨架與建置結構（MIT）。
- `kpgc10kai/Shark-en` payload 符號表與上游符號表 — 用於建立 `ko-syms`
  符號名稱集合。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（RikkaApps）— shell 執行 API。
- [KernelSU](https://github.com/tiann/KernelSU)、
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next)、
  [FinaSU](https://github.com/LyraVoid/FinaSU)、
  [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU)、
  [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra)、
  [YukiSU](https://github.com/Rouyashiki/YukiSU)、
  [SukiSU Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) — SU 管理器、
  `ksud` 與核心模組。
