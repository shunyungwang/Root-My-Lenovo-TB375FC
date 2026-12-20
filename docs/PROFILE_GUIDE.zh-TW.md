# 撰寫核心設定檔

[English](PROFILE_GUIDE.md) | [繁體中文](PROFILE_GUIDE.zh-TW.md)

Root My Lenovo 不會把核心位址寫死在執行檔裡。每個支援的核心由一組設定檔描述：
`app/assets/profiles/<id>.profile` 內的一個 `key=value` 設定檔，加上
`app/assets/` 內的一份符號表。本指南說明如何從原廠 `boot.img` 建立這兩者。含
註解的範本見 [`profile-template.zh-TW.profile`](profile-template.zh-TW.profile)
（[English](profile-template.profile)）。

## 開始之前

- 僅使用你擁有或已獲授權測試的裝置。偏移錯誤可能造成核心 panic；請保留原廠
  `boot.img` 複本，並確認你能還原裝置。
- 使用與目前執行核心完全相符的 `boot.img`（`uname -r`）。只有當 `release=`
  與 `uname -r` 逐位元組相同時，設定檔才會被接受。
- 你需要 Python 3、`adb` 與 AArch64 反組譯工具。Android NDK 在
  `$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/<host>/bin/` 下提供
  `llvm-objdump` 與 `llvm-nm`。
- 以下步驟對應本倉庫的兩種漏洞（CVE-2026-98260 與 CVE-2026-99491）。若新核心
  在其他漏洞假設上不同（例如 `k_itimer` 佈局或配置器大小），還需要修改程式碼；
  只靠設定檔並不足夠。

## 1. 記錄核心 release 字串

在裝置上執行：

```bash
adb shell uname -r
```

把輸出的完整字串用於 `release=`，以及符號表表頭的 `# kernel_release:`。

## 2. 解開 boot.img 並重建符號

1. 使用符合映像格式的工具解開 boot 映像（例如 `magiskboot unpack boot.img`）。
   TB375FC 的 `boot.img` 在 offset `0x1000` 存放原始 ARM64 核心本體；其他映像
   可能使用 `Image.gz` 或其他格式。
2. 核心映像經過 strip，但仍包含 kallsyms 與 ksymtab。使用 kallsyms 重建工具
   （例如 `vmlinux-to-elf`）或自行撰寫解析器還原符號清單。映像中的位址是連結
   時期 VA（TB375FC 以 `0xffffffc0...` 開頭）；KASLR 會在執行時加上位移。
   設定檔儲存的是連結時期 VA，不是在已開機裝置上從 `/proc/kallsyms` 讀到的
   執行位址。
3. 用 `llvm-objdump -d` 反組譯重建後的映像，找出下列函式。
4. 以完全相同的文字格式建立 `app/assets/<syms 指定的檔名>`：

```text
# format: 1
# kernel_release: <uname -r>
# symbol_count: <符號行數>
<符號名稱> 0x<連結時期位址>
...
```

`ko_patch` 會檢查這三個表頭欄位；若 `format` 不是 `1`、`kernel_release` 不等於
`uname -r`，或 `symbol_count` 與解析到的符號行數不符，就拒絕修補模組。模組的
未定義符號會以此表解析為「連結位址 + KASLR 位移」。若修補日誌印出
`MISSING_SYM=<名稱>`，請從重建的 kallsyms 補上該符號並更新 `symbol_count`。
符號表盡量保持完整，才能修補不同版本管理器 APK 取出的模組。

## 3. 尋找呼叫點與資料符號

C 漏洞程式依呼叫點比對 kmalloc／kmem_cache_alloc 的 trace 記錄。呼叫點是呼叫
配置器的 `bl` 指令之後下一條指令的連結時期 VA（呼叫的返回位址），不是呼叫端
函式的開頭。`low21` 是該位址與 `0x1fffff` 做遮罩的結果。

| 設定檔鍵 | 取得方式 |
|---|---|
| `timer_site` | 在 `do_timer_create` 找 `bl kmem_cache_alloc`，取其下一條指令的連結時期 VA。 |
| `timer_low21` | `timer_site & 0x1fffff`。 |
| `task_site` | 在 `dup_task_struct` 找 `bl kmem_cache_alloc_node`，取其下一條指令的連結時期 VA。 |
| `task_low21` | `task_site & 0x1fffff`。 |
| `cred_low21` | 在 `prepare_creds` 找 `bl kmem_cache_alloc`，取下一條指令 VA 的低 21 位元。 |
| `site_cred` | 同一個 `prepare_creds` 呼叫點返回位址（完整 VA）。 |
| `site_slide_input` | 在 `input_allocate_device` 找配置 `struct input_dev` 的 kmalloc／kmem_cache_alloc 呼叫，取其下一條指令 VA。 |
| `selinux_state`、`addr_selinux_state` | `selinux_state` 符號位址（兩個鍵填相同 VA）。 |
| `root_user`、`init_user_ns`、`init_groups`、`init_ucounts` | 同名符號位址。 |
| `site_paranoid` | `sysctl_perf_event_paranoid` 的位址。 |
| `addr_kptr_restrict` | `kptr_restrict` 的位址。 |
| `addr_kdp_enable` | 選用的廠商保護符號；不存在時填 `0`。目前程式會解析此鍵，但預設流程沒有使用。 |
| `addr_creds_hash` | 選用的廠商 defex／creds hash 基底位址；不存在時填 `0`。僅在非 0 時使用。 |

TB375FC 核心的符號表包含下列基準符號：

| 符號 | 連結時期 VA |
|---|---|
| `do_timer_create` | `0xffffffc008192ed8` |
| `dup_task_struct` | `0xffffffc0080ab9c8` |
| `prepare_creds` | `0xffffffc0080e4b28` |
| `input_allocate_device` | `0xffffffc008a885dc` |
| `selinux_state` | `0xffffffc00a27c848` |
| `root_user` | `0xffffffc00a0505c0` |
| `init_user_ns` | `0xffffffc00a050330` |
| `init_groups` | `0xffffffc00a0518e0` |
| `init_ucounts` | `0xffffffc00a051e48` |
| `sysctl_perf_event_paranoid` | `0xffffffc00a02b3bc` |
| `kptr_restrict` | `0xffffffc00a03ce78` |

在目標裝置上交叉確認：trace 的配置大小欄位（`req` 與 `alloc`）必須符合下方
設定檔中的大小，且記錄到的呼叫點必須等於設定檔 VA 加上同一個 KASLR 位移。

## 4. 取得結構大小與欄位偏移

漏洞程式也需要結構大小與欄位偏移。請從與映像相符的建置取得，例如：

- 相符的核心原始碼、標頭檔與設定；
- 映像內嵌的 BTF（若有），可用 `bpftool btf dump` 或 `pahole` 讀取；
- 反組譯初始化或使用這些欄位的函式；
- 目標裝置上 kmalloc／kmem_cache_alloc trace 記錄的 `bytes_req` 與
  `bytes_alloc`。

設定檔中的大小是配置器 trace 記錄實際帶的值，不一定等於原始 `sizeof`：slab
配置器會向上取整。TB375FC 的 `struct cred` 是 176 位元組，slab 配置為 192
位元組；`struct input_dev` 是 1608，配置為 2048。請以目標核心的 trace 確認
這兩個數字。

| 設定檔鍵 | 意義 |
|---|---|
| `timer_alloc` | `sizeof(struct k_itimer)`；計時器記錄的請求與配置大小（TB375FC：`0x108`）。 |
| `input_dev_req`、`input_dev_alloc` | `input_allocate_device` 配置 `input_dev` 的請求大小與 kmalloc 配置大小（TB375FC：`1608` / `2048`）。 |
| `cred_req`、`cred_alloc` | `prepare_creds` 配置 `struct cred` 的請求大小與 slab 配置大小（TB375FC：`176` / `192`）。 |
| `signal_struct_size` | `sizeof(struct signal_struct)`；用於比對 `copy_signal` 的配置，以挑選 kcmp victim（TB375FC：`704`）。 |
| `cred_cap_inh`、`cred_cap_prm`、`cred_cap_eff`、`cred_cap_bset`、`cred_cap_amb` | `struct cred` 中各 capability set 的偏移（TB375FC：`0x28` / `0x30` / `0x38` / `0x40` / `0x48`）。98260 程式庫讀取 `cred_cap_eff`；99491 讀取全部五個。 |
| `cred_uid`、`cred_euid`、`cred_fsuid` | `struct cred` 中 `uid`、`euid`、`fsuid` 的偏移（TB375FC：`0x4` / `0x14` / `0x1c`）。 |
| `dev_evbit`、`dev_swbit`、`dev_swstate` | 偽造 input report 使用的 `input_dev` 欄位 `evbit`、`swbit`、`swstate` 偏移（TB375FC：`0x28` / `0xc8` / `0x1d0`）。 |
| `dev_num`、`dev_max`、`dev_vals` | 偽造 input report 使用的 `input_dev` 欄位 `num`、`max`、`vals` 偏移（TB375FC：`0x5f0` / `0x5f4` / `0x5f8`）。 |

部分佈局細節仍寫在 C 程式碼中，例如 `k_itimer` 的 rb 節點偏移（`+0x78`）與
slab order、`poc/99491/src/exp.c` 中 `ROOTW` 模式固定清零的欄位清單，以及
99491 路徑寫入的 capability 值。若新核心的結構佈局不同，請一併檢查這些地方。

## 5. 建立設定檔

1. 將 [`profile-template.zh-TW.profile`](profile-template.zh-TW.profile) 複製為
   `app/assets/profiles/<id>.profile`，並取代所有 `CHANGE_ME` 值。註解必須
   單獨成行；值會延伸到行尾。
2. 把符號表放進 `app/assets/`，並讓 `syms=` 等於其檔名。若 `syms=` 留空，
   `run.sh` 會尋找 `ko-syms-<release>.txt`。
3. 將 `exploits=` 設為此核心支援的漏洞（`98260`、`99491` 或
   `98260,99491`）。在裝置上測試通過之前，
   `verified_98260=0` 與 `verified_99491=0` 請保持為 0。
4. 檢查欄位規則：
   - 識別欄位：`id`（同時在 `display_name` 為空時作為標籤）、`device`、
     `display_name`、`release`、`syms`、`exploits`、`verified_98260`、
     `verified_99491`；
   - 所有偏移欄位皆為必填且不得為 0，但 `addr_kdp_enable` 與
     `addr_creds_hash` 例外：兩者必須存在，可為 `0`；
   - `release=` 必須與 `uname -r` 完全相同；
   - 數值可為十進位或 `0x` 十六進位無號 64 位元整數（大小與偏移的解析方式
     相同）；
   - `device=` 會顯示在「關於」對話框，`verified_*` 控制 App 顯示的各漏洞
     狀態。
5. `run.sh` 會在執行原生程式碼前拒絕錯誤的設定檔，失敗代碼為
   `FAIL=missing_profile`、`FAIL=profile_mismatch`、
   `FAIL=exploit_not_in_profile` 或 `FAIL=missing_ko_syms`。
6. 若在任何解析器新增或改名鍵，請同步更新全部四個解析器（App Java、98260 C、
   99491 C 與 `run.sh`）、範本、兩份 README 與 `tests/test_profiles.py`，然後
   執行：

```bash
python tests/test_profiles.py
python tools/version.py check
```

`tests/test_profiles.py` 會驗證內建的 TB375FC 設定檔、解析器鍵集、範本的鍵
清單與 `run.sh` 設定檔區塊。

## 6. 在裝置上測試

1. 建置並安裝 APK（`bash build_apk.sh`）。確認設定檔與其符號表已打包進 APK。
2. 開啟 App。狀態卡必須顯示「核心相符」，且「關於」對話框必須顯示來自
   `device=` 的裝置、目標核心，以及該漏洞的「未實機驗證」。若顯示設定檔
   錯誤或「核心不支援」，表示 `release=` 與 `uname -r` 不符、必填鍵缺漏或
   為 0，或設定檔語法有誤。
3. 只執行你正在測試的漏洞。若在 hold／write 階段之後失敗，App 會寫入
   `PARKED` 並拒絕同一開機內再次執行；請重新開機後再試。
4. 裝置上的 root 流程成功後，把對應的 `verified_98260=1` 或
   `verified_99491=1` 設為 1，並確認 App 顯示「已實機驗證」。發佈新設定檔
   時，請更新 `CHANGELOG.md` 與 README 的表格。
