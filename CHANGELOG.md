# Changelog

Release notes for Root My Lenovo (formerly TimerRoot). Version headings match
`android:versionName` in `app/AndroidManifest.xml`; run
`python tools/version.py check` to verify all version references.

## v2.2.0

### Changes since v2.1.1
- The About dialog now shows the device name from the active profile's
  `device=` field and the per-exploit status from `verified_98260` /
  `verified_99491`. Removed the hardcoded TB375FC device and verification
  lines; Traditional Chinese status wording is now `已實機驗證` /
  `未實機驗證`.
- Removed the unused `app/assets/boot-info.txt` and its deployment entry;
  profiles are the single source of kernel and device data.
- Added `tests/test_profiles.py`: checks the bundled profile's required
  keys and values, key and required-field consistency across the App
  (Java), 98260 C, 99491 C and `run.sh` parsers, both profile templates,
  and simulated `run.sh` profile block scenarios.
- Added `tools/version.py` (`check` / `bump`) and moved release notes into
  version-controlled `CHANGELOG.md` (the untracked `.build/release-notes.md`
  is no longer used).
- Added bilingual kernel profile authoring guide and commented templates in
  `docs/` (`PROFILE_GUIDE.md`, `PROFILE_GUIDE.zh-TW.md`,
  `profile-template.profile`, `profile-template.zh-TW.profile`).
- Added AI handoff instructions in `SKILL.md` and `SKILL.zh-TW.md`.
- README and exploit docs now describe device and verification state from
  the active profile instead of hardcoded claims.

### Verified
- Build and automated tests only: no device or emulator was attached, so
  the About dialog UI change and the root flows were not device-tested in
  this release. v2.0.0 root flows were verified on kernel
  `6.1.172-android14-11-g1c369adfa332-ab16037590`.

### Notes
- English by default, Traditional Chinese toggle in the top-right corner.
- Supports KernelSU, KernelSU Next, FinaSU, BakaSU / ReSukiSU, SukiSU Ultra,
  YukiSU and SukiSU Nova managers.
- Use only on devices you own or are authorized to test.

## v2.1.1

### Changes since v2.1.0
- **No compiled-in kernel defaults**: the built-in TB375FC offsets and
  release name are removed from both the CVE-2026-98260 library
  (`src/kernel_profile.h`) and the CVE-2026-99491 exploit
  (`poc/99491/src/lenovo_constants.h` deleted). `CVE_PROFILE` is required;
  a missing, invalid or mismatched profile makes both exploits refuse to
  run.
- CVE-2026-99491 checks the profile release against `uname -r` in `main()`
  before entering `exploit_main()`, so a bad profile fails cleanly with
  `ROOT FAIL` before touching the kernel.
- All duplicate offset constants now come from the profile: 99491 `foff[]`
  uses `cred_cap_inh/prm/eff/bset/amb`, 98260 `CRED_CAP_EFFECTIVE` uses
  `cred_cap_eff`, and 98260 `CRED_REQ`/`CRED_ALLOC` use `cred_req`/
  `cred_alloc` (also applied to the standalone `uid0.c`, `TIMER_ALLOC` uses
  `timer_alloc`).
- Required-key validation tightened for both parsers (`task_*`, `root_user`,
  `init_*`, `timer_alloc`, `cred_req`, `cred_alloc`, `cred_cap_*`,
  `dev_swstate`, `dev_num`, etc.). `tb375fc-6.1.172.profile` already
  contains all required keys.
- CVE-2026-98260 `poc.c` gained the same no-profile abort guard as the other
  binaries; profile header comments now match the keys actually parsed.
- `patch_exp.py` updated so it still regenerates `exp.c` identically.

### Verified
- Build only: the profile-driven root flows have not been device-tested;
  v2.0.0 flows were verified on kernel
  `6.1.172-android14-11-g1c369adfa332-ab16037590`.

### Notes
- English by default, Traditional Chinese toggle in the top-right corner.
- Supports KernelSU, KernelSU Next, FinaSU, BakaSU / ReSukiSU, SukiSU Ultra,
  YukiSU and SukiSU Nova managers.
- Use only on devices you own or are authorized to test.

## v2.1.0

### New
- **Kernel profile system**: each supported kernel is one key=value file in
  `app/assets/profiles/<id>.profile` plus its `ko-syms-<release>.txt` table
  (device/kernel offsets, symbol table name, supported and verified exploits).
  Adding another kernel only needs a new profile file and symbol table.
- **Root button lock**: when no profile matches `uname -r` (or the selected
  exploit is not in the profile), the One-Tap Root button is disabled and the
  status card lists the supported kernels.
- Unverified profiles show a warning dialog before running.
- `run.sh` resolves and exports `CVE_PROFILE` before the module-live check, so
  every path uses the same profile; new failure codes `missing_profile`,
  `profile_mismatch`, `exploit_not_in_profile`, `missing_ko_syms`.
- CVE-2026-98260 library and CVE-2026-99491 exploit load all offsets from
  `CVE_PROFILE` (exact release match, fail closed). Compiled-in TB375FC
  default offsets and release are removed: without a valid profile both
  exploits refuse to run. Capability offsets (99491 `foff`, 98260
  `CRED_CAP_EFFECTIVE`) come from the profile fields.

### Verified
- Build only: profile-driven root flows were not device-tested in this
  release; v2.0.0 flows were verified on kernel
  `6.1.172-android14-11-g1c369adfa332-ab16037590`.

### Notes
- Traditional Chinese by default, English toggle in the top-right corner.
- Supports KernelSU, KernelSU Next, FinaSU, BakaSU / ReSukiSU, SukiSU Ultra,
  YukiSU and SukiSU Nova managers.
- Use only on devices you own or are authorized to test.

## v2.0.0

App renamed from TimerRoot to **Root My Lenovo** (package `com.shunyung.rootmylenovo.tb375fc`).

### New
- **CVE-2026-99491** (Wacom HID use-after-free) added as an exploit option.
  Ported from 1Root-S26 / woshigenm's CVE-2026-99491 to the Lenovo 6.1.172
  kernel constants, using the Lenovo root chain (SU manager extraction,
  module patch, `finit_module allow_shell=1`, `GRANT_ROOT`, `root_stage.sh`).
- **New dark UI** (based on Root My Galaxy): status card with kernel, Root and
  Shizuku state; exploit selector; SU manager selector; One-Tap Root, Clean Up,
  Export Log; live log panel; Traditional Chinese / English toggle.
- CVE-2026-98260 (POSIX CPU timer UAF) flow from v1.x is kept.

### Verified
- Both CVE-2026-98260 and CVE-2026-99491 root flows verified on a
  Lenovo TB375FC with kernel `6.1.172-android14-11-g1c369adfa332-ab16037590`.

### Notes
- Traditional Chinese by default, English toggle in the top-right corner.
- Supports KernelSU, KernelSU Next, FinaSU, BakaSU / ReSukiSU, SukiSU Ultra,
  YukiSU and SukiSU Nova managers.
- Use only on devices you own or are authorized to test.

## v1.1

TimerRoot v1.1

- Paper-style UI
- Live root status check

SHA-256: df2e51bd062732b54573f82469f1cca4d81328699d7009ab3b941ca0dea72a7a

## v1.0

TimerRoot v1.0

- One-tap root for kernel 6.1.172-android14-11-g1c369adfa332-ab16037590 (CVE-2026-98260)
- Traditional Chinese UI with English toggle
- Support for KernelSU, KernelSU Next, FinaSU, BakaSU/ReSukiSU, SukiSU Ultra, YukiSU, and SukiSU Nova
- Opens the selected SU manager automatically after root succeeds

SHA-256: 76b5158230a4136751d2de8b6fedeb28aacd79380bceb0fadc4d1b1dfb18d7ea
