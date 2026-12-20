# SKILL — Root My Lenovo (TB375FC)

[English](SKILL.md) | [繁體中文](SKILL.zh-TW.md)

Instructions for an AI agent that takes over this repo. Read this file and
`README.md` / `README.zh-TW.md` first. Read `docs/PROFILE_GUIDE.md` before
changing anything related to kernel profiles.

## Project overview

- App: `Root My Lenovo` (`com.shunyung.rootmylenovo.tb375fc`), a one-tap root
  APK for Android.
- Author: `Shunyung Wang`; repository: `shunyungwang/Root-My-Lenovo-TB375FC`,
  main branch `main`.
- Two exploits:
  - CVE-2026-98260: POSIX CPU timer UAF (the app uses
    `app/native/cve98260.c` plus code in `src/`).
  - CVE-2026-99491: Wacom HID UAF (`poc/99491/src/`, built as `cve99491`).
- Shared root chain: extract `ksud` and `kernelsu.ko` from an installed
  KernelSU-family manager APK, patch the module with
  `ko-syms-<release>.txt`, load it with `finit_module(...,
  "allow_shell=1")`, install `ksud`, restore SELinux, and open the manager.
- The only bundled profile is
  `app/assets/profiles/tb375fc-6.1.172.profile` (kernel release
  `6.1.172-android14-11-g1c369adfa332-ab16037590`).

## Key paths

- `app/src/com/shunyung/rootmylenovo/MainActivity.java`: most UI and flows
  live here (maintained directly, no generator). `JobService.java` and
  `JobState.java`: foreground job state.
- `app/assets/run.sh`: entry script deployed to the device. Profile parsing
  and `CVE_PROFILE` export happen near the top, before the "module already
  loaded" check. Do not move this block without a reason.
- `app/assets/profiles/*.profile`: the app loads every `.profile` file in
  this directory automatically. Never put a template here (templates live in
  `docs/`).
- `app/native/`: `libmagicroot.so` (98260), `magicroot`, `cve99491`, and
  `build_native.sh`; `ko_patch.c` patches modules and reads symbol tables.
- `src/`: shared 98260 sources, including `kernel_profile.h` (98260 profile
  parser), `exp.c`, `poc.c`, `trace_ids.h`, `lifecycle.h`, `uid0.c`, and
  `vuln_precheck.h`.
- `poc/99491/`: 99491 sources; `src/lenovo_profile.h` (99491 profile parser),
  `src/lenovo_runtime.h`, and `src/exp.c` (generated from an external base by
  `patch_exp.py`; this repo compiles `src/` directly). See
  `poc/99491/README.md`.
- Four profile parsers must stay consistent: `src/kernel_profile.h`,
  `poc/99491/src/lenovo_profile.h`, the Java app, and `run.sh`.
- `tests/test_profiles.py`: profile format, parser consistency, template key
  sets, and simulated `run.sh` profile block tests.
- `tools/version.py`: version check and bump (`check` / `bump`).
- `docs/`: profile guide and templates (English and Traditional Chinese).
- `CHANGELOG.md`: release notes under version control (the untracked
  `.build/release-notes.md` is no longer used).
- `build_apk.sh` and `pack_apk.py`: APK build and packaging.
- `dist/` and `.build/` are gitignored output/build directories.

## Profile system (important rules)

- Format: one `key=value` per line. Comments (`#`) must be on their own
  lines; a value runs to the end of the line. Numbers accept decimal or `0x`
  hex. Unknown keys are ignored.
- There are no compiled-in default offsets or release names. `CVE_PROFILE`
  must exist, be valid, and have `release=` equal to `uname -r` byte for
  byte; otherwise both exploits refuse to run.
- Required keys: 45 in total. Identity keys are `id`, `device`,
  `display_name`, `release`, `syms`, `exploits`, `verified_98260`, and
  `verified_99491`; plus every offset key for 98260 and 99491. Every offset
  key must exist and be non-zero, except `addr_kdp_enable` and
  `addr_creds_hash`, which may be 0.
- `cred_req`, `cred_alloc`, and `cred_cap_eff` are shared by both exploits
  and appear only once in the profile.
- Keys read by each parser:
  - App (Java `parseProfile`): only the 8 identity keys.
  - 98260 (C): `release` plus 14 98260 offsets (15 required keys total);
    also accepts aliases `label` and `verified`; ignores 99491-only keys.
  - 99491 (C): `release` plus 99491 offsets (25 required keys total; the two
    0-allowed keys must still be present).
  - `run.sh`: `release`, `exploits`, and `syms`.
- `exploits=` controls which exploits are available (`98260,99491`).
  `verified_*` controls the app's "verified / unverified" display; the app
  warns before running an unverified exploit. Keep these flags at 0 until
  the flow is tested on the device.
- The About dialog gets the device name from the active profile's `device=`
  and the verification state from `verified_*`. Do not hardcode a device
  name or verification claim again.
- `run.sh` failure codes: `missing_profile`, `profile_mismatch`,
  `exploit_not_in_profile`, `missing_ko_syms` (plus flow codes such as
  `parked_state`).
- Adding a kernel: read `docs/PROFILE_GUIDE.md`, copy
  `docs/profile-template.profile` to `app/assets/profiles/<id>.profile`, fill
  in every value, and put the symbol table in `app/assets/<syms>`. If you
  add or rename any key, update all four parsers, both templates
  (`docs/profile-template.profile`, `docs/profile-template.zh-TW.profile`),
  both READMEs, and `tests/test_profiles.py`.
- `app/assets/boot-info.txt` was removed (code no longer reads it). Do not
  add it back.

## Version and release notes

- The version must match in these places (5 files plus `CHANGELOG.md`):
  1. `app/AndroidManifest.xml`: `android:versionName` (and incremented
     `versionCode`)
  2. `app/src/com/shunyung/rootmylenovo/MainActivity.java`: `VERSION`
  3. `build_apk.sh`: default `OUT` name (`dist/RootMyLenovo-TB375FC-v<ver>.apk`)
  4. `README.md`: APK name and `version <ver>`
  5. `README.zh-TW.md`: APK name and `版本 <ver>`
  6. `CHANGELOG.md`: the newest section heading must be `## v<ver>`
- Commands:
  - Check: `python tools/version.py check`
  - Bump: `python tools/version.py bump <x.y.z>` (rejects a version that is
    not greater than the current one, updates the 5 places, increments
    `versionCode`, and inserts a `## v<x.y.z>` section with `TODO` at the top
    of `CHANGELOG.md`).
- Fill in the new `CHANGELOG.md` section before a release, then run
  `python tools/version.py check`.
- `CHANGELOG.md` is the release-notes source. Do not use
  `.build/release-notes.md` again.

## Build and checks (Windows Git Bash)

- Requirements: JDK 17, Android SDK (build-tools `37.0.0`, platform
  `android-37.0`), Android NDK `29.0.14206865`, Python 3, and the Shizuku
  jars in `deps/libs/`.
- Full build: `bash build_apk.sh` (default output:
  `dist/RootMyLenovo-TB375FC-v<ver>.apk`). The script creates a local signing
  key at `.build/shunyung.keystore` if it is missing.
- To compile-check without overwriting a released APK in `dist/`, use
  `OUT="$PWD/.build/check/RootMyLenovo-check.apk" bash build_apk.sh`, inspect
  the result, then delete the temporary output.
- Profile and parser checks: `python tests/test_profiles.py` (checks the
  tb375fc required keys and values, parser key consistency across all four
  parsers, both template key sets, and simulated `run.sh` profile block
  success/failure cases).
- Version consistency: `python tools/version.py check`.
- For docs-only changes, check commands, paths, and relative links. For code
  changes, run the matching build or tests. Do not run unrelated full checks
  for small changes.
- This environment has no connected device or emulator (`adb devices` is
  usually empty). Do not claim device or UI verification; report only the
  static checks, builds, and tests that actually ran.

## Release (only when the user asks)

1. Run `python tools/version.py bump <x.y.z>`, fill in `CHANGELOG.md`, then
   run `python tools/version.py check` and `python tests/test_profiles.py`.
2. Run `bash build_apk.sh` to produce
   `dist/RootMyLenovo-TB375FC-v<ver>.apk` and its `.sha256`.
3. Create a new GitHub release with `--target main`, using the matching
   `CHANGELOG.md` section as notes (write the notes to a temporary file and
   pass `--notes-file`; do not pass notes through a heredoc):
   `gh release create v<ver> dist/<apk> dist/<apk>.sha256 --title "Root My Lenovo v<ver>" --notes-file <notes-file> --target main`
4. To replace assets within the same release, use
   `gh release upload <tag> ... --clobber` and
   `gh release edit <tag> --notes-file <notes-file>`. **Never overwrite an
   older release.**

## Documentation and wording conventions

- Docs are bilingual: update `README.md` (English) and `README.zh-TW.md`
  (Traditional Chinese) together. The profile guide and templates also exist
  in both languages (`docs/PROFILE_GUIDE.md` / `.zh-TW.md`,
  `docs/profile-template.profile` / `.zh-TW.profile`), and this skill file is
  `SKILL.md` / `SKILL.zh-TW.md`.
- Use the same verification labels everywhere (app, About dialog, READMEs):
  - English: `verified`, `unverified`, `not in profile`,
    `kernel not supported`
  - Traditional Chinese: `已實機驗證`, `未實機驗證`, `此設定檔不支援`,
    `不支援目前核心`
- Device information comes from the active profile. Do not add hardcoded
  "verified on Lenovo TB375FC" claims to docs; describe the profile and the
  status labels instead.
- When the user writes in Traditional Chinese, reply briefly in Traditional
  Chinese. Do not claim behavior you did not actually observe.

## Working discipline

- Do only what the user asks and keep the diff small. Do not refactor
  unrelated code.
- Do not change or delete existing files, branches, keys, or `.build/` data
  unrelated to the task.
- Put temporary files in the system temp folder or the gitignored `.build/`
  directory, and clean them up when done.
- **Commit or push only when the user explicitly asks.** Keep the author as
  `Shunyung Wang`, and do not add Freebuff, AI, or `Co-Authored-By`
  attribution to commits, docs, or code.
- Check exit codes and results before and after commands. Do not ignore
  warnings (for example, the CRLF line endings in `MainActivity.java`);
  preserve the file's existing line-ending style.
