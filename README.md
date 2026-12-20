# Root My Lenovo

[English](README.md) | [繁體中文](README.zh-TW.md)

One-tap root APK for supported Lenovo kernels. Each kernel profile defines
the device, target kernel, supported exploits, and per-exploit verification
status shown in the app and in the About dialog.

The bundled profile targets the Lenovo Tab Plus (TB375FC) running the kernel
built from the target `boot.img`. It offers two exploits:

- **CVE-2026-98260** — Linux kernel POSIX CPU timer use-after-free (v1.x
  flow).
- **CVE-2026-99491** — Wacom HID use-after-free (new in 2.0.0).

Both exploits use the Lenovo root method: extract `ksud` and the kernel
module from an installed KernelSU-family manager, patch the module for this
boot, load it with `finit_module(..., "allow_shell=1")`, grant root, install
the `ksud` userspace, restore SELinux enforcing and open the manager.

## Supported kernel

- Release: `6.1.172-android14-11-g1c369adfa332-ab16037590`
- Source: target `boot.img` (SHA-256
  `368ce817cc24fe3cc5f3a4f3dd1c2daa65b43eef20a7516cbdbb785f85ce5e4a`)
- The kernel profile is derived from `boot.img`: reconstructed kallsyms,
  disassembled call sites, and confirmed structure offsets.

Kernel offsets derived from `boot.img` (CVE-2026-98260):

| Item | Value |
|---|---|
| `timer_site` (`do_timer_create` bl `kmem_cache_alloc` return) | `0xffffffc008192f80` |
| `task_site` (`dup_task_struct` bl `kmem_cache_alloc_node` return) | `0xffffffc0080aba1c` |
| `cred_low21` (`prepare_creds` bl `kmem_cache_alloc` return & 0x1fffff) | `0x0e4b4c` |
| `selinux_state` | `0xffffffc00a27c848` |
| `root_user` | `0xffffffc00a0505c0` |
| `init_user_ns` | `0xffffffc00a050330` |
| `init_groups` | `0xffffffc00a0518e0` |
| `init_ucounts` | `0xffffffc00a051e48` |
| `struct cred` size / uid offset / cap_effective offset | `0xb0` / `+4` / `+0x38` |
| `struct k_itimer` size / rb node offset / objects per order-1 slab | `0x108` / `+0x78` / 31 |

Kernel constants derived from `boot.img` (CVE-2026-99491 port):

| Item | Value |
|---|---|
| `input_allocate_device` kmalloc call-site return (slide leak) | `0xffffffc008a88600` |
| `input_dev` kmalloc request / allocation size | `1608` / `2048` |
| `prepare_creds` kmem_cache_alloc call-site return | `0xffffffc0080e4b4c` |
| `struct cred` request / allocation size | `176` / `192` |
| `struct signal_struct` size (kcmp hold target) | `704` |
| `input_dev` evbit / swbit / swstate / num / max / vals offsets | `0x28` / `0xc8` / `0x1d0` / `0x5f0` / `0x5f4` / `0x5f8` |
| `struct cred` uid / euid / fsuid offsets | `0x4` / `0x14` / `0x1c` |
| `struct cred` cap_inh / prm / eff / bset / amb offsets | `0x28` / `0x30` / `0x38` / `0x40` / `0x48` |
| `sysctl_perf_event_paranoid` (control store) | `0xffffffc00a02b3bc` |
| `selinux_state` | `0xffffffc00a27c848` |
| `kptr_restrict` | `0xffffffc00a03ce78` |

## Kernel profiles

Kernel support is data-driven. Each supported kernel is one `key=value` file
in `app/assets/profiles/<id>.profile` plus its `ko-syms-<release>.txt`
symbol table. At startup the app lists the profiles, selects the one whose
`release` matches `uname -r`, and locks the One-Tap Root button when no
profile matches. `run.sh` verifies the profile release and `exploits` list,
exports `CVE_PROFILE`, and reads the symbol table name from `syms=`. The
98260 library and the 99491 exploit both load their offsets from
`CVE_PROFILE`. Adding another TB375FC firmware or device only needs a new
profile file and its symbol table.

There are no compiled-in default offsets or release names. If `CVE_PROFILE`
is missing, invalid, or its release does not match `uname -r`, both exploits
refuse to run (the 98260 precheck fails, and the 99491 exploit checks the
profile release before it touches the kernel). Direct binary runs outside
the app must set `CVE_PROFILE` or export it through `run.sh`.

Profile keys:

- Identity: `id`, `device`, `display_name`, `release`, `syms`,
  `exploits` (for example `98260,99491`), `verified_98260`, `verified_99491`
- CVE-2026-98260 offsets: `timer_site`, `timer_low21`, `task_site`,
  `task_low21`, `cred_low21`, `selinux_state`, `root_user`, `init_user_ns`,
  `init_groups`, `init_ucounts`, `timer_alloc`, `cred_req`, `cred_alloc`,
  `cred_cap_eff`
- CVE-2026-99491 offsets: `site_slide_input`, `site_cred`, `site_paranoid`,
  `addr_selinux_state`, `addr_kptr_restrict`, `addr_kdp_enable`,
  `addr_creds_hash`, `input_dev_req`, `input_dev_alloc`, `cred_req`,
  `cred_alloc`, `signal_struct_size`, `dev_evbit`, `dev_swbit`, `dev_swstate`,
  `dev_num`, `dev_max`, `dev_vals`, `cred_uid`, `cred_euid`, `cred_fsuid`,
  `cred_cap_inh`, `cred_cap_prm`, `cred_cap_eff`, `cred_cap_bset`, `cred_cap_amb`

All offset keys above are required (non-zero), except `addr_kdp_enable` and
`addr_creds_hash`, which may be 0. The 99491 capability offsets come from
`cred_cap_inh`, `cred_cap_prm`, `cred_cap_eff`, `cred_cap_bset` and
`cred_cap_amb`; the 98260 library reads `cred_cap_eff`. Unknown keys are
ignored. Modules and `ksud` are still extracted from the installed SU manager
APK, so they do not need per-profile names.

The app reads the device name and verification flags from the active profile.
The About dialog shows `Device` from `device=`, the target kernel, and the
same per-exploit status labels used elsewhere in the app: `verified`
(`verified_98260=1` or `verified_99491=1`), `unverified` (`verified_*=0`),
`not in profile`, or `kernel not supported`. The bundled profile sets
`device=Lenovo Tab Plus (TB375FC)` and marks both exploits verified
(`verified_98260=1`, `verified_99491=1`).

See the profile guide ([English](docs/PROFILE_GUIDE.md) |
[繁體中文](docs/PROFILE_GUIDE.zh-TW.md)) for step-by-step instructions on
deriving the offsets and symbol table from a new `boot.img`, and the
template ([English](docs/profile-template.profile) |
[繁體中文](docs/profile-template.zh-TW.profile)) for a commented example.

## APK

Download the APK from the **Releases** page:
[RootMyLenovo-TB375FC-v2.2.0.apk](https://github.com/shunyungwang/Root-My-Lenovo-TB375FC/releases/latest)

- Package: `com.shunyung.rootmylenovo.tb375fc`
- App name: `Root My Lenovo` (version 2.2.0)
- Interface language: English by default; Traditional Chinese toggle in the
  top-right corner
- UI: dark layout (status card with Root and Shizuku status, exploit
  selector, SU manager selector, primary action button, Clean Up / Export
  Log, live log panel)
- After root succeeds, the selected SU manager opens automatically

The About dialog shows the device and verification status from the active
profile (see Kernel profiles).

## SU manager support

The app includes a manager selector and can auto-detect or use a chosen
manager (both exploits use the same manager set):

- KernelSU (`me.weishu.kernelsu`, `.pr`)
- KernelSU Next (`com.rifsxd.ksunext`, `.pr`)
- FinaSU (`me.yuki.fina`, `.pr`; `libsud.so` compatible)
- BakaSU / ReSukiSU (`com.resukisu.resukisu`, `.pr`, `org.bakasu.bakasu`)
- SukiSU Ultra (`com.sukisu.ultra`, `.pr`; randomized ksud library name)
- YukiSU (`org.rouyashiki.yukisu`, `com.anatdx.yukisu`; embedded XZ module pack)
- SukiSU Nova (`com.sukisu.nova`, `.pr`; randomized ksud library name)

Flow: extract `ksud` from the installed manager APK (`libksud.so`, `libsud.so`,
or the largest randomized `lib*.so` on SukiSU builds), extract the
`android14-6.1` KMI module with `ksud debug extract-binary` (YukiSU v1.9+
unpacks its embedded XZ module pack instead), patch the module for this boot
with the `boot.img` symbol table (`ko-syms-6.1.172-...txt`), load it with
`finit_module(..., "allow_shell=1")`, install the `ksud` userspace, restore
SELinux enforcing, and open the selected manager.

The exploit selector chooses how root privileges are obtained before the
module load:

- `CVE-2026-98260`: POSIX CPU timer UAF flow (v1.x).
- `CVE-2026-99491`: Wacom HID UAF flow. Leaks the KASLR slide from the
  `input_allocate_device` kmalloc trace, freezes a victim in `execve` with
  `kcmp`, overwrites the victim's `struct cred` capability fields with the
  fake `input_dev` report, and the cap-check child loads the patched module.

## Usage

1. Install and start Shizuku (ADB or wireless debugging authorization).
2. Install any supported SU manager APK.
3. Install `RootMyLenovo-TB375FC-v2.2.0.apk`.
4. Open Root My Lenovo, choose an exploit and a manager (or keep
   "Auto-detect"), and tap "One-Tap Root".
5. After granting Shizuku permission, the flow deploys assets, elevates
   privileges, loads the module, and opens the manager automatically.

## Build from source

On Windows Git Bash:

```bash
bash build_apk.sh
```

Output: `dist/RootMyLenovo-TB375FC-v2.2.0.apk`

Version references are kept in sync by `tools/version.py`:

```bash
python tools/version.py check
python tools/version.py bump <x.y.z>
```

`check` verifies `app/AndroidManifest.xml`, `MainActivity.java`,
`build_apk.sh`, both READMEs and `CHANGELOG.md`. `bump` updates all five
version locations, increments `versionCode`, and adds a `CHANGELOG.md`
section for the new version.

Requirements:

- JDK 17
- Android SDK with build-tools 37.0.0 and platform `android-37.0`
- Android NDK 29.0.14206865
- Python 3
- Shizuku API jars in `deps/libs/` (included)

Set `SDK` or `ANDROID_NDK_HOME` if your SDK/NDK are not in the default
locations. The build script creates a local signing key at
`.build/shunyung.keystore` if one does not exist. `app/native/build_native.sh`
builds `libmagicroot.so`, `magicroot` and the static PIE `cve99491` from
`poc/99491/src/`.

## Notes

- Only kernels with `uname -r` equal to
  `6.1.172-android14-11-g1c369adfa332-ab16037590` are supported. Other kernels
  are rejected by the app and by the exploit.
- Keep a copy of the stock `boot.img` and evaluate the risk before use.
- Some kernel configurations (for example 16 KiB page size or a different
  `k_itimer` slab layout) make the tool stop safely instead of forcing root.
- If a root attempt fails after the hold/write stage, the app writes a
  per-boot `PARKED` marker (for both exploits), refuses further runs in the
  same boot, and shows a reboot prompt. Reboot before trying again.
- Use only on devices you own or are authorized to test.

## Credits and licenses

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  original CVE-2026-98260 exploit flow, app skeleton, and build layout (MIT).
- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) —
  CVE-2026-99491 PoC/EXP and Linux 5.15 reference flow (GPL-2.0; see
  `licenses/CVE-2026-99491-GPL-2.0.txt`). The `poc/99491/` sources in this
  repository are distributed under GPL-2.0.
- [jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26) (CVE-2026-99491
  PoC/EXP, kcmp hold and endgame design) — MIT.
- [kpgc10kai/Shark-en](https://github.com/kpgc10kai/Shark-en) payload symbol
  tables and upstream symbol tables used to seed the `ko-syms` table name set.
- [Shizuku](https://github.com/RikkaApps/Shizuku) by RikkaApps — shell
  execution API.
- [KernelSU](https://github.com/tiann/KernelSU),
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next),
  [FinaSU](https://github.com/LyraVoid/FinaSU),
  [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU),
  [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra),
  [YukiSU](https://github.com/Rouyashiki/YukiSU), and
  [SukiSU Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) — SU managers,
  `ksud`, and kernel modules.

See `THIRD_PARTY_NOTICES.md` for details.
