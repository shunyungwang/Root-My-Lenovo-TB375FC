# TimerRoot

[English](README.md) | [繁體中文](README.zh-TW.md)

One-tap root APK for Android devices running the kernel built from the target
`boot.img`. It uses CVE-2026-98260 (Linux kernel POSIX CPU timer
use-after-free) to load a KernelSU-family kernel module from an installed SU
manager and open the manager app.

## Supported kernel

- Release: `6.1.172-android14-11-g1c369adfa332-ab16037590`
- Source: target `boot.img` (SHA-256
  `368ce817cc24fe3cc5f3a4f3dd1c2daa65b43eef20a7516cbdbb785f85ce5e4a`)
- The kernel profile is derived from `boot.img`: reconstructed kallsyms,
  disassembled call sites, and confirmed structure offsets.

Kernel offsets derived from `boot.img`:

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

## APK

Download the APK from the **Releases** page: `TimerRoot-TB375FC-v1.1.apk`

- Package: `com.shunyung.cve98260`
- App name: `TimerRoot` (version 1.1)
- Interface language: Traditional Chinese by default; English toggle in the
  top-right corner
- UI: light paper-style layout with status card, root status, SU manager
  selector, primary action button, and live log
- After root succeeds, the selected SU manager opens automatically

## SU manager support

The app includes a manager selector and can auto-detect or use a chosen
manager:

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

## Usage

1. Install and start Shizuku (ADB or wireless debugging authorization).
2. Install any supported SU manager APK.
3. Install `TimerRoot-TB375FC-v1.1.apk`.
4. Open TimerRoot, choose a manager (or keep "Auto-detect"), and tap
   "One-Tap Root".
5. After granting Shizuku permission, the flow deploys assets, elevates
   privileges, loads the module, and opens the manager automatically.

## Build from source

On Windows Git Bash:

```bash
bash build_apk.sh
```

Output: `dist/TimerRoot-TB375FC-v1.1.apk`

Requirements:

- JDK 17
- Android SDK with build-tools 37.0.0 and platform `android-37.0`
- Android NDK 29.0.14206865
- Python 3
- Shizuku API jars in `deps/libs/` (included)

Set `SDK` or `ANDROID_NDK_HOME` if your SDK/NDK are not in the default
locations. The build script creates a local signing key at
`.build/shunyung.keystore` if one does not exist.

## Notes

- Only kernels with `uname -r` equal to
  `6.1.172-android14-11-g1c369adfa332-ab16037590` are supported. Other kernels
  are rejected by the app and by `run.sh`.
- Keep a copy of the stock `boot.img` and evaluate the risk before use.
- Some kernel configurations (for example 16 KiB page size or a different
  `k_itimer` slab layout) make the tool stop safely instead of forcing root.
- Use only on devices you own or are authorized to test.

## Credits

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  original CVE-2026-98260 exploit flow, app skeleton, and build layout (MIT).
- `kpgc10kai/Shark-en` payload symbol tables and upstream symbol tables used
  to seed the `ko-syms` table name set.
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
