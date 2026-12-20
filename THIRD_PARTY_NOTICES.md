# Third-party notices

The exploit flow, app skeleton and build layout are based on
[woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) (MIT).
See `LICENSE` for this project's MIT license.

The Lenovo TB375FC root chain (`app/native/cve98260.c`, `app/native/ko_patch.c`,
`app/assets/run.sh`, `app/assets/root_stage.sh`, `ko-syms-6.1.172-...txt`)
comes from this project's v1.x work (originally released as TimerRoot-TB375FC, now [Root-My-Lenovo-TB375FC](https://github.com/shunyungwang/Root-My-Lenovo-TB375FC)).

## 1Root-S26 (CVE-2026-99491 support)

CVE-2026-99491 support in this project uses technology from
[jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26), licensed under
MIT. Used in this project:

- CVE-2026-99491 (Wacom HID UAF) exploit, adapted for the Lenovo 6.1.172
  kernel and included under `poc/99491/src/` (`exp.c`, `hold.c`,
  `lenovo_*.h`), built as the static PIE `app/assets/cve99491`:
  - ftrace KASLR slide leak from the `input_allocate_device` kmalloc call site;
  - `kcmp` victim hold in `execve` (`hold.c`);
  - skb-spray fake `input_dev` and 8-byte `input_value` write primitive
    (control store, SELinux permissive, `kptr_restrict`, `struct cred` caps);
  - cap-check child and module load path.
- The `ko_patch` module patching logic, included at `app/native/ko_patch.c`
  and built into `cve99491`: vermagic and symbol resolution, slide patching,
  and the ReSukiSU `do_track_throne`/`init_cred` rewrite.
- The kcmp holder design and the `cap_effective` patch scheme.

The Lenovo-specific parts added here are the kernel constants derived from the
Lenovo TB375FC `boot.img` (`poc/99491/src/lenovo_constants.h`) and the
endgame in `poc/99491/src/endgame_lenovo.c`, which reuses this project's
Lenovo flow (`ko_patch_cli`, `finit_module(..., "allow_shell=1")`,
`GRANT_ROOT`, `root_stage.sh`) instead of the Samsung/OneSU flow.

The upstream MIT license text is included at
[`licenses/1Root-S26-MIT.txt`](licenses/1Root-S26-MIT.txt).

## woshigenm/CVE-2026-99491

The original CVE-2026-99491 research, PoC and EXP come from
[woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491)
(GPL-2.0-only). This project uses that technology through the 1Root-S26 port:

- The Wacom HID sibling `input_dev` UAF through `/dev/uhid`: the two-device
  pair and report sequence that frees the sibling and re-reports through the
  surviving pad device.
- The skb-spray fake `input_dev` and 8-byte `input_value` write primitive,
  credential/capability patching, the `setenforce` AVC permissive window,
  module slide patching, `finit_module` loading in the permissive window,
  SELinux enforcing restore, and the `GRANT_ROOT` bootstrap.

The sources under `poc/99491/src/` are distributed under GPL-2.0. The
upstream GPL-2.0 license text is included at
[`licenses/CVE-2026-99491-GPL-2.0.txt`](licenses/CVE-2026-99491-GPL-2.0.txt).

## SU managers and symbol tables

- [KernelSU](https://github.com/tiann/KernelSU),
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next),
  [FinaSU](https://github.com/LyraVoid/FinaSU),
  [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU),
  [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra),
  [YukiSU](https://github.com/Rouyashiki/YukiSU), and
  [SukiSU Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) — SU managers,
  `ksud` and kernel modules are not bundled; they are read from the manager
  APK installed on the device.
- [kpgc10kai/Shark-en](https://github.com/kpgc10kai/Shark-en) payload symbol
  tables and upstream symbol tables used to seed the `ko-syms` table name set.
- [Shizuku](https://github.com/RikkaApps/Shizuku) by RikkaApps — shell
  execution API (MIT).
