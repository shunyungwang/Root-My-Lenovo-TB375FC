# Writing a kernel profile

[English](PROFILE_GUIDE.md) | [繁體中文](PROFILE_GUIDE.zh-TW.md)

Root My Lenovo does not compile kernel addresses into its binaries. Each
supported kernel is described by one `key=value` profile in
`app/assets/profiles/<id>.profile` and one symbol table in `app/assets/`.
This guide explains how to build both from a stock `boot.img`. A commented
template is in [`profile-template.profile`](profile-template.profile)
([繁體中文](profile-template.zh-TW.profile)).

## Before you start

- Use a device you own or are authorized to test. A wrong offset can panic
  the kernel; keep a copy of the stock `boot.img` and make sure you can
  recover the device.
- Use the `boot.img` that matches the running kernel exactly (`uname -r`).
  A profile is accepted only when `release=` equals `uname -r` byte for
  byte.
- You need Python 3, `adb`, and an AArch64 disassembler. The Android NDK
  includes `llvm-objdump` and `llvm-nm` under
  `$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/<host>/bin/`.
- The steps below cover the two exploits in this repository (CVE-2026-98260
  and CVE-2026-99491). A kernel that differs in other exploit assumptions
  (for example the `k_itimer` layout or allocator sizes) needs code changes
  as well; a profile alone is not enough.

## 1. Record the kernel release

On the device:

```bash
adb shell uname -r
```

Use the exact output for `release=` and for `# kernel_release:` in the
symbol table header.

## 2. Unpack boot.img and reconstruct symbols

1. Unpack the boot image with the tool that matches its format (for example
   `magiskboot unpack boot.img`). The TB375FC `boot.img` stores the raw
   ARM64 kernel body at offset `0x1000`; other images may use `Image.gz`
   or another layout.
2. The kernel image is stripped, but it contains kallsyms and ksymtab.
   Reconstruct the symbol list with a kallsyms reconstruction tool (for
   example `vmlinux-to-elf`) or your own parser. Addresses in the image are
   link-time VAs (on TB375FC they start with `0xffffffc0...`); KASLR adds a
   runtime slide. Profiles store link-time VAs, not runtime addresses read
   from `/proc/kallsyms` on a booted device.
3. Disassemble the reconstructed image with `llvm-objdump -d` and find the
   functions named below.
4. Write `app/assets/<syms name>` (the name in `syms=`) in this exact text
   format:

```text
# format: 1
# kernel_release: <uname -r>
# symbol_count: <number of symbol lines>
<symbol name> 0x<link-time address>
...
```

`ko_patch` checks the three header fields and refuses to patch the module
when `format` is not `1`, `kernel_release` does not equal `uname -r`, or
`symbol_count` does not match the number of parsed symbol lines. The
module's undefined symbols are resolved from this table as `link address +
KASLR slide`. If the patch log prints `MISSING_SYM=<name>`, add that symbol
from the reconstructed kallsyms and update `symbol_count`. Keep the table
as complete as practical so different manager module versions can still be
patched.

## 3. Find call sites and data symbols

The C exploits match kmalloc/kmem_cache_alloc trace records by call site.
A call-site value is the link-time VA of the instruction *after* the `bl`
that calls the allocator (the return address of the call), not the start of
the calling function. `low21` values are that address masked with
`0x1fffff`.

| Profile key | How to find it |
|---|---|
| `timer_site` | In `do_timer_create`, find `bl kmem_cache_alloc`; use the next instruction's link-time VA. |
| `timer_low21` | `timer_site & 0x1fffff`. |
| `task_site` | In `dup_task_struct`, find `bl kmem_cache_alloc_node`; use the next instruction's link-time VA. |
| `task_low21` | `task_site & 0x1fffff`. |
| `cred_low21` | In `prepare_creds`, find `bl kmem_cache_alloc`; take the low 21 bits of the next instruction's VA. |
| `site_cred` | The same `prepare_creds` call-site return address (full VA). |
| `site_slide_input` | In `input_allocate_device`, find the kmalloc/kmem_cache_alloc call that allocates `struct input_dev`; use the next instruction's VA. |
| `selinux_state`, `addr_selinux_state` | Address of the `selinux_state` symbol (same VA in both keys). |
| `root_user`, `init_user_ns`, `init_groups`, `init_ucounts` | Symbol addresses with those names. |
| `site_paranoid` | Address of `sysctl_perf_event_paranoid`. |
| `addr_kptr_restrict` | Address of `kptr_restrict`. |
| `addr_kdp_enable` | Optional vendor protection symbol; set `0` when absent. Current code parses it, but the default flow does not use it. |
| `addr_creds_hash` | Optional vendor defex/creds hash base; set `0` when absent. It is used only when non-zero. |

For the TB375FC kernel, the symbol table contains these anchors:

| Symbol | Link-time VA |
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

Cross-check on the target device: the allocator size fields (`req` and
`alloc`) in the trace must match the profile sizes below, and the recorded
call site must equal the profile VA plus the same KASLR slide.

## 4. Read structure sizes and offsets

The exploits also need structure sizes and field offsets. Get them from
the build that matches the image, for example:

- the matching kernel source, headers, and configuration;
- BTF embedded in the image, if present, with `bpftool btf dump` or `pahole`;
- disassembly of the functions that initialize or use the fields;
- the `bytes_req` and `bytes_alloc` values in kmalloc/kmem_cache_alloc
  trace records on the target device.

Sizes in the profile are the values that the allocator trace records
carry, not always the raw `sizeof`: slab caches round up. On the TB375FC,
`struct cred` is 176 bytes and its slab allocation is 192 bytes;
`struct input_dev` is 1608 and its allocation is 2048. Confirm both numbers
on a trace from the target kernel.

| Profile key | Meaning |
|---|---|
| `timer_alloc` | `sizeof(struct k_itimer)`; request and allocation size of timer records (TB375FC: `0x108`). |
| `input_dev_req`, `input_dev_alloc` | Request size and kmalloc allocation size of the `input_dev` allocation in `input_allocate_device` (TB375FC: `1608` / `2048`). |
| `cred_req`, `cred_alloc` | Request size and slab allocation size of `struct cred` at `prepare_creds` (TB375FC: `176` / `192`). |
| `signal_struct_size` | `sizeof(struct signal_struct)`; used to match the `copy_signal` allocation when picking a kcmp victim (TB375FC: `704`). |
| `cred_cap_inh`, `cred_cap_prm`, `cred_cap_eff`, `cred_cap_bset`, `cred_cap_amb` | Offsets of the capability sets in `struct cred` (TB375FC: `0x28` / `0x30` / `0x38` / `0x40` / `0x48`). The 98260 library reads `cred_cap_eff`; 99491 reads all five. |
| `cred_uid`, `cred_euid`, `cred_fsuid` | Offsets of `uid`, `euid`, `fsuid` in `struct cred` (TB375FC: `0x4` / `0x14` / `0x1c`). |
| `dev_evbit`, `dev_swbit`, `dev_swstate` | Offsets of the `input_dev` fields `evbit`, `swbit`, `swstate` used by the fake input report (TB375FC: `0x28` / `0xc8` / `0x1d0`). |
| `dev_num`, `dev_max`, `dev_vals` | Offsets of the `input_dev` fields `num`, `max`, `vals` used by the fake input report (TB375FC: `0x5f0` / `0x5f4` / `0x5f8`). |

Some layout details are still in C code instead of the profile, for example
the `k_itimer` rb-node offset (`+0x78`) and slab order, the fixed field
list zeroed in `ROOTW` mode in `poc/99491/src/exp.c`, and the capability
values written by the 99491 path. Review those if the new kernel has a
different structure layout.

## 5. Create the profile

1. Copy `docs/profile-template.profile` to
   `app/assets/profiles/<id>.profile` and replace every `CHANGE_ME` value.
   Keep comments on their own lines; a value runs to the end of the line.
2. Put the symbol table in `app/assets/` and set `syms=` to its file name.
   If `syms=` is empty, `run.sh` looks for `ko-syms-<release>.txt`.
3. Set `exploits=` to the exploits this kernel supports (`98260`, `99491`,
   or `98260,99491`). Leave `verified_98260=0` and `verified_99491=0`
   until the flow has been tested on the device.
4. Check the field rules:
   - identity keys: `id` (also used as label when `display_name` is empty),
     `device`, `display_name`, `release`, `syms`, `exploits`,
     `verified_98260`, `verified_99491`;
   - every offset key is required and must be non-zero, except
     `addr_kdp_enable` and `addr_creds_hash`, which must be present and may
     be `0`;
   - `release=` must equal `uname -r` exactly;
   - values are decimal or `0x` hex unsigned 64-bit integers (sizes and
     offsets are parsed the same way);
   - `device=` is shown in the About dialog, and `verified_*` controls the
     per-exploit status shown in the app.
5. `run.sh` rejects a bad profile before running native code with
   `FAIL=missing_profile`, `FAIL=profile_mismatch`,
   `FAIL=exploit_not_in_profile` or `FAIL=missing_ko_syms`.
6. If you add or rename a key in any parser, update all four parsers (App
   Java, 98260 C, 99491 C, and `run.sh`), this template, both READMEs, and
   `tests/test_profiles.py`, then run:

```bash
python tests/test_profiles.py
python tools/version.py check
```

`tests/test_profiles.py` validates the bundled TB375FC profile, the parser
key sets, the template key list, and the `run.sh` profile block.

## 6. Test on the device

1. Build and install the APK (`bash build_apk.sh`). Make sure the profile and
   its symbol table are packaged in the APK.
2. Open the app. The status card must show **Kernel matched**, and the About
   dialog must show the device from `device=`, the target kernel, and
   **unverified** for the exploit. A profile error or **Kernel not
   supported** means `release=` does not match `uname -r`, a required key
   is missing or zero, or the profile has a syntax error.
3. Run only the exploit you are testing. If it fails after the hold/write
   stage, the app writes `PARKED` and refuses further runs in the same boot;
   reboot before trying again.
4. After the root flow works on the device, set the matching
   `verified_98260=1` or `verified_99491=1` and confirm that the app shows
   **verified**. Update `CHANGELOG.md` and the README tables when the new
   profile is released.
