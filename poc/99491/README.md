# CVE-2026-99491 (Wacom HID UAF) — Lenovo TB375FC port

Sources in this directory produce `app/assets/cve99491`, the static PIE run
by `app/assets/run.sh` when the app's exploit selector is set to `99491`.

- `src/exp.c` — exploit core. Based on the 1Root-S26 99491 PoC/EXP (MIT),
  adapted with `patch_exp.py` for the Lenovo 6.1.172 kernel: Lenovo device
  offsets, cred offsets and cap-field positions, and the Lenovo profile
  loader.
- `src/hold.c` — `kcmp` victim holder (1Root-S26, unchanged).
- `src/lenovo_constants.h` — constants derived from the Lenovo TB375FC
  `boot.img` (`Linux 6.1.172-android14-11-g1c369adfa332-ab16037590`) by
  reconstructing kallsyms/ELF and disassembling the relevant functions.
- `src/lenovo_profile.h`, `src/lenovo_runtime.h` — compiled defaults plus an
  optional override file (`CVE99491_PROFILE` or
  `/data/local/tmp/cve98260/profile_99491.txt`).
- `src/endgame_lenovo.c` — Lenovo endgame: patch the manager-extracted
  `kernelsu.ko` with `ko_patch.c`, load it from the cap-check child with
  `finit_module(..., "allow_shell=1")`, `GRANT_ROOT` if `su` is not usable
  yet, run `root_stage.sh`, restore SELinux enforcing and verify `su`.

## Default flow

1. `uname -r` must equal `6.1.172-android14-11-g1c369adfa332-ab16037590`.
2. Leak KASLR slide from the ftrace record of `input_allocate_device`'s
   kmalloc request (`1608` bytes, alloc `2048`).
3. Verify the control store on `sysctl_perf_event_paranoid`
   (`0xffffffc00a02b3bc + slide`).
4. Zero `kptr_restrict`, run `ko_patch_cli` on the staged module.
5. Freeze a victim in `execve` with `kcmp` (victim's `signal_struct` must sit
   above the holder's), overwrite the victim's `struct cred` cap fields via
   the fake `input_dev` (`cred + 0x28 ... cred + 0x4a`).
6. Release the holder; the victim's `capcheck` child loads the patched module.
7. `ksu_finish()` waits for the module, obtains root, runs `root_stage.sh`
   and prints `ROOT DONE` (or `ROOT FAIL`).
8. If the exploit fails after a kcmp hold was armed, `lenovo_mark_parked()`
   writes the current boot ID to `CVE_PARKED_FILE` (`$D/PARKED`) and prints
   `PARKED=1`. `run.sh` then refuses further runs in the same boot
   (`FAIL=parked_state`) and the app shows a reboot prompt.

## Status

Verified on a Lenovo TB375FC device through the Root My Lenovo app: both
CVE-2026-98260 and CVE-2026-99491 root flows complete successfully.

## Rebuilding `exp.c`

```bash
python patch_exp.py ../S25/CVE-2026-98260-root/poc/99491/src/exp.c src/exp.c
```

(or run `bash app/native/build_native.sh`, which compiles the sources in
`src/` directly).
