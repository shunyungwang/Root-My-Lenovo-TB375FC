# Root My Lenovo kernel profile template.
#
# This file is documentation only; it is not packaged into the APK.
# Copy it to app/assets/profiles/<id>.profile, replace every CHANGE_ME value,
# and add the symbol table named by syms= to app/assets/.
# See docs/PROFILE_GUIDE.md for how to obtain each value from boot.img.
#
# Format rules:
# - one key=value per line; comments (#) must be on their own lines
# - numeric values accept decimal or 0x hex
# - addresses are link-time VAs from boot.img (not runtime KASLR-slid VAs)
# - release must equal `uname -r` exactly
# - missing, invalid or zero required offsets make the C exploits refuse to
#   run; there are no compiled-in defaults
# - unknown keys are ignored

# ---- Identity (read by the App and run.sh) ----
# Unique profile id; keep it equal to the file name without .profile.
id=CHANGE_ME-id
# Device name shown in the About dialog.
device=CHANGE_ME device name
# Label shown in the status card and About dialog.
display_name=CHANGE_ME display name
# Exact output of `uname -r` on the target kernel.
release=CHANGE_ME-uname-r
# Symbol table file name in app/assets/. If empty, run.sh falls back to
# ko-syms-<release>.txt.
syms=ko-syms-CHANGE_ME.txt
# Comma-separated exploits this profile supports: 98260, 99491, or both.
# Remove an exploit if its offsets are not ported or not wanted.
exploits=98260,99491
# Verification flags: 0 = unverified (App warns before running),
# 1 = verified on this device. Set to 1 only after a successful device test.
verified_98260=0
verified_99491=0

# ---- CVE-2026-98260 (POSIX CPU timer UAF) ----
# Link-time VA of the instruction after `bl kmem_cache_alloc` in
# do_timer_create (timer allocation call-site return).
timer_site=CHANGE_ME
# timer_site & 0x1fffff.
timer_low21=CHANGE_ME
# Link-time VA of the instruction after `bl kmem_cache_alloc_node` in
# dup_task_struct (task_struct allocation call-site return).
task_site=CHANGE_ME
# task_site & 0x1fffff.
task_low21=CHANGE_ME
# Low 21 bits of the prepare_creds `bl kmem_cache_alloc` return address.
cred_low21=CHANGE_ME
# Link-time symbol addresses from boot.img kallsyms.
selinux_state=CHANGE_ME
root_user=CHANGE_ME
init_user_ns=CHANGE_ME
init_groups=CHANGE_ME
init_ucounts=CHANGE_ME
# sizeof(struct k_itimer); request and allocation size of timer records.
timer_alloc=CHANGE_ME
# sizeof(struct cred) request size and slab allocation size (shared by both
# exploits; see the 99491 section too).
cred_req=CHANGE_ME
cred_alloc=CHANGE_ME
# Offset of cap_effective in struct cred (also used by 99491).
cred_cap_eff=CHANGE_ME

# ---- CVE-2026-99491 (Wacom HID UAF) ----
# Link-time VA of the instruction after the input_dev kmalloc call in
# input_allocate_device (KASLR slide leak call site).
site_slide_input=CHANGE_ME
# Full link-time VA of the prepare_creds call-site return (same site as
# cred_low21 above).
site_cred=CHANGE_ME
# Link-time symbol address of sysctl_perf_event_paranoid.
site_paranoid=CHANGE_ME
# Link-time symbol address of selinux_state (same VA as selinux_state).
addr_selinux_state=CHANGE_ME
# Link-time symbol address of kptr_restrict.
addr_kptr_restrict=CHANGE_ME
# Optional vendor protection address; 0 when absent (current default flow
# does not use it).
addr_kdp_enable=0
# Optional vendor defex/creds hash base; 0 when absent (used only when
# non-zero).
addr_creds_hash=0
# sizeof(struct input_dev) request size and kmalloc allocation size.
input_dev_req=CHANGE_ME
input_dev_alloc=CHANGE_ME
# sizeof(struct signal_struct); used to pick a kcmp victim.
signal_struct_size=CHANGE_ME
# struct input_dev field offsets used by the fake input report.
dev_evbit=CHANGE_ME
dev_swbit=CHANGE_ME
dev_swstate=CHANGE_ME
dev_num=CHANGE_ME
dev_max=CHANGE_ME
dev_vals=CHANGE_ME
# struct cred field offsets: uid, euid, fsuid and capability sets.
# cred_cap_eff is set in the 98260 section above and shared with 99491.
cred_uid=CHANGE_ME
cred_euid=CHANGE_ME
cred_fsuid=CHANGE_ME
cred_cap_inh=CHANGE_ME
cred_cap_prm=CHANGE_ME
cred_cap_bset=CHANGE_ME
cred_cap_amb=CHANGE_ME
