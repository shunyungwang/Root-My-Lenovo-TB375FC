# Root My Lenovo profile: Lenovo Tab Plus (TB375FC), kernel 6.1.172.
# Adding another device/kernel only needs a new .profile file here plus its
# ko-syms-<release>.txt symbol table; the app selects by uname -r.
id=tb375fc-6.1.172
device=Lenovo Tab Plus (TB375FC)
display_name=boot.img 6.1.172-android14-11
release=6.1.172-android14-11-g1c369adfa332-ab16037590
syms=ko-syms-6.1.172-android14-11-g1c369adfa332-ab16037590.txt
exploits=98260,99491
verified_98260=1
verified_99491=1

# CVE-2026-98260 (POSIX CPU timer UAF) offsets
timer_site=0xffffffc008192f80
timer_low21=0x192f80
task_site=0xffffffc0080aba1c
task_low21=0x0aba1c
cred_low21=0x0e4b4c
selinux_state=0xffffffc00a27c848
root_user=0xffffffc00a0505c0
init_user_ns=0xffffffc00a050330
init_groups=0xffffffc00a0518e0
init_ucounts=0xffffffc00a051e48
timer_alloc=0x108

# CVE-2026-99491 (Wacom HID UAF) offsets
site_slide_input=0xffffffc008a88600
site_cred=0xffffffc0080e4b4c
site_paranoid=0xffffffc00a02b3bc
addr_selinux_state=0xffffffc00a27c848
addr_kptr_restrict=0xffffffc00a03ce78
addr_kdp_enable=0
addr_creds_hash=0
input_dev_req=1608
input_dev_alloc=2048
cred_req=176
cred_alloc=192
signal_struct_size=704
dev_evbit=0x28
dev_swbit=0xc8
dev_swstate=0x1d0
dev_num=0x5f0
dev_max=0x5f4
dev_vals=0x5f8
cred_uid=0x4
cred_euid=0x14
cred_fsuid=0x1c
cred_cap_inh=0x28
cred_cap_prm=0x30
cred_cap_eff=0x38
cred_cap_bset=0x40
cred_cap_amb=0x48
