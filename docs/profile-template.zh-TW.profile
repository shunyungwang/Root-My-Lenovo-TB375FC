# Root My Lenovo 核心設定檔範本（繁體中文）。
#
# 本檔案僅供文件參考，不會打包進 APK。
# 請複製為 app/assets/profiles/<id>.profile，取代所有 CHANGE_ME 值，
# 並把 syms= 指定的符號表放進 app/assets/。
# 如何從 boot.img 取得各個值，請見 docs/PROFILE_GUIDE.zh-TW.md。
#
# 格式規則：
# - 每行一個 key=value；註解（#）必須單獨成行
# - 數值可使用十進位或 0x 十六進位
# - 位址是 boot.img 的連結時期 VA（不是執行時加上 KASLR 位移後的位址）
# - release 必須與 `uname -r` 完全相同
# - 必填偏移缺漏、無效或為 0 時，C 漏洞程式會拒絕執行；沒有寫死的預設值
# - 未知鍵會被忽略

# ---- 識別欄位（App 與 run.sh 讀取）----
# 設定檔唯一 id；請與檔名去掉 .profile 後相同。
id=CHANGE_ME-id
# 顯示在「關於」對話框的裝置名稱。
device=CHANGE_ME device name
# 顯示在狀態卡與「關於」對話框的標籤。
display_name=CHANGE_ME display name
# 目標核心上 `uname -r` 的完整輸出。
release=CHANGE_ME-uname-r
# app/assets/ 內的符號表檔名。留空時 run.sh 會改用
# ko-syms-<release>.txt。
syms=ko-syms-CHANGE_ME.txt
# 此設定檔支援的漏洞，以逗號分隔：98260、99491 或兩者。
# 若某漏洞的偏移尚未移植或不想支援，請從清單移除。
exploits=98260,99491
# 驗證旗標：0 = 未實機驗證（App 執行前會警告），
# 1 = 已在此裝置驗證。請在實機測試成功後才設為 1。
verified_98260=0
verified_99491=0

# ---- CVE-2026-98260（POSIX CPU timer UAF）----
# do_timer_create 中 `bl kmem_cache_alloc` 下一條指令的連結時期 VA
# （計時器配置呼叫點返回位址）。
timer_site=CHANGE_ME
# timer_site & 0x1fffff。
timer_low21=CHANGE_ME
# dup_task_struct 中 `bl kmem_cache_alloc_node` 下一條指令的連結時期 VA
# （task_struct 配置呼叫點返回位址）。
task_site=CHANGE_ME
# task_site & 0x1fffff。
task_low21=CHANGE_ME
# prepare_creds 中 `bl kmem_cache_alloc` 返回位址的低 21 位元。
cred_low21=CHANGE_ME
# boot.img kallsyms 中的符號連結時期位址。
selinux_state=CHANGE_ME
root_user=CHANGE_ME
init_user_ns=CHANGE_ME
init_groups=CHANGE_ME
init_ucounts=CHANGE_ME
# sizeof(struct k_itimer)；計時器記錄的請求與配置大小。
timer_alloc=CHANGE_ME
# sizeof(struct cred) 請求大小與 slab 配置大小（兩種漏洞共用；
# 亦請見 99491 段落）。
cred_req=CHANGE_ME
cred_alloc=CHANGE_ME
# struct cred 中 cap_effective 的偏移（99491 也會使用）。
cred_cap_eff=CHANGE_ME

# ---- CVE-2026-99491（Wacom HID UAF）----
# input_allocate_device 中配置 input_dev 的 kmalloc 呼叫下一條指令的
# 連結時期 VA（KASLR slide 洩漏呼叫點）。
site_slide_input=CHANGE_ME
# prepare_creds 呼叫點返回位址的完整連結時期 VA（與上方 cred_low21
# 是同一個呼叫點）。
site_cred=CHANGE_ME
# sysctl_perf_event_paranoid 的連結時期符號位址。
site_paranoid=CHANGE_ME
# selinux_state 的連結時期符號位址（與 selinux_state 相同的 VA）。
addr_selinux_state=CHANGE_ME
# kptr_restrict 的連結時期符號位址。
addr_kptr_restrict=CHANGE_ME
# 選用的廠商保護位址；不存在時填 0（目前預設流程沒有使用）。
addr_kdp_enable=0
# 選用的廠商 defex／creds hash 基底位址；不存在時填 0（僅在非 0 時
# 使用）。
addr_creds_hash=0
# sizeof(struct input_dev) 請求大小與 kmalloc 配置大小。
input_dev_req=CHANGE_ME
input_dev_alloc=CHANGE_ME
# sizeof(struct signal_struct)；用於挑選 kcmp victim。
signal_struct_size=CHANGE_ME
# 偽造 input report 使用的 struct input_dev 欄位偏移。
dev_evbit=CHANGE_ME
dev_swbit=CHANGE_ME
dev_swstate=CHANGE_ME
dev_num=CHANGE_ME
dev_max=CHANGE_ME
dev_vals=CHANGE_ME
# struct cred 欄位偏移：uid、euid、fsuid 與 capability sets。
# cred_cap_eff 已在 98260 段落設定，由 99491 共用。
cred_uid=CHANGE_ME
cred_euid=CHANGE_ME
cred_fsuid=CHANGE_ME
cred_cap_inh=CHANGE_ME
cred_cap_prm=CHANGE_ME
cred_cap_bset=CHANGE_ME
cred_cap_amb=CHANGE_ME
