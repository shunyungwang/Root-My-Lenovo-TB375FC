#ifndef LENOVO_PROFILE_H
#define LENOVO_PROFILE_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

struct lenovo_profile {
    char release[256];
    unsigned long long site_slide_input;
    unsigned long long site_cred;
    unsigned long long site_paranoid;
    unsigned long long addr_selinux_state;
    unsigned long long addr_kptr_restrict;
    unsigned long long addr_kdp_enable;
    unsigned long long addr_creds_hash;
    unsigned long long input_dev_req;
    unsigned long long input_dev_alloc;
    unsigned long long cred_req;
    unsigned long long cred_alloc;
    unsigned long long signal_struct_size;
    unsigned int dev_evbit;
    unsigned int dev_swbit;
    unsigned int dev_swstate;
    unsigned int dev_num;
    unsigned int dev_max;
    unsigned int dev_vals;
    unsigned int cred_uid;
    unsigned int cred_euid;
    unsigned int cred_fsuid;
    unsigned int cred_cap_inh;
    unsigned int cred_cap_prm;
    unsigned int cred_cap_eff;
    unsigned int cred_cap_bset;
    unsigned int cred_cap_amb;
};

static struct lenovo_profile g_prof;

static inline void lenovo_profile_set_defaults(void) {
    memset(&g_prof, 0, sizeof(g_prof));
    strncpy(g_prof.release, LENOVO_DEFAULT_RELEASE, sizeof(g_prof.release) - 1);
    g_prof.site_slide_input = SITE_SLIDE_INPUT_DEF;
    g_prof.site_cred = SITE_CRED_DEF;
    g_prof.site_paranoid = SITE_PARANOID_DEF;
    g_prof.addr_selinux_state = ADDR_SELINUX_STATE_DEF;
    g_prof.addr_kptr_restrict = ADDR_KPTR_RESTRICT_DEF;
    g_prof.addr_kdp_enable = ADDR_KDP_ENABLE_DEF;
    g_prof.addr_creds_hash = ADDR_CREDS_HASH_DEF;
    g_prof.input_dev_req = INPUT_DEV_REQ_DEF;
    g_prof.input_dev_alloc = INPUT_DEV_ALLOC_DEF;
    g_prof.cred_req = CRED_REQ_DEF;
    g_prof.cred_alloc = CRED_ALLOC_DEF;
    g_prof.signal_struct_size = SIGNAL_STRUCT_SIZE_DEF;
    g_prof.dev_evbit = DEV_EVBIT_DEF;
    g_prof.dev_swbit = DEV_SWBIT_DEF;
    g_prof.dev_swstate = DEV_SWSTATE_DEF;
    g_prof.dev_num = DEV_NUM_DEF;
    g_prof.dev_max = DEV_MAX_DEF;
    g_prof.dev_vals = DEV_VALS_DEF;
    g_prof.cred_uid = CRED_UID_DEF;
    g_prof.cred_euid = CRED_EUID_DEF;
    g_prof.cred_fsuid = CRED_FSUID_DEF;
    g_prof.cred_cap_inh = CRED_CAP_INH_DEF;
    g_prof.cred_cap_prm = CRED_CAP_PRM_DEF;
    g_prof.cred_cap_eff = CRED_CAP_EFF_DEF;
    g_prof.cred_cap_bset = CRED_CAP_BSET_DEF;
    g_prof.cred_cap_amb = CRED_CAP_AMB_DEF;
}

static inline unsigned long long lenovo_parse_ull(const char *v) {
    return strtoull(v, NULL, 0);
}

static inline int lenovo_profile_complete(void) {
    return g_prof.release[0] && g_prof.site_slide_input && g_prof.site_cred &&
           g_prof.site_paranoid && g_prof.addr_selinux_state &&
           g_prof.addr_kptr_restrict && g_prof.input_dev_req &&
           g_prof.input_dev_alloc && g_prof.cred_req && g_prof.cred_alloc &&
           g_prof.signal_struct_size && g_prof.dev_evbit && g_prof.dev_swbit &&
           g_prof.dev_max && g_prof.dev_vals && g_prof.cred_uid &&
           g_prof.cred_euid && g_prof.cred_fsuid && g_prof.cred_cap_eff;
}

static inline int lenovo_profile_load(const char *path) {
    FILE *f = fopen(path, "r");
    char line[512];
    if (!f) return -1;
    memset(&g_prof, 0, sizeof(g_prof));
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        char *k, *v, *ke, *ve;
        if (!eq || line[0] == '#') continue;
        *eq = 0;
        k = line;
        v = eq + 1;
        while (*k && isspace((unsigned char)*k)) k++;
        ke = k + strlen(k); while (ke > k && isspace((unsigned char)ke[-1])) *--ke = 0;
        while (*v && isspace((unsigned char)*v)) v++;
        ve = v + strlen(v); while (ve > v && isspace((unsigned char)ve[-1])) *--ve = 0;
        if (!*k) continue;
        if (strcmp(k, "release") == 0) {
            memset(g_prof.release, 0, sizeof(g_prof.release));
            strncpy(g_prof.release, v, sizeof(g_prof.release) - 1);
        }
        else if (strcmp(k, "site_slide_input") == 0) g_prof.site_slide_input = lenovo_parse_ull(v);
        else if (strcmp(k, "site_cred") == 0) g_prof.site_cred = lenovo_parse_ull(v);
        else if (strcmp(k, "site_paranoid") == 0) g_prof.site_paranoid = lenovo_parse_ull(v);
        else if (strcmp(k, "addr_selinux_state") == 0) g_prof.addr_selinux_state = lenovo_parse_ull(v);
        else if (strcmp(k, "addr_kptr_restrict") == 0) g_prof.addr_kptr_restrict = lenovo_parse_ull(v);
        else if (strcmp(k, "addr_kdp_enable") == 0) g_prof.addr_kdp_enable = lenovo_parse_ull(v);
        else if (strcmp(k, "addr_creds_hash") == 0) g_prof.addr_creds_hash = lenovo_parse_ull(v);
        else if (strcmp(k, "input_dev_req") == 0) g_prof.input_dev_req = lenovo_parse_ull(v);
        else if (strcmp(k, "input_dev_alloc") == 0) g_prof.input_dev_alloc = lenovo_parse_ull(v);
        else if (strcmp(k, "cred_req") == 0) g_prof.cred_req = lenovo_parse_ull(v);
        else if (strcmp(k, "cred_alloc") == 0) g_prof.cred_alloc = lenovo_parse_ull(v);
        else if (strcmp(k, "signal_struct_size") == 0) g_prof.signal_struct_size = lenovo_parse_ull(v);
        else if (strcmp(k, "dev_evbit") == 0) g_prof.dev_evbit = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "dev_swbit") == 0) g_prof.dev_swbit = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "dev_swstate") == 0) g_prof.dev_swstate = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "dev_num") == 0) g_prof.dev_num = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "dev_max") == 0) g_prof.dev_max = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "dev_vals") == 0) g_prof.dev_vals = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_uid") == 0) g_prof.cred_uid = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_euid") == 0) g_prof.cred_euid = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_fsuid") == 0) g_prof.cred_fsuid = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_cap_inh") == 0) g_prof.cred_cap_inh = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_cap_prm") == 0) g_prof.cred_cap_prm = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_cap_eff") == 0) g_prof.cred_cap_eff = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_cap_bset") == 0) g_prof.cred_cap_bset = (unsigned)lenovo_parse_ull(v);
        else if (strcmp(k, "cred_cap_amb") == 0) g_prof.cred_cap_amb = (unsigned)lenovo_parse_ull(v);
    }
    fclose(f);
    return lenovo_profile_complete() ? 0 : -1;
}
#endif
