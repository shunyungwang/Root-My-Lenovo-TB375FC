/*
 * SPDX-License-Identifier: MIT
 * Copyright (C) 2026 woshigenm <woshigenm@gmail.com>
 */

/*
 * ko_patch.c —— 在手机上为当前 boot 打 KernelSU 模块。
 *
 *   ko_patch <in.ko> <out.ko> <syms.txt> <slide_hex> <kernel_release>
 *
 * syms.txt 必须先有表头，之后每行 <name> 0x<link_addr>：
 *   # format: 1
 *   # kernel_release: <uname -r>
 *   # symbol_count: <N>
 * 运行时地址 = link_addr + slide。表头缺失、release 不等于
 * <kernel_release> 或条数不符时拒绝 patch。
 * 所有 SHN_UNDEF 且能在 syms.txt 找到的符号 -> SHN_ABS + 绝对地址。
 * vermagic = <kernel_release> + " SMP preempt mod_unload modversions aarch64"。
 *
 * 输入在触碰任何 section/relocation 之前先按 ELF64 little-endian 校验；
 * 畸形输入只打印 ERR=...（退出 1），不会产生输出文件。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SHN_ABS 0xFFF1
#define SHT_NOBITS 8
#define SHT_RELA 4

#define ELFCLASS64 2
#define ELFDATA2LSB 1
#define ELF_EHDR_SIZE 64u
#define ELF_SHDR_SIZE 64u
#define ELF_SYM_SIZE 24u
#define ELF_RELA_SIZE 24u

#define R_ADR_PREL_PG_HI21 275
#define R_LDST64_ABS_LO12_NC 286
#define R_ADD_ABS_LO12_NC 277
#define R_AARCH64_CALL26 283
#define AARCH64_NOP 0xd503201fu

struct sec {
    uint32_t name_off, type, link, info;
    uint64_t flags, addr, off, size, align, entsize;
};

struct elf_file {
    uint8_t *data;
    size_t len;
    uint64_t shoff;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
    struct sec *secs;
    const uint8_t *shstr;
    size_t shstr_size;
};

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wr64(uint8_t *p, uint64_t v)
{
    wr32(p, (uint32_t)v);
    wr32(p + 4, (uint32_t)(v >> 32));
}

static int range_ok64(uint64_t len, uint64_t off, uint64_t size)
{
    return off <= len && size <= len - off;
}

static void set_err(char *err, size_t errlen, const char *msg)
{
    snprintf(err, errlen, "%s", msg);
}

static uint8_t *read_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)n);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_len = (size_t)n;
    return buf;
}

/* NUL-terminated string inside [blob, blob+len), or NULL if out of bounds. */
static const char *safe_str(const uint8_t *blob, size_t len, uint64_t off)
{
    if (!blob || off >= (uint64_t)len)
        return NULL;
    if (!memchr(blob + (size_t)off, 0, len - (size_t)off))
        return NULL;
    return (const char *)(blob + (size_t)off);
}

static int section_name_is(const struct elf_file *ef, const struct sec *s,
                           const char *want)
{
    const char *n = safe_str(ef->shstr, ef->shstr_size, s->name_off);

    return n && strcmp(n, want) == 0;
}

/*
 * Parse and validate an ELF64 little-endian object.  All section offsets are
 * checked here so later stages never dereference out-of-range data.
 */
static int elf_parse(uint8_t *data, size_t len, struct elf_file *ef,
                     char *err, size_t errlen)
{
    uint64_t shoff;
    uint16_t shentsize, shnum, shstrndx;
    struct sec *secs;
    unsigned i;

    memset(ef, 0, sizeof *ef);
    if (len < ELF_EHDR_SIZE) {
        set_err(err, errlen, "elf_too_small");
        return -1;
    }
    if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        set_err(err, errlen, "elf_magic");
        return -1;
    }
    if (data[4] != ELFCLASS64) {
        set_err(err, errlen, "elf_not_64bit");
        return -1;
    }
    if (data[5] != ELFDATA2LSB) {
        set_err(err, errlen, "elf_not_little_endian");
        return -1;
    }

    shoff = rd64(data + 0x28);
    shentsize = rd16(data + 0x3a);
    shnum = rd16(data + 0x3c);
    shstrndx = rd16(data + 0x3e);

    if (shentsize != ELF_SHDR_SIZE) {
        set_err(err, errlen, "elf_shentsize");
        return -1;
    }
    if (shnum == 0) {
        set_err(err, errlen, "elf_no_sections");
        return -1;
    }
    if (shoff > (uint64_t)len ||
        (uint64_t)shnum * shentsize > (uint64_t)len - shoff) {
        set_err(err, errlen, "elf_section_table_bounds");
        return -1;
    }
    if (shstrndx >= shnum) {
        set_err(err, errlen, "elf_shstrndx");
        return -1;
    }

    secs = calloc(shnum, sizeof *secs);
    if (!secs) {
        set_err(err, errlen, "elf_oom");
        return -1;
    }
    for (i = 0; i < shnum; i++) {
        const uint8_t *p = data + shoff + (uint64_t)i * shentsize;

        secs[i].name_off = rd32(p + 0);
        secs[i].type = rd32(p + 4);
        secs[i].flags = rd64(p + 8);
        secs[i].addr = rd64(p + 16);
        secs[i].off = rd64(p + 24);
        secs[i].size = rd64(p + 32);
        secs[i].link = rd32(p + 40);
        secs[i].info = rd32(p + 44);
        secs[i].align = rd64(p + 48);
        secs[i].entsize = rd64(p + 56);
    }

    /* Every backed section must lie inside the file. */
    for (i = 0; i < shnum; i++) {
        if (secs[i].type == SHT_NOBITS)
            continue;
        if (!range_ok64((uint64_t)len, secs[i].off, secs[i].size)) {
            free(secs);
            set_err(err, errlen, "elf_section_bounds");
            return -1;
        }
    }
    if (secs[shstrndx].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, secs[shstrndx].off,
                    secs[shstrndx].size)) {
        free(secs);
        set_err(err, errlen, "elf_shstr_bounds");
        return -1;
    }

    ef->data = data;
    ef->len = len;
    ef->shoff = shoff;
    ef->shentsize = shentsize;
    ef->shnum = shnum;
    ef->shstrndx = shstrndx;
    ef->secs = secs;
    ef->shstr = data + secs[shstrndx].off;
    ef->shstr_size = (size_t)secs[shstrndx].size;
    return 0;
}

/* Locate .symtab plus the string table it links to, and validate both. */
static int find_symtab(struct elf_file *ef, int *sym_idx, int *str_idx,
                       char *err, size_t errlen)
{
    int si = -1, ti;

    for (int i = 0; i < (int)ef->shnum; i++) {
        if (section_name_is(ef, &ef->secs[i], ".symtab")) {
            si = i;
            break;
        }
    }
    if (si < 0) {
        set_err(err, errlen, "no_symtab");
        return -1;
    }
    if (ef->secs[si].type == SHT_NOBITS) {
        set_err(err, errlen, "symtab_bounds");
        return -1;
    }
    if (ef->secs[si].entsize != ELF_SYM_SIZE) {
        set_err(err, errlen, "symtab_entsize");
        return -1;
    }
    if (ef->secs[si].link >= ef->shnum) {
        set_err(err, errlen, "symtab_link");
        return -1;
    }
    ti = (int)ef->secs[si].link;
    if (ef->secs[ti].type == SHT_NOBITS ||
        !range_ok64((uint64_t)ef->len, ef->secs[ti].off,
                    ef->secs[ti].size)) {
        set_err(err, errlen, "strtab_bounds");
        return -1;
    }
    *sym_idx = si;
    *str_idx = ti;
    return 0;
}

/* 返回 0 成功 */
static int patch_symbols(uint8_t *data, size_t len, const char *syms_path,
                         uint64_t slide, const char *kernel_release,
                         int *patched_out, int *missing_out,
                         char *err, size_t errlen)
{
    struct elf_file ef;
    int sym_idx, str_idx, rc = -1;
    int patched = 0, missing = 0;
    int hdr_format = -1, hdr_count = -1, hdr_release_seen = 0, parsed = 0;
    char hdr_release[160] = {0};
    FILE *sf = NULL;
    char line[512];
    const struct sec *symtab;
    const struct sec *strtab;
    const uint8_t *str_data;
    size_t count;

    if (elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    if (find_symtab(&ef, &sym_idx, &str_idx, err, errlen) != 0)
        goto out;

    symtab = &ef.secs[sym_idx];
    strtab = &ef.secs[str_idx];
    str_data = data + strtab->off;
    count = (size_t)(symtab->size / ELF_SYM_SIZE);

    sf = fopen(syms_path, "r");
    if (!sf) {
        set_err(err, errlen, "syms_read");
        goto out;
    }
    while (fgets(line, sizeof line, sf)) {
        char name[256];
        unsigned long long link;

        if (line[0] == '#') {
            char key[32], val[160];

            if (sscanf(line, "# %31[a-z_]: %159s", key, val) == 2) {
                if (!strcmp(key, "format"))
                    hdr_format = atoi(val);
                else if (!strcmp(key, "kernel_release")) {
                    snprintf(hdr_release, sizeof hdr_release, "%s", val);
                    hdr_release_seen = 1;
                } else if (!strcmp(key, "symbol_count"))
                    hdr_count = (int)strtol(val, NULL, 10);
            }
            continue;
        }
        if (sscanf(line, "%255s %llx", name, &link) != 2)
            continue;
        parsed++;
        uint64_t addr = (uint64_t)link + slide;

        for (size_t i = 1; i < count; i++) {
            uint8_t *e = data + symtab->off + (uint64_t)i * ELF_SYM_SIZE;
            const char *sn;

            if (rd16(e + 6) != 0)
                continue;
            sn = safe_str(str_data, (size_t)strtab->size, rd32(e + 0));
            if (!sn || strcmp(sn, name) != 0)
                continue;
            wr16(e + 6, SHN_ABS);
            wr64(e + 8, addr);
            patched++;
            break;
        }
    }

    /* 表头必须完整且与运行内核一致；旧格式或错配表直接失败，避免用错
     * link 地址 patch 出可加载但引用错误的内核模块。 */
    if (hdr_format != 1 || !hdr_release_seen || hdr_count < 0) {
        set_err(err, errlen, "syms_header");
        goto out;
    }
    if (strcmp(hdr_release, kernel_release) != 0) {
        set_err(err, errlen, "syms_release");
        goto out;
    }
    if (hdr_count != parsed) {
        set_err(err, errlen, "syms_count");
        goto out;
    }

    /* 统计仍未定义的符号，并印出名称方便补齐符号表 */
    for (size_t i = 1; i < count; i++) {
        const uint8_t *e = data + symtab->off + (uint64_t)i * ELF_SYM_SIZE;

        if (rd16(e + 6) == 0 && rd32(e + 0) != 0) {
            const char *sn = safe_str(str_data, (size_t)strtab->size,
                                      rd32(e + 0));

            missing++;
            if (sn)
                printf("MISSING_SYM=%s\n", sn);
        }
    }

    *patched_out = patched;
    *missing_out = missing;
    rc = 0;

out:
    if (sf)
        fclose(sf);
    free(ef.secs);
    return rc;
}

/*
 * HOneClick 的 track_throne 补丁的等价实现：
 * 在 track_throne 内把引用 ksu_cred 的 "adrp x8, ksu_cred; ldr xN,[x8]"
 * 改成 "adrp x8, init_cred; add xN,x8,#0"，并把 LDR 的 LO12 重定位类型改成
 * ADD_ABS_LO12_NC；然后追加 init_cred 未定义符号给后面的 syms.txt 解析。
 * 这样 manager 的 track_throne 用 init_cred（uid 0/满能力）读包列表，
 * 不会因为 manager 签名/ksu_cred 识别失败而显示“未安装”。
 *
 * realloc 可能搬移整个 buffer：所有指针都在每次 realloc 之后按偏移重新
 * 计算，成功后才把新指针交还给调用者。
 */
static int patch_track_throne(uint8_t **pdata, size_t *plen,
                              char *err, size_t errlen)
{
    uint8_t *data = *pdata;
    size_t len = *plen;
    struct elf_file ef;
    int sym_i = -1, str_i = -1, text_i = -1, rela_i = -1;
    int track_idx = -1, ksu_idx = -1, already = 0;
    uint64_t track_val = 0, track_size = 0;
    uint64_t track_end;
    uint64_t adrp_off = UINT64_MAX, ldr_off = UINT64_MAX;
    uint32_t adrp_type = 0;
    size_t relcount, relentsize, old_str_size, old_sym_size, new_sym_index;
    int patched = 0;

    if (elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;

    for (int i = 0; i < (int)ef.shnum; i++) {
        const char *n = safe_str(ef.shstr, ef.shstr_size,
                                 ef.secs[i].name_off);

        if (!n)
            continue;
        if (!strcmp(n, ".symtab"))
            sym_i = i;
        else if (!strcmp(n, ".strtab"))
            str_i = i;
        else if (!strcmp(n, ".text"))
            text_i = i;
        else if (!strcmp(n, ".rela.text"))
            rela_i = i;
    }
    if (sym_i < 0 || str_i < 0 || text_i < 0) {
        printf("TRACK_THRONE=absent\n");
        free(ef.secs);
        return 0;
    }
    if (rela_i < 0) {
        /* 5.15/CFI modules can put the track_throne relocations in
         * .rela.text.__cfi_check_fail (sh_info points at .text). */
        for (int i = 0; i < (int)ef.shnum; i++) {
            if (ef.secs[i].type == SHT_RELA &&
                ef.secs[i].info == (uint32_t)text_i) {
                rela_i = i;
                break;
            }
        }
    }
    if (rela_i < 0) {
        printf("TRACK_THRONE=absent\n");
        free(ef.secs);
        return 0;
    }

    if (ef.secs[sym_i].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, ef.secs[sym_i].off,
                    ef.secs[sym_i].size)) {
        set_err(err, errlen, "symtab_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[sym_i].entsize != ELF_SYM_SIZE) {
        set_err(err, errlen, "symtab_entsize");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[sym_i].link >= ef.shnum) {
        set_err(err, errlen, "symtab_link");
        free(ef.secs);
        return -1;
    }
    /* symtab->link 才是符号名的真实字符串表。 */
    str_i = (int)ef.secs[sym_i].link;
    if (ef.secs[str_i].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, ef.secs[str_i].off,
                    ef.secs[str_i].size)) {
        set_err(err, errlen, "strtab_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[text_i].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, ef.secs[text_i].off,
                    ef.secs[text_i].size)) {
        set_err(err, errlen, "text_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[rela_i].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, ef.secs[rela_i].off,
                    ef.secs[rela_i].size) ||
        ef.secs[rela_i].entsize != ELF_RELA_SIZE) {
        set_err(err, errlen, "rela_text_bounds");
        free(ef.secs);
        return -1;
    }

    old_str_size = (size_t)ef.secs[str_i].size;
    old_sym_size = (size_t)ef.secs[sym_i].size;

    for (size_t i = 1; i < old_sym_size / ELF_SYM_SIZE; i++) {
        const uint8_t *e = data + ef.secs[sym_i].off +
                           (uint64_t)i * ELF_SYM_SIZE;
        const char *sn = safe_str(data + ef.secs[str_i].off,
                                  old_str_size, rd32(e + 0));

        if (!sn)
            continue;
        if (!strcmp(sn, "track_throne")) {
            track_idx = (int)i;
            track_val = rd64(e + 8);
            track_size = rd64(e + 16);
        } else if (!strcmp(sn, "ksu_cred")) {
            ksu_idx = (int)i;
        } else if (!strcmp(sn, "init_cred")) {
            already = 1;
        }
    }
    if (already) {
        free(ef.secs);
        printf("TRACK_THRONE=already\n");
        return 0;
    }
    if (track_idx < 0 || ksu_idx < 0) {
        free(ef.secs);
        printf("TRACK_THRONE=absent\n");
        return 0;
    }

    {
        uint64_t span = track_size ? track_size : 0x1000;

        if (track_val > UINT64_MAX - span) {
            set_err(err, errlen, "track_range");
            free(ef.secs);
            return -1;
        }
        track_end = track_val + span;
    }

    relentsize = (size_t)ef.secs[rela_i].entsize;
    relcount = (size_t)(ef.secs[rela_i].size / relentsize);
    for (size_t i = 0; i < relcount; i++) {
        const uint8_t *r = data + ef.secs[rela_i].off + i * relentsize;
        uint64_t off = rd64(r + 0);
        uint64_t info = rd64(r + 8);
        uint32_t sym = (uint32_t)(info >> 32);
        uint32_t type = (uint32_t)(info & 0xffffffffu);

        if (sym != (uint32_t)ksu_idx || off < track_val || off >= track_end)
            continue;
        if (type == R_ADR_PREL_PG_HI21 && adrp_off == UINT64_MAX) {
            adrp_off = off;
            adrp_type = type;
        } else if ((type == R_LDST64_ABS_LO12_NC ||
                    type == R_ADD_ABS_LO12_NC) &&
                   ldr_off == UINT64_MAX) {
            ldr_off = off;
        }
    }
    if (adrp_off == UINT64_MAX || ldr_off == UINT64_MAX) {
        free(ef.secs);
        printf("TRACK_THRONE=no_reloc\n");
        return 0;
    }

    /* ldr xN,[x8]（imm12 必须为 0，后面才等价于 add xN,x8,#0）。 */
    if (ldr_off > ef.secs[text_i].size ||
        ef.secs[text_i].size - ldr_off < 4) {
        set_err(err, errlen, "ldr_out_of_bounds");
        free(ef.secs);
        return -1;
    }
    {
        uint32_t insn = rd32(data + ef.secs[text_i].off + ldr_off);
        uint32_t adrp_insn;
        uint32_t rd, rn;

        if ((insn & 0xFFC00000u) != 0xF9400000u ||
            (insn & 0x003FFC00u) != 0) {
            free(ef.secs);
            printf("TRACK_THRONE=bad_instr:%#x\n", insn);
            return 0;
        }
        rd = insn & 0x1F;
        rn = (insn >> 5) & 0x1F;
        if (adrp_off > ef.secs[text_i].size ||
            ef.secs[text_i].size - adrp_off < 4) {
            free(ef.secs);
            printf("TRACK_THRONE=bad_adrp\n");
            return 0;
        }
        adrp_insn = rd32(data + ef.secs[text_i].off + adrp_off);
        /* The LDR base must be the register ADRP loaded, otherwise the
         * ADD rewrite would read an unrelated register. */
        if ((adrp_insn & 0x9F000000u) != 0x90000000u ||
            (adrp_insn & 0x1Fu) != rn) {
            free(ef.secs);
            printf("TRACK_THRONE=bad_adrp:%#x\n", adrp_insn);
            return 0;
        }

        /* 追加 init_cred 名字到 .strtab 的副本，并更新 section header。 */
        {
            size_t new_str_off = *plen;
            size_t add = old_str_size + 10;
            uint8_t *grown;
            uint8_t *sh;

            if (add < old_str_size || new_str_off > SIZE_MAX - add) {
                set_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            grown = realloc(data, new_str_off + add);
            if (!grown) {
                set_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            data = grown;
            *pdata = data;
            *plen = new_str_off + add;
            memcpy(data + new_str_off, data + ef.secs[str_i].off,
                   old_str_size);
            memcpy(data + new_str_off + old_str_size, "init_cred", 9);
            data[new_str_off + old_str_size + 9] = 0;
            sh = data + ef.shoff + (uint64_t)str_i * ef.shentsize;
            wr64(sh + 24, new_str_off);
            wr64(sh + 32, old_str_size + 10);
        }

        /* 追加 init_cred (GLOBAL/UNDEF) 到 .symtab 的副本。 */
        {
            size_t new_sym_off = *plen;
            size_t add = old_sym_size + ELF_SYM_SIZE;
            uint8_t *grown;
            uint8_t *ne;
            uint8_t *sh;

            new_sym_index = old_sym_size / ELF_SYM_SIZE;
            if (add < old_sym_size || new_sym_off > SIZE_MAX - add) {
                set_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            grown = realloc(data, new_sym_off + add);
            if (!grown) {
                set_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            data = grown;
            *pdata = data;
            *plen = new_sym_off + add;
            memcpy(data + new_sym_off, data + ef.secs[sym_i].off,
                   old_sym_size);
            ne = data + new_sym_off + old_sym_size;
            memset(ne, 0, ELF_SYM_SIZE);
            wr32(ne + 0, (uint32_t)old_str_size); /* init_cred name offset */
            ne[4] = 1 << 4;                       /* GLOBAL / NOTYPE */
            wr16(ne + 6, 0);                      /* SHN_UNDEF */
            sh = data + ef.shoff + (uint64_t)sym_i * ef.shentsize;
            wr64(sh + 24, new_sym_off);
            wr64(sh + 32, old_sym_size + ELF_SYM_SIZE);
        }

        /* 改两条重定位指向新 init_cred，并把 LDR 改成 ADD。 */
        {
            uint32_t add_insn = 0x91000000u | (rn << 5) | rd;

            for (size_t i = 0; i < relcount; i++) {
                uint8_t *r = data + ef.secs[rela_i].off + i * relentsize;
                uint64_t off = rd64(r + 0);
                uint64_t info;

                if (off != adrp_off && off != ldr_off)
                    continue;
                info = rd64(r + 8);
                if (off == adrp_off) {
                    info = ((uint64_t)new_sym_index << 32) | adrp_type;
                } else {
                    info = ((uint64_t)new_sym_index << 32) |
                           R_ADD_ABS_LO12_NC;
                    wr32(data + ef.secs[text_i].off + ldr_off, add_insn);
                }
                wr64(r + 8, info);
                patched++;
            }
        }
        free(ef.secs);
        if (patched != 2) {
            printf("TRACK_THRONE=partial:%d\n", patched);
            return 0;
        }
        printf("TRACK_THRONE=patched track=%#llx adrp=%#llx ldr=%#llx rd=x%u\n",
               (unsigned long long)track_val, (unsigned long long)adrp_off,
               (unsigned long long)ldr_off, rd);
        return 0;
    }
}

static int patch_noenforce(uint8_t *data, size_t len, char *err,
                           size_t errlen)
{
    struct elf_file ef;
    int sym_i = -1, str_i = -1;
    int patched = 0, bad = 0;

    if (elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    if (find_symtab(&ef, &sym_i, &str_i, err, errlen) != 0) {
        free(ef.secs);
        printf("NOENFORCE=absent\n");
        return 0;
    }
    if (ef.secs[sym_i].size % ELF_SYM_SIZE != 0 ||
        ef.secs[sym_i].size / ELF_SYM_SIZE > UINT32_MAX) {
        free(ef.secs);
        set_err(err, errlen, "noenforce_symtab");
        return -1;
    }
    for (int si = 0; si < (int)ef.shnum; si++) {
        const struct sec *rela = &ef.secs[si];
        uint32_t target_i;
        const struct sec *target;
        size_t relcount;

        if (rela->type != SHT_RELA || rela->entsize != ELF_RELA_SIZE ||
            rela->size == 0)
            continue;
        if (rela->off > len || rela->size > len - rela->off)
            continue;
        target_i = rela->info;
        if (target_i >= ef.shnum)
            continue;
        target = &ef.secs[target_i];
        if (target->type == SHT_NOBITS || target->off > len ||
            target->size > len - target->off)
            continue;
        relcount = (size_t)(rela->size / ELF_RELA_SIZE);
        for (size_t ri = 0; ri < relcount; ri++) {
            uint8_t *r = data + rela->off + ri * ELF_RELA_SIZE;
            uint64_t off = rd64(r);
            uint64_t info = rd64(r + 8);
            uint32_t sym = (uint32_t)(info >> 32);
            uint32_t type = (uint32_t)(info & 0xffffffffu);
            const uint8_t *se;
            const char *name;
            uint32_t insn;

            if (type != R_AARCH64_CALL26 || sym == 0 ||
                sym >= ef.secs[sym_i].size / ELF_SYM_SIZE)
                continue;
            se = data + ef.secs[sym_i].off + (uint64_t)sym * ELF_SYM_SIZE;
            name = safe_str(data + ef.secs[str_i].off,
                            (size_t)ef.secs[str_i].size, rd32(se));
            if (!name || strcmp(name, "setenforce") != 0)
                continue;
            if (off > target->size || target->size - off < 4) {
                bad++;
                continue;
            }
            insn = rd32(data + target->off + off);
            if ((insn & 0xFC000000u) != 0x94000000u) {
                bad++;
                continue;
            }
            wr32(data + target->off + off, AARCH64_NOP);
            /* R_AARCH64_NONE: the loader must not apply the call again. */
            wr64(r + 8, 0);
            wr64(r + 16, 0);
            patched++;
        }
    }
    free(ef.secs);
    if (patched)
        printf("NOENFORCE=patched count=%d\n", patched);
    else
        printf("NOENFORCE=absent%s\n", bad ? " bad_reloc" : "");
    return 0;
}

static int patch_vermagic(uint8_t **pdata, size_t *plen, const char *magic,
                          char *err, size_t errlen)
{
    uint8_t *data = *pdata;
    size_t len = *plen;
    struct elf_file ef;
    int idx = -1;
    size_t old_off, old_size, magic_len, new_size, new_off, i;
    uint8_t *blob, *grown;

    if (elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    for (int s = 0; s < (int)ef.shnum; s++) {
        if (section_name_is(&ef, &ef.secs[s], ".modinfo")) {
            idx = s;
            break;
        }
    }
    if (idx < 0) {
        set_err(err, errlen, "no_modinfo");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[idx].type == SHT_NOBITS ||
        !range_ok64((uint64_t)len, ef.secs[idx].off, ef.secs[idx].size)) {
        set_err(err, errlen, "modinfo_bounds");
        free(ef.secs);
        return -1;
    }

    old_off = (size_t)ef.secs[idx].off;
    old_size = (size_t)ef.secs[idx].size;
    magic_len = strlen(magic);
    if (magic_len > SIZE_MAX - 10 || old_size > SIZE_MAX - 10 - magic_len) {
        set_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    new_size = old_size + 10 + magic_len; /* "vermagic=" + magic + NUL */
    blob = malloc(new_size);
    if (!blob) {
        set_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    memcpy(blob, data + old_off, old_size);
    /* 旧 vermagic= -> zermagic= */
    for (i = 0; i + 9 <= old_size; i++) {
        if (memcmp(blob + i, "vermagic=", 9) == 0)
            memcpy(blob + i, "zermagic=", 9);
    }
    memcpy(blob + old_size, "vermagic=", 9);
    memcpy(blob + old_size + 9, magic, magic_len);
    blob[old_size + 9 + magic_len] = 0;

    new_off = len;
    if (new_off > SIZE_MAX - new_size) {
        free(blob);
        set_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    grown = realloc(data, new_off + new_size);
    if (!grown) {
        free(blob);
        set_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    data = grown;
    *pdata = data;
    memcpy(data + new_off, blob, new_size);
    *plen = new_off + new_size;
    {
        uint8_t *hdr = data + ef.shoff + (uint64_t)idx * ef.shentsize;

        wr64(hdr + 24, new_off);
        wr64(hdr + 32, new_size);
    }
    free(blob);
    free(ef.secs);
    return 0;
}

/*
 * YukiSU v1.9+ ksud has no "debug extract-binary".  Its embedded LKM assets
 * are stored as one solid XZ pack in .rodata.  These helpers copy the exact
 * XZ stream and split the decompressed pack into the module matching the
 * running kernel's major.minor (for example 6.1).
 */
static uint32_t yk_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(c & 1u));
    }
    return ~c;
}

int ko_yukisu_xz(const char *in_path, const char *out_path)
{
    static const uint8_t magic[6] = { 0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00 };
    size_t len = 0, off = SIZE_MAX, end = 0;
    uint8_t *data = read_all(in_path, &len);
    FILE *f;

    if (!data) {
        printf("YUKISU_XZ=ERR read\n");
        return 1;
    }
    for (size_t i = 0; i + 12 <= len; i++) {
        if (memcmp(data + i, magic, 6) == 0) {
            off = i;
            break;
        }
    }
    if (off == SIZE_MAX) {
        printf("YUKISU_XZ=ERR no_xz\n");
        free(data);
        return 1;
    }
    /* XZ footer: CRC32(4), backward size(4), stream flags(2), "YZ". */
    for (size_t p = off + 22; p + 2 <= len; p++) {
        if (data[p] == 'Y' && data[p + 1] == 'Z') {
            size_t f = p - 10;

            if (f >= off + 12 &&
                rd32(data + f) == yk_crc32(data + f + 4, 6) &&
                memcmp(data + f + 8, data + off + 6, 2) == 0) {
                end = p + 2;
                break;
            }
        }
    }
    if (end == 0)
        end = len;
    f = fopen(out_path, "wb");
    if (!f) {
        printf("YUKISU_XZ=ERR write:%d\n", errno);
        free(data);
        return 1;
    }
    if (fwrite(data + off, 1, end - off, f) != end - off || fclose(f) != 0) {
        unlink(out_path);
        printf("YUKISU_XZ=ERR write_failed\n");
        free(data);
        return 1;
    }
    printf("YUKISU_XZ=ok offset=%zu size=%zu\n", off, end - off);
    free(data);
    return 0;
}

static int yk_module_end(const uint8_t *data, size_t len, size_t pos,
                         size_t *end_out, const char **vermagic)
{
    uint64_t shoff, phoff;
    uint16_t shent, shnum, shstrndx, phent, phnum;
    size_t end, shstr_off, shstr_size;
    const uint8_t *shstr;

    *vermagic = NULL;
    if (pos + ELF_EHDR_SIZE > len)
        return -1;
    if (memcmp(data + pos, "\x7f" "ELF", 4) != 0 ||
        data[pos + 4] != ELFCLASS64 || data[pos + 5] != ELFDATA2LSB)
        return -1;
    shoff = rd64(data + pos + 0x28);
    shent = rd16(data + pos + 0x3a);
    shnum = rd16(data + pos + 0x3c);
    shstrndx = rd16(data + pos + 0x3e);
    if (shent != ELF_SHDR_SIZE || shnum == 0 || shstrndx >= shnum)
        return -1;
    if (shoff > len - pos || (uint64_t)shnum * shent > len - pos - shoff)
        return -1;
    end = pos + (size_t)shoff + (size_t)shnum * shent;
    phoff = rd64(data + pos + 0x20);
    phent = rd16(data + pos + 0x36);
    phnum = rd16(data + pos + 0x38);
    if (phent >= 56 && phnum && phoff <= len - pos &&
        (uint64_t)phnum * phent <= len - pos - phoff) {
        for (uint16_t i = 0; i < phnum; i++) {
            const uint8_t *p = data + pos + phoff + (uint64_t)i * phent;
            uint64_t off = rd64(p + 8), fsz = rd64(p + 32);

            if (off > len - pos || fsz > len - pos - off)
                return -1;
            if (pos + off + fsz > end)
                end = (size_t)(pos + off + fsz);
        }
    }
    for (uint16_t i = 1; i < shnum; i++) {
        const uint8_t *s = data + pos + shoff + (uint64_t)i * shent;
        uint32_t type = rd32(s + 4);
        uint64_t off = rd64(s + 24), sz = rd64(s + 32);

        if (type == SHT_NOBITS)
            continue;
        if (off > len - pos || sz > len - pos - off)
            return -1;
        if (pos + off + sz > end)
            end = (size_t)(pos + off + sz);
    }
    {
        const uint8_t *hs = data + pos + shoff + (uint64_t)shstrndx * shent;
        uint64_t off = rd64(hs + 24), sz = rd64(hs + 32);

        if (off > len - pos || sz > len - pos - off)
            return -1;
        shstr_off = pos + (size_t)off;
        shstr_size = (size_t)sz;
    }
    shstr = data + shstr_off;
    for (uint16_t i = 1; i < shnum; i++) {
        const uint8_t *s = data + pos + shoff + (uint64_t)i * shent;
        uint32_t n_off = rd32(s);
        const char *name;
        uint64_t off, sz;

        if (n_off >= shstr_size || !memchr(shstr + n_off, 0, shstr_size - n_off))
            continue;
        name = (const char *)(shstr + n_off);
        if (strcmp(name, ".modinfo") != 0)
            continue;
        off = rd64(s + 24);
        sz = rd64(s + 32);
        if (off > len - pos || sz > len - pos - off || sz > SIZE_MAX / 2)
            return -1;
        {
            const uint8_t *mi = data + pos + (size_t)off;
            size_t mlen = (size_t)sz;

            for (size_t k = 0; k + 9 <= mlen; k++) {
                if (memcmp(mi + k, "vermagic=", 9) == 0) {
                    size_t e = k + 9;

                    while (e < mlen && mi[e] != 0)
                        e++;
                    if (e < mlen)
                        *vermagic = (const char *)(mi + k + 9);
                    break;
                }
            }
        }
        break;
    }
    *end_out = end;
    return 0;
}

int ko_yukisu_split(const char *pack_path, const char *krel,
                    const char *out_path)
{
    uint8_t *data;
    size_t len = 0, pos = 0;
    char want[24];
    const char *d1, *d2;
    size_t wn;
    int modules = 0;

    data = read_all(pack_path, &len);
    if (!data) {
        printf("YUKISU_LKM=ERR read\n");
        return 1;
    }
    d1 = strchr(krel, '.');
    if (!d1) {
        free(data);
        printf("YUKISU_LKM=ERR bad_release\n");
        return 1;
    }
    d2 = strchr(d1 + 1, '.');
    wn = d2 ? (size_t)(d2 - krel) : strlen(krel);
    if (wn == 0 || wn >= sizeof want) {
        free(data);
        printf("YUKISU_LKM=ERR bad_release\n");
        return 1;
    }
    memcpy(want, krel, wn);
    want[wn] = 0;

    while (pos < len) {
        size_t end = 0;
        const char *vm = NULL;

        if (yk_module_end(data, len, pos, &end, &vm) != 0) {
            printf("YUKISU_LKM=ERR bad_pack at=%zu\n", pos);
            free(data);
            return 1;
        }
        if (vm && strncmp(vm, want, wn) == 0 && vm[wn] == '.') {
            FILE *f = fopen(out_path, "wb");
            size_t wr;
            int cerr;

            if (!f) {
                printf("YUKISU_LKM=ERR write:%d\n", errno);
                free(data);
                return 1;
            }
            wr = fwrite(data + pos, 1, end - pos, f);
            cerr = fclose(f);
            if (wr != end - pos || cerr != 0) {
                unlink(out_path);
                printf("YUKISU_LKM=ERR write_failed\n");
                free(data);
                return 1;
            }
            printf("YUKISU_LKM=ok kmi=%s size=%zu\n", want, end - pos);
            free(data);
            return 0;
        }
        pos = end;
        modules++;
    }
    free(data);
    printf("YUKISU_LKM=ERR no_match krel=%s modules=%d\n", krel, modules);
    return 1;
}

int main(int argc, char **argv)
{
    char err[64];
    char vermagic[512];
    size_t len = 0;
    uint8_t *data;
    uint64_t slide;
    int patched = 0, missing = 0;
    char *tmp;
    size_t tmp_len;
    FILE *out;
    size_t put;
    int werr = 0;

    if (argc != 6) {
        fprintf(stderr, "usage: %s <in.ko> <out.ko> <syms.txt> <slide_hex> <vermagic>\n", argv[0]);
        return 2;
    }
    data = read_all(argv[1], &len);
    if (!data) { printf("ERR=read:%d\n", errno); return 1; }
    slide = strtoull(argv[4], NULL, 0);

    if (patch_track_throne(&data, &len, err, sizeof err) != 0) {
        printf("ERR=track_throne:%s\n", err);
        free(data);
        return 1;
    }

    if (patch_noenforce(data, len, err, sizeof err) != 0) {
        printf("ERR=noenforce:%s\n", err);
        free(data);
        return 1;
    }

    if (patch_symbols(data, len, argv[3], slide, argv[5], &patched, &missing,
                      err, sizeof err) != 0) {
        printf("ERR=symbols:%s\n", err);
        free(data);
        return 1;
    }

    snprintf(vermagic, sizeof vermagic,
             "%s SMP preempt mod_unload modversions aarch64", argv[5]);
    if (patch_vermagic(&data, &len, vermagic, err, sizeof err) != 0) {
        printf("ERR=vermagic:%s\n", err);
        free(data);
        return 1;
    }

    /* 先写临时文件，全部成功后才 rename，失败时不发布半成品。 */
    tmp_len = strlen(argv[2]) + 32;
    tmp = malloc(tmp_len);
    if (!tmp) {
        printf("ERR=write:%d\n", ENOMEM);
        free(data);
        return 1;
    }
    snprintf(tmp, tmp_len, "%s.tmp.%ld", argv[2], (long)getpid());
    out = fopen(tmp, "wb");
    if (!out) {
        int e = errno;

        printf("ERR=write:%d\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    put = fwrite(data, 1, len, out);
    if (put != len)
        werr = EIO;
    if (fclose(out) != 0 && werr == 0)
        werr = errno;
    if (werr != 0) {
        unlink(tmp);
        printf("ERR=write:%d\n", werr);
        free(tmp);
        free(data);
        return 1;
    }
    if (rename(tmp, argv[2]) != 0) {
        int e = errno;

        unlink(tmp);
        printf("ERR=write:%d\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    free(tmp);
    free(data);
    printf("PATCHED=%d MISSING=%d VERMAGIC=%s\n", patched, missing, vermagic);
    return 0;
}
