#include "core_probe_support.h"

static CpJavaFindings g_java = { 0 };
static CpAttestState g_attest = { 0 };
static char g_iso_snap[4096] = { 0 };
static char g_twin_snap[4096] = { 0 };
static char g_iso_crc[8192] = { 0 };
static char g_twin_crc[8192] = { 0 };

static volatile sig_atomic_t g_sigsys_flag = 0;
static int g_sigsys_armed = 0;

static void cp_on_sigsys(int sig)
{
    (void)sig;
    g_sigsys_flag = 1;
}

void cp_sigsys_arm_reset(void)
{
    if (!g_sigsys_armed) {
        signal(SIGSYS, cp_on_sigsys);
        g_sigsys_armed = 1;
    }
    g_sigsys_flag = 0;
}

int cp_sigsys_Consume(void)
{
    int v = (int)g_sigsys_flag;
    g_sigsys_flag = 0;
    return v;
}

void cp_set_java_findings(int xposed_cls, int lsposed_cls, int magisk_pkg, int ksu_pkg, int lsp_pkg,
                          int stack_lsp, int cl_lsp, int dex_lsp, int xp_meta, const char *pkgs)
{
    g_java.xposed_cls = xposed_cls;
    g_java.lsposed_cls = lsposed_cls;
    g_java.magisk_pkg = magisk_pkg;
    g_java.ksu_pkg = ksu_pkg;
    g_java.lsp_pkg = lsp_pkg;
    g_java.stack_lsp = stack_lsp;
    g_java.cl_lsp = cl_lsp;
    g_java.dex_lsp = dex_lsp;
    g_java.xp_meta = xp_meta;
    cp_set_str(g_java.pkgs, sizeof(g_java.pkgs), (pkgs != NULL) ? pkgs : "");
}

const CpJavaFindings *cp_java_findings(void)
{
    return &g_java;
}

void cp_set_attest_result(int tee_fail, int aosp_software, int keybox, const char *detail)
{
    g_attest.is_set = 1;
    g_attest.tee_fail = tee_fail;
    g_attest.aosp_software = aosp_software;
    g_attest.keybox = keybox;
    cp_set_str(g_attest.detail, sizeof(g_attest.detail), (detail != NULL) ? detail : "");
}

const CpAttestState *cp_attest_state(void)
{
    return &g_attest;
}

void cp_set_isolate_snap(const char *snap)
{
    cp_set_str(g_iso_snap, sizeof(g_iso_snap), (snap != NULL) ? snap : "");
}

const char *cp_isolate_snap(void)
{
    return g_iso_snap;
}

void cp_set_twin_snap(const char *snap)
{
    cp_set_str(g_twin_snap, sizeof(g_twin_snap), (snap != NULL) ? snap : "");
}

const char *cp_twin_snap(void)
{
    return g_twin_snap;
}

void cp_set_proc_crc(const char *iso_crc, const char *twin_crc)
{
    cp_set_str(g_iso_crc, sizeof(g_iso_crc), (iso_crc != NULL) ? iso_crc : "");
    cp_set_str(g_twin_crc, sizeof(g_twin_crc), (twin_crc != NULL) ? twin_crc : "");
}

const char *cp_iso_crc_blob(void)
{
    return g_iso_crc;
}

const char *cp_twin_crc_blob(void)
{
    return g_twin_crc;
}

int cp_snap_field(const char *snap, const char *key)
{
    char pat[64];
    const char *pos;
    if (snap == NULL || snap[0] == '\0' || key == NULL) {
        return -999;
    }
    snprintf(pat, sizeof(pat), "%s=", key);
    pos = strstr(snap, pat);
    if (pos == NULL) {
        return -999;
    }
    return atoi(pos + strlen(pat));
}

int cp_snap_str(const char *snap, const char *key, char *out, size_t cap)
{
    char pat[64];
    const char *pos;
    const char *start;
    size_t len;
    cp_init_detail(out, cap);
    if (snap == NULL || snap[0] == '\0' || key == NULL) {
        return 0;
    }
    snprintf(pat, sizeof(pat), "%s=", key);
    pos = strstr(snap, pat);
    if (pos == NULL) {
        return 0;
    }
    start = pos + strlen(pat);
    len = strcspn(start, " \r\n");
    if (len >= cap) {
        len = cap - 1U;
    }
    memcpy(out, start, len);
    out[len] = '\0';
    return (out[0] != '\0') ? 1 : 0;
}

typedef struct {
    unsigned int id, maj, minv;
    char fs[16];
    int ok;
} CpMountAnchor;

static CpMountAnchor cp_covering_anchor(const char *path, const char *mi)
{
    CpMountAnchor a;
    size_t best = 0U;
    const char *sp = mi;
    size_t plen = strlen(path);

    memset(&a, 0, sizeof(a));
    if (mi == NULL) {
        return a;
    }
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        unsigned int id = 0U, m = 0U, n = 0U;

        if (len >= sizeof(line)) len = sizeof(line) - 1U;
        memcpy(line, sp, len);
        line[len] = '\0';

        if (sscanf(line, "%u %*d %u:%u", &id, &m, &n) >= 3) {
            int field = 0;
            char mp[256];
            const char *p = line;
            mp[0] = '\0';
            while (*p != '\0') {
                const char *s;
                while (*p == ' ') ++p;
                s = p;
                while (*p != '\0' && *p != ' ') ++p;
                if (field == 4) {
                    size_t fl = (size_t)(p - s);
                    if (fl >= sizeof(mp)) fl = sizeof(mp) - 1U;
                    memcpy(mp, s, fl);
                    mp[fl] = '\0';
                    break;
                }
                ++field;
                if (*p != '\0') ++p;
            }
            if (mp[0] != '\0') {
                size_t mpl = strlen(mp);
                int match = (strcmp(mp, path) == 0) ||
                            (plen > mpl && strncmp(path, mp, mpl) == 0 &&
                             (strcmp(mp, "/") == 0 || path[mpl] == '/'));
                if (match && mpl >= best) {
                    const char *dash = strstr(line, " - ");
                    best = mpl;
                    a.id = id;
                    a.maj = m;
                    a.minv = n;
                    a.ok = 1;
                    a.fs[0] = '\0';
                    if (dash != NULL) {
                        (void)sscanf(dash + 3, "%15s", a.fs);
                    }
                }
            }
        }
        if (nl == NULL) break;
        sp = nl + 1;
    }
    return a;
}

void cp_mount_ns_pack(char *out, size_t cap)
{
    char *mi = cp_read_file_alloc("/proc/self/mountinfo", 256U * 1024U, NULL);
    char ns[96];
    ssize_t nr;
    CpMountAnchor apex, sys, vend;

    cp_init_detail(out, cap);
    memset(ns, 0, sizeof(ns));
    nr = readlink("/proc/self/ns/mnt", ns, sizeof(ns) - 1U);
    if (nr > 0) ns[nr] = '\0';

    apex = cp_covering_anchor("/apex", mi);
    sys = cp_covering_anchor("/system", mi);
    vend = cp_covering_anchor("/vendor", mi);
    if (mi != NULL) free(mi);

    cp_appendf(out, cap, "ns=%s apex=%u|%u:%u|%s system=%u|%u:%u|%s vendor=%u|%u:%u|%s",
               ns[0] ? ns : "-",
               apex.id, apex.maj, apex.minv, apex.ok ? (apex.fs[0] ? apex.fs : "?") : "none",
               sys.id, sys.maj, sys.minv, sys.ok ? (sys.fs[0] ? sys.fs : "?") : "none",
               vend.id, vend.maj, vend.minv, vend.ok ? (vend.fs[0] ? vend.fs : "?") : "none");
}

void cp_crc_report(char *out, size_t cap)
{
    char detail[CP_DETAIL_CAP];
    int hit;
    cp_init_detail(out, cap);
    cp_init_detail(detail, sizeof(detail));
    hit = probe_elf_crc(detail, sizeof(detail));
    cp_appendf(out, cap, "hit=%d %s", (hit == CP_HIT) ? 1 : 0, detail);
}

static int cp_status_int(const char *st, const char *key)
{
    const char *pos = strstr(st, key);
    if (pos == NULL) return -1;
    return atoi(pos + strlen(key));
}

void cp_iso_snapshot(char *out, size_t cap)
{
    static const char *const uxneed[] = { "magisk", "ksud", "zygisk", "lspd", "shamiko", "apatch", NULL };
    CpPathObs adb = cp_observe_path("/data/adb");
    CpPathObs mag = cp_observe_path("/data/adb/magisk");
    CpPathObs ksu = cp_observe_path("/data/adb/ksu");
    CpPathObs mods = cp_observe_path("/data/adb/modules");
    CpPathObs sha = cp_observe_path("/debug_ramdisk/shamiko/module.prop");
    CpPathObs su = cp_observe_path("/system/bin/su");
    char *maps = cp_read_file_alloc("/proc/self/maps", 256U * 1024U, NULL);
    int32_t ver = 0, result = 0, umount = 0, mgr = 0, r2 = 0, r3 = 0;
    int cookie = cp_ksuctl(CP_KSU_CMD_GET_VERSION, &ver, NULL, &result);
    char ux[256];
    char adb_n[96];
    int adb_ents;
    char se[256];
    char st[4096];
    int nnp_pr, sc_pr, nnp_st, sc_st;
    long nnp_raw, sc_raw;
    char ue_detail[CP_DETAIL_CAP];
    int unk = 0;
    const char *up, *mp;
    struct utsname u, ur;
    long urc, pgsz;
    unsigned long auxp;
    uint64_t iso_mrs = 0ULL;
    uint64_t iso_sys_midr = 0ULL;
    long long iso_libc_sz = -1LL;
    long long iso_art_sz = -1LL;
    long long iso_linker_sz = -1LL;
    char ns_pack[384];

    (void)cp_ksuctl(CP_KSU_CMD_UID_SHOULD_UMOUNT, &umount, NULL, &r2);
    (void)cp_ksuctl(CP_KSU_CMD_GET_MANAGER_UID, &mgr, NULL, &r3);
    cp_unix_hits(uxneed, ux, sizeof(ux));
    cp_set_str(adb_n, sizeof(adb_n), "-");
    adb_ents = cp_dir_ents("/data/adb", adb_n, sizeof(adb_n));
    (void)cp_read_file_buf("/proc/self/attr/current", se, sizeof(se));
    cp_trim_right(se);
    (void)cp_read_file_buf("/proc/self/status", st, sizeof(st));

    nnp_pr = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    nnp_raw = cp_svc5(SYS_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    sc_pr = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    sc_raw = cp_svc5(SYS_prctl, PR_GET_SECCOMP, 0, 0, 0, 0);
    nnp_st = cp_status_int(st, "NoNewPrivs:");
    sc_st = cp_status_int(st, "Seccomp:");

    cp_init_detail(ue_detail, sizeof(ue_detail));
    (void)probe_unknown_exec(ue_detail, sizeof(ue_detail));
    up = strstr(ue_detail, "unknown=");
    if (up != NULL) unk = atoi(up + 8);

    memset(&u, 0, sizeof(u));
    memset(&ur, 0, sizeof(ur));
    uname(&u);
    urc = cp_svc5(SYS_uname, (long)&ur, 0, 0, 0, 0);
    if (urc < 0L && urc >= -4095L) ur.release[0] = '\0';
    pgsz = sysconf(_SC_PAGESIZE);
    auxp = getauxval(AT_PAGESZ);

#if defined(__aarch64__)
    if ((getauxval(AT_HWCAP) & (1UL << 11)) != 0UL) {
        __asm__ volatile("mrs %0, midr_el1" : "=r"(iso_mrs));
        iso_mrs &= 0xFFFFFFFFULL;
    }
#endif
    {
        char mbuf_sys[64];
        if (cp_read_file_buf("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1",
                             mbuf_sys, sizeof(mbuf_sys)) > 0) {
            iso_sys_midr = (uint64_t)strtoull(mbuf_sys, NULL, 0) & 0xFFFFFFFFULL;
        }
    }
    {
        struct stat st_iso;
        if (stat("/apex/com.android.runtime/lib64/bionic/libc.so", &st_iso) == 0 ||
            stat("/system/lib64/libc.so", &st_iso) == 0) {
            iso_libc_sz = (long long)st_iso.st_size;
        }
        if (stat("/apex/com.android.art/lib64/libart.so", &st_iso) == 0 ||
            stat("/system/lib64/libart.so", &st_iso) == 0) {
            iso_art_sz = (long long)st_iso.st_size;
        }
        if (stat("/apex/com.android.runtime/bin/linker64", &st_iso) == 0 ||
            stat("/system/bin/linker64", &st_iso) == 0) {
            iso_linker_sz = (long long)st_iso.st_size;
        }
    }

    cp_init_detail(out, cap);
    cp_appendf(out, cap,
               "uid=%d tracer=%d su=%d adb_libc=%d/%d adb_sys=%d/%d adb_svc=%d/%d adb_denied=%d "
               "mag=%d mag_err=%d ksu=%d ksu_err=%d mods=%d mods_err=%d shamiko=%d "
               "adb_ents=%d adb_n=%s maps_magisk=%d maps_ksu=%d maps_lsp=%d "
               "ksu_cookie=%d ksu_ver=%d ksu_umount=%d ksu_mgr=%d unix=%s "
               "se=%s nnp_pr=%d nnp_raw=%ld nnp_st=%d sc_pr=%d sc_raw=%ld sc_st=%d unk=%d "
               "pagesz=%ld auxp=%lu uname=%s rawuname=%s "
               "iso_mrs=0x%08llx iso_sys_midr=0x%08llx "
               "iso_libc_sz=%lld iso_art_sz=%lld iso_linker_sz=%lld",
               (int)getuid(), cp_tracer_pid(), cp_obs_exists(&su),
               adb.libc_rc, adb.libc_err, adb.sys_rc, adb.sys_err, adb.svc_rc, adb.svc_err, cp_obs_denied(&adb),
               cp_obs_exists(&mag), mag.svc_err, cp_obs_exists(&ksu), ksu.svc_err,
               cp_obs_exists(&mods), mods.svc_err, cp_obs_exists(&sha),
               adb_ents, adb_n,
               (maps != NULL && cp_blob_has_ci(maps, "magisk")) ? 1 : 0,
               (maps != NULL && (cp_blob_has_ci(maps, "kernelsu") || cp_blob_has_ci(maps, "ksud"))) ? 1 : 0,
               (maps != NULL && (cp_blob_has_ci(maps, "lspd") || cp_blob_has_ci(maps, "lsposed") || cp_blob_has_ci(maps, "liblsplant"))) ? 1 : 0,
               cookie, (int)ver, (int)umount, (int)mgr,
               ux[0] ? ux : "-", se[0] ? se : "-",
               nnp_pr, nnp_raw, nnp_st, sc_pr, sc_raw, sc_st, unk,
               pgsz, auxp, u.release, ur.release[0] ? ur.release : "-",
               (unsigned long long)iso_mrs, (unsigned long long)iso_sys_midr,
               iso_libc_sz, iso_art_sz, iso_linker_sz);
    if (maps != NULL) free(maps);

    mp = strstr(ue_detail, "misspages=");
    if (mp != NULL) {
        size_t ml = strcspn(mp, "\r\n");
        char mbuf[192];
        if (ml >= sizeof(mbuf)) ml = sizeof(mbuf) - 1U;
        memcpy(mbuf, mp, ml);
        mbuf[ml] = '\0';
        cp_appendf(out, cap, " %s", mbuf);
    }
    cp_mount_ns_pack(ns_pack, sizeof(ns_pack));
    cp_appendf(out, cap, " %s", ns_pack);
}

/* =========================================================================
 * Bionic prop_area walker & lookup (pure C11 port of probe_util.cpp)
 * ========================================================================= */
static uint32_t cp_pa_u32(const uint8_t *p)
{
    uint32_t v = 0U;
    memcpy(&v, p, 4U);
    return v;
}

static size_t cp_pa_bt_size(uint32_t namelen)
{
    return (size_t)((20U + namelen + 1U + 3U) & ~3U);
}

static int cp_pa_cmp_name(const uint8_t *node, uint32_t namelen, const char *comp, uint32_t clen)
{
    if (namelen < clen) return -1;
    if (namelen > clen) return 1;
    return memcmp(node + 20, comp, clen);
}

static int cp_pa_walk_node(const uint8_t *data, uint32_t used, uint32_t off, int depth, int is_root,
                           uint8_t *seen, CpPropAreaWalk *out)
{
    const uint8_t *n;
    uint32_t namelen, prop, left, right, children;
    size_t nsz;
    if (depth > 48) { out->hole = 1; return 0; }
    if (!is_root && off == 0U) return 1;
    if (off >= used || off + 20U > used) { out->hole = 1; return 0; }
    if (seen[off]) return 1;
    seen[off] = 1U;
    n = data + off;
    namelen = cp_pa_u32(n + 0);
    prop = cp_pa_u32(n + 4);
    left = cp_pa_u32(n + 8);
    right = cp_pa_u32(n + 12);
    children = cp_pa_u32(n + 16);
    if (namelen > 256U) { out->hole = 1; return 0; }
    nsz = cp_pa_bt_size(namelen);
    if (off + nsz > used) { out->hole = 1; return 0; }
    if (prop != 0U) {
        if (prop + 96U > used) {
            out->hole = 1;
        } else {
            out->active++;
            seen[prop] = 1U;
        }
    }
    if (left != 0U && !cp_pa_walk_node(data, used, left, depth + 1, 0, seen, out)) return 0;
    if (right != 0U && !cp_pa_walk_node(data, used, right, depth + 1, 0, seen, out)) return 0;
    if (children != 0U && !cp_pa_walk_node(data, used, children, depth + 1, 0, seen, out)) return 0;
    return 1;
}

int cp_walk_prop_area(const uint8_t *p, size_t n, CpPropAreaWalk *out)
{
    static const char *const watch[] = {
        "ro.boot.flash.locked", "ro.boot.vbmeta.device_state", "ro.boot.verifiedbootstate", NULL
    };
    uint32_t bytes_used, serial, magic;
    size_t dlen;
    uint8_t *seen;
    const uint8_t *data;
    int k;

    if (out == NULL) return 0;
    memset(out, 0, sizeof(*out));
    if (p == NULL || n < 128U) return 0;
    bytes_used = cp_pa_u32(p + 0);
    serial = cp_pa_u32(p + 4);
    magic = cp_pa_u32(p + 8);
    out->magic = magic;
    out->area_serial = serial;
    out->bytes_used = bytes_used;
    if (magic != CP_PROP_AREA_MAGIC) return 0;
    out->valid = 1;
    dlen = n - 128U;
    if (bytes_used == 0U) return 1;
    if (bytes_used > dlen) {
        out->hole = 1;
        bytes_used = (uint32_t)dlen;
        out->bytes_used = bytes_used;
    }
    if (bytes_used < 20U) {
        out->hole = 1;
        return 1;
    }
    if (bytes_used > (1U << 20)) bytes_used = (1U << 20);
    seen = (uint8_t *)calloc(bytes_used, 1U);
    if (seen == NULL) return 1;
    (void)cp_pa_walk_node(p + 128, bytes_used, 0U, 0, 1, seen, out);
    data = p + 128;
    for (k = 0; watch[k] != NULL; ++k) {
        size_t klen = strlen(watch[k]);
        int hits = 0;
        uint32_t i;
        for (i = 0U; i + klen < bytes_used; ++i) {
            if (memcmp(data + i, watch[k], klen) == 0 && data[i + klen] == 0U) {
                ++hits;
            }
        }
        if (hits >= 2) out->remains = 1;
    }
    free(seen);
    return 1;
}

static const uint8_t *cp_pa_find_bt(const uint8_t *data, uint32_t used, uint32_t off,
                                    const char *comp, uint32_t clen, int depth)
{
    if (depth > 48 || off == 0U || off + 20U > used) return NULL;
    while (off != 0U && off + 20U <= used) {
        const uint8_t *n = data + off;
        uint32_t namelen = cp_pa_u32(n + 0);
        int c;
        uint32_t next;
        if (namelen > 256U) return NULL;
        c = cp_pa_cmp_name(n, namelen, comp, clen);
        if (c == 0) return n;
        next = (c < 0) ? cp_pa_u32(n + 8) : cp_pa_u32(n + 12);
        if (next == 0U || next == off) return NULL;
        off = next;
        if (++depth > 48) return NULL;
    }
    return NULL;
}

int cp_prop_area_lookup(const uint8_t *p, size_t n, const char *key, uint32_t *serial, char *val, size_t valn)
{
    uint32_t used;
    size_t dlen;
    const uint8_t *data;
    const uint8_t *cur;
    const char *remain;

    if (p == NULL || n < 128U || key == NULL || key[0] == '\0') return 0;
    if (cp_pa_u32(p + 8) != CP_PROP_AREA_MAGIC) return 0;
    used = cp_pa_u32(p + 0);
    dlen = n - 128U;
    if (used > dlen) used = (uint32_t)dlen;
    if (used < 20U) return 0;
    data = p + 128;
    cur = data;
    remain = key;
    for (;;) {
        const char *sep = strchr(remain, '.');
        uint32_t clen = (sep != NULL) ? (uint32_t)(sep - remain) : (uint32_t)strlen(remain);
        uint32_t children = cp_pa_u32(cur + 16);
        const uint8_t *node = cp_pa_find_bt(data, used, children, remain, clen, 0);
        if (node == NULL) return 0;
        if (sep == NULL) {
            uint32_t prop = cp_pa_u32(node + 4);
            if (prop == 0U || prop + 96U > used) return 0;
            if (serial != NULL) *serial = cp_pa_u32(data + prop);
            if (val != NULL && valn > 0U) {
                size_t cpy = 91U;
                if (cpy > valn - 1U) cpy = valn - 1U;
                memcpy(val, data + prop + 4, cpy);
                val[cpy] = '\0';
            }
            return 1;
        }
        cur = node;
        remain = sep + 1;
    }
}

/* =========================================================================
 * Master registry of all 80 pure-C core probes (preserving exact kAll IDs)
 * ========================================================================= */
static const CoreNamedProbe g_core_probes[] = {
    { "su",               "Root",      "su 提权二进制多通道探测",           probe_su },
    { "magisk_files",     "Root",      "Magisk 目录与守护进程套接字",       probe_magisk_files },
    { "magisk_modules",   "Root",      "Magisk 模块挂载目录与配置",         probe_magisk_modules },
    { "ksu_apatch",       "Root",      "KernelSU / APatch 内核提权痕迹",    probe_ksu_apatch },
    { "shamiko",          "Root",      "Shamiko 隐藏模块与系统调用耗时侧信道", probe_shamiko },
    { "magic_mount",      "Root",      "Magic Mount 分区设备号借用检测",     probe_magic_mount },
    { "zygisk",           "Injection", "Zygisk 动态库注入与全局符号",       probe_zygisk },
    { "xposed",           "Injection", "Xposed / LSPosed / LSPlant 框架痕迹", probe_xposed },
    { "riru",             "Injection", "Riru 进程注入核心与模块目录",       probe_riru },
    { "lspd",             "Root",      "LSPosed 守护服务与隐匿通道",        probe_lspd },
    { "frida",            "Injection", "Frida 注入模块与匿名域套接字",      probe_frida },
    { "tracer",           "Hide",      "主进程与隔离进程 TracerPid 对拍",   probe_tracer },
    { "maps_hide",        "Hide",      "maps 与 map_files 映射节点隐匿差异", probe_maps_hide },
    { "mounts",           "Root",      "mountinfo 挂载树与初始命名空间对比", probe_mounts },
    { "selinux",          "Integrity", "SELinux 全局强制模式校验",          probe_selinux },
    { "qemu",             "Emulator",  "模拟器特征与 ARM64 哈佛缓存/PMU 探针", probe_qemu },
    { "vulkan_gpu",       "Emulator",  "Vulkan 物理显卡类型与 SwiftShader 探测", probe_vulkan_gpu },
    { "cpu_midr",         "Emulator",  "CPU MIDR_EL1 寄存器与 sysfs/cpuinfo 核验", probe_cpu_midr },
    { "vbmeta",           "Identity",  "VBMeta 启动链状态校验",             probe_vbmeta },
    { "testkeys",         "Identity",  "ROM 测试签名 (test-keys / userdebug)", probe_testkeys },
    { "adb",              "Debug",     "系统级 ADB Powerboot 自启标记",     probe_adb },
    { "debuggable",       "Debug",     "系统全局调试属性 (ro.debuggable)",  probe_debuggable },
    { "dual_user",        "Hide",      "多用户非零数据沙箱映射",            probe_dual_user },
    { "vpn",              "Network",   "内核 sysfs 虚拟隧道网卡 (tun/ppp)", probe_vpn },
    { "uname",            "Identity",  "uname 与 procfs 内核版本一致性",    probe_uname },
    { "elf_crc",          "Integrity", "主进程核心系统库代码段完整性校验",  probe_elf_crc },
    { "elf_stat_size",    "Integrity", "核心库 (libc/libart/linker) stat 大小与 ELF 节表/磁盘一致性", probe_elf_stat_size },
    { "iso_crc",          "Integrity", "隔离服务 (:iso) 核心库代码段校验",  probe_iso_crc },
    { "twin_crc",         "Integrity", "镜像服务 (:twin) 核心库代码段校验", probe_twin_crc },
    { "crc_locality",     "Integrity", "跨进程三方代码段校验和一致性对拍",  probe_crc_locality },
    { "unknown_exec",     "Integrity", "主进程非白名单与匿名可执行内存页",  probe_unknown_exec },
    { "iso_unknown_exec", "Integrity", "隔离进程可执行内存页交叉巡检",      probe_iso_unknown_exec },
    { "kernel_runtime",   "Integrity", "内核运行时一致性与 VMA 状态机核验", probe_kernel_runtime },
    { "hide_uid",         "Root",      "进程空间隐藏 UID 与隔离段越界扫描", probe_hide_uid },
    { "selinux_iso",      "Integrity", "隔离进程 SELinux 域与 Seccomp 校验", probe_selinux_isolation },
    { "ksu_sidechannel",  "Root",      "KernelSU / APatch prctl 耗时侧信道", probe_ksu_sidechannel },
    { "avc_log",          "Integrity", "内核日志 SELinux AVC 拒绝审计探测", probe_avc_log },
    { "solist",           "Injection", "Linker solist 符号链表摘链隐藏核验", probe_solist },
    { "maps_unread",      "Integrity", "非系统共享库异常不可读 VMA 映射",   probe_maps_unread },
    { "embedded_elf",     "Integrity", "匿名可执行内存段内嵌 ELF 头扫描",   probe_embedded_elf },
    { "odex",             "Integrity", "ODEX / OAT 编译产物加载路径合法性", probe_odex },
    { "inline_hook",      "Injection", "Dobby / ShadowHook 与系统库跳板指令", probe_inline_hook },
    { "hwbp",             "Integrity", "ARM64 硬件断点与观察点寄存器探测",  probe_hwbp },
    { "mmap_legality",    "Integrity", "mmap / mprotect / munmap 映射可见性", probe_mmap_legality },
    { "unidbg",           "Integrity", "Unidbg 模拟执行宿主环境特征探测",   probe_unidbg },
    { "sandbox_stat",     "Identity",  "应用沙箱目录 stat 设备号与挂载表核对", probe_sandbox_stat },
    { "mount_ns",         "Integrity", "主进程与隔离进程挂载命名空间锚点漂移", probe_mount_ns },
    { "bind_mount",       "Integrity", "Root 目录 bind / overlay 重定向挂载", probe_bind_mount },
    { "resetprop",        "Identity",  "resetprop 属性篡改与 build.prop 对拍", probe_resetprop },
    { "prop_serial",      "Identity",  "属性共享内存区 Trie 空洞与序号校验", probe_prop_serial },
    { "attest_boot",      "Identity",  "密钥证明链与系统启动锁状态矛盾核验", probe_attest_boot },
    { "selinux_oracle",   "Integrity", "SELinux 策略类目录与非法上下文神谕测试", probe_selinux_oracle },
    { "rom_tamper",       "Identity",  "机型指纹与品牌硬件跨源篡改检测",    probe_rom_tamper },
    { "ss_hook",          "Injection", "system_server 进程内存注入痕迹探测", probe_system_server_hook },
    { "tricky_store",     "Root",      "TrickyStore 密钥证书链伪造模块探测", probe_tricky_store },
    { "verified_boot",    "Identity",  "Verified Boot 启动校验颜色状态",    probe_verified_boot },
    { "device_unlock",    "Identity",  "设备 Bootloader 解锁标志位核验",    probe_device_unlock },
    { "others_process",   "Injection", "全局 /proc 提权与注入守护进程枚举", probe_others_process },
    { "gwp_asan",         "Integrity", "GWP-ASan 原生内存安全采样状态",     probe_gwp_asan },
    { "app_launch",       "Injection", "应用进程启动命令行完整性基线",      probe_app_launch },
    { "static_integrity", "Injection", "自身 Native 库映射与未删除状态校验", probe_static_integrity },
    { "partition_mount",  "Root",      "系统根分区 Overlay / Magisk 挂载",  probe_partition_mount },
    { "procfs_fd",        "Hide",      "procfs 映射表与文件描述符可读性",   probe_procfs_fd },
    { "apk_integrity",    "Injection", "进程空间宿主 APK 映射存在性核验",   probe_apk_integrity },
    { "network_trust",    "Network",   "本地 Unix 域套接字调试代理通道",    probe_network_trust },
    { "framework_rt",     "Injection", "系统 Framework 与 ART 运行时映射基线", probe_framework_rt },
    { "input_inject",     "Injection", "uinput 虚拟触控输入注入模块探测",   probe_input_inject },
    { "identity_graph",   "Identity",  "设备指纹与品牌/代号拓扑自洽性",     probe_identity_graph },
    { "build_identity",   "Identity",  "内核编译纪元 (1970/Toybox) 与发行版矛盾", probe_build_identity },
    { "boot_time",        "Integrity", "开机时间 btime 与单调时钟三方对时", probe_boot_time },
    { "apexd_boot",       "Integrity", "APEX 服务启动时间戳伪造特征探测",   probe_apexd_boot },
    { "ptrace_nspid",     "Integrity", "PID 命名空间 NSpid / PPid / UID 一致性", probe_ptrace_nspid },
    { "seccomp",          "Integrity", "进程 Seccomp 沙箱过滤模式双重校验", probe_seccomp },
    { "attestation",      "Identity",  "硬件 TEE 可信执行环境与密钥证明状态", probe_attestation },
    { "aosp_key",         "Identity",  "AOSP 软件级密钥证明根证书降级识别", probe_aosp_key },
    { "keybox",           "Identity",  "Keybox 密钥盒替换或证明链截断检测", probe_keybox },
    { "isolate_diff",     "Hide",      "主进程与隔离进程 15 维环境视图差分", probe_isolate_diff },
    { "zygisk_assistant", "Hide",      "Zygisk-Assistant 隐藏辅助模块探测", probe_zygisk_assistant },
    { "peekaboo",         "Hide",      "Cherish Peekaboo 内核 KPM 隐藏模块", probe_peekaboo },
    { "umount_detach",    "Hide",      "zygisk-detach / susfs 卸载隐藏痕迹", probe_umount_detach },
    { "dex2oat_mount",    "Hide",      "LSPosed dex2oat 编译期挂载痕迹",    probe_dex2oat_mount },
    { "fingerprint",      "Identity",  "设备固件指纹与处理器架构信息基线",  probe_fingerprint },
    { "art_method",       "Injection", "libart.so 可执行代码段映射基线",    probe_art_method }
};

const CoreNamedProbe *core_all_probes(int *out_count)
{
    if (out_count != NULL) {
        *out_count = (int)(sizeof(g_core_probes) / sizeof(g_core_probes[0]));
    }
    return g_core_probes;
}
