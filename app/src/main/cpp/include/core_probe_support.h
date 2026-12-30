#ifndef ENVSCAN_CORE_PROBE_SUPPORT_H
#define ENVSCAN_CORE_PROBE_SUPPORT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "core_probes.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <math.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#ifndef PROP_VALUE_MAX
#define PROP_VALUE_MAX 92
#endif
#ifndef SYS_faccessat
#define SYS_faccessat 48
#endif
#ifndef SYS_openat
#define SYS_openat 56
#endif
#ifndef SYS_newfstatat
#define SYS_newfstatat 79
#endif
#ifndef SYS_uname
#define SYS_uname 160
#endif
#ifndef SYS_prctl
#define SYS_prctl 167
#endif
#ifndef SYS_getpid
#define SYS_getpid 172
#endif
#ifndef SYS_getuid
#define SYS_getuid 174
#endif
#ifndef SYS_statx
#define SYS_statx 291
#endif
#ifndef SYS_perf_event_open
#define SYS_perf_event_open 241
#endif
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_NO_AUTOMOUNT
#define AT_NO_AUTOMOUNT 0x800
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef PR_GET_DUMPABLE
#define PR_GET_DUMPABLE 3
#endif
#ifndef PR_GET_SECCOMP
#define PR_GET_SECCOMP 21
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1u
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x400
#endif
#ifndef NT_ARM_HW_WATCH
#define NT_ARM_HW_WATCH 0x401
#endif
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_DETACH
#define PTRACE_DETACH 17
#endif
#ifndef HWCAP_AES
#define HWCAP_AES (1 << 3)
#endif

#define CP_KSU_OPTION 0xDEADBEEF
#define CP_KSU_CMD_GET_VERSION 2
#define CP_KSU_CMD_UID_SHOULD_UMOUNT 8
#define CP_KSU_CMD_GET_MANAGER_UID 9
#define CP_KSU_CMD_HOOK_TYPE 10
#define CP_KSU_CMD_IS_KPM_ENABLED 13

#define CP_PROP_AREA_MAGIC 0x504f5250u

/* =========================================================================
 * Shared Runtime State & Cross-Process Helpers (implemented in core_probe_state.c)
 * ========================================================================= */
typedef struct {
    int xposed_cls;
    int lsposed_cls;
    int magisk_pkg;
    int ksu_pkg;
    int lsp_pkg;
    int stack_lsp;
    int cl_lsp;
    int dex_lsp;
    int xp_meta;
    char pkgs[1024];
} CpJavaFindings;

typedef struct {
    int is_set;
    int tee_fail;
    int aosp_software;
    int keybox;
    char detail[1024];
} CpAttestState;

typedef struct {
    int valid;
    int hole;
    int remains;
    int active;
    uint32_t bytes_used;
    uint32_t magic;
    uint32_t area_serial;
} CpPropAreaWalk;

typedef struct {
    uint64_t start;
    uint64_t end;
    char perms[8];
} CpHunterVma;

void cp_set_java_findings(int xposed_cls, int lsposed_cls, int magisk_pkg, int ksu_pkg, int lsp_pkg,
                          int stack_lsp, int cl_lsp, int dex_lsp, int xp_meta, const char *pkgs);
const CpJavaFindings *cp_java_findings(void);

void cp_set_attest_result(int tee_fail, int aosp_software, int keybox, const char *detail);
const CpAttestState *cp_attest_state(void);

void cp_set_isolate_snap(const char *snap);
const char *cp_isolate_snap(void);

void cp_set_twin_snap(const char *snap);
const char *cp_twin_snap(void);

void cp_set_proc_crc(const char *iso_crc, const char *twin_crc);
const char *cp_iso_crc_blob(void);
const char *cp_twin_crc_blob(void);

int cp_snap_field(const char *snap, const char *key);
int cp_snap_str(const char *snap, const char *key, char *out, size_t cap);

void cp_iso_snapshot(char *out, size_t cap);
void cp_crc_report(char *out, size_t cap);
void cp_mount_ns_pack(char *out, size_t cap);

int cp_walk_prop_area(const uint8_t *p, size_t n, CpPropAreaWalk *out);
int cp_prop_area_lookup(const uint8_t *p, size_t n, const char *key, uint32_t *serial, char *val, size_t valn);
int cp_sigsys_Consume(void);
void cp_sigsys_arm_reset(void);

/* =========================================================================
 * Header-only static inline utilities (zero global symbols emitted in check .o files)
 * ========================================================================= */
static inline void cp_init_detail(char *dst, size_t cap)
{
    if (dst != NULL && cap > 0U) {
        dst[0] = '\0';
    }
}

static inline void cp_append(char *dst, size_t cap, const char *src)
{
    size_t cur;
    size_t rem;
    size_t slen;
    if (dst == NULL || cap == 0U || src == NULL) {
        return;
    }
    cur = strlen(dst);
    if (cur + 1U >= cap) {
        return;
    }
    rem = cap - cur - 1U;
    slen = strlen(src);
    if (slen > rem) {
        slen = rem;
    }
    memcpy(dst + cur, src, slen);
    dst[cur + slen] = '\0';
}

__attribute__((format(printf, 3, 4)))
static inline void cp_appendf(char *dst, size_t cap, const char *fmt, ...)
{
    size_t cur;
    va_list ap;
    if (dst == NULL || cap == 0U || fmt == NULL) {
        return;
    }
    cur = strlen(dst);
    if (cur + 1U >= cap) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(dst + cur, cap - cur, fmt, ap);
    va_end(ap);
}

static inline void cp_set_str(char *dst, size_t cap, const char *src)
{
    cp_init_detail(dst, cap);
    cp_append(dst, cap, src);
}

static inline void cp_trim_right(char *s)
{
    size_t n;
    if (s == NULL) {
        return;
    }
    n = strlen(s);
    while (n > 0U && (unsigned char)s[n - 1U] <= (unsigned char)' ') {
        s[--n] = '\0';
    }
}

static inline int cp_blob_has_ci(const char *hay, const char *needle)
{
    size_t nlen;
    const char *p;
    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return 0;
    }
    nlen = strlen(needle);
    for (p = hay; *p != '\0'; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return 1;
        }
        if (p[i] == '\0') {
            return 0;
        }
    }
    return 0;
}

static inline long cp_svc5(long nr, long a0, long a1, long a2, long a3, long a4)
{
#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory", "cc");
    return x0;
#else
    return syscall(nr, a0, a1, a2, a3, a4);
#endif
}

static inline int cp_from_svc(long rc, int *err_out)
{
    if (rc < 0L && rc >= -4095L) {
        *err_out = (int)(-rc);
        return -1;
    }
    *err_out = 0;
    return (int)rc;
}

typedef struct {
    int libc_rc, libc_err;
    int sys_rc, sys_err;
    int svc_rc, svc_err;
    int stx_rc, stx_err;
} CpPathObs;

static inline CpPathObs cp_observe_path(const char *path)
{
    CpPathObs o;
    int err = 0;
    long rc;
    char stx[256];

    o.libc_rc = -1; o.libc_err = 0;
    o.sys_rc = -1;  o.sys_err = 0;
    o.svc_rc = -1;  o.svc_err = 0;
    o.stx_rc = -1;  o.stx_err = 0;
    if (path == NULL || path[0] == '\0') {
        return o;
    }
    errno = 0;
    o.libc_rc = faccessat(AT_FDCWD, path, F_OK, 0);
    o.libc_err = (o.libc_rc == 0) ? 0 : errno;

    errno = 0;
    o.sys_rc = (int)syscall(SYS_faccessat, AT_FDCWD, path, F_OK, 0);
    o.sys_err = (o.sys_rc == 0) ? 0 : errno;

    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_faccessat, AT_FDCWD, (long)path, F_OK, 0, 0);
    if (cp_sigsys_Consume()) {
        o.svc_rc = -1;
        o.svc_err = EPERM;
    } else {
        o.svc_rc = cp_from_svc(rc, &err);
        o.svc_err = err;
    }

    memset(stx, 0, sizeof(stx));
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_statx, AT_FDCWD, (long)path, AT_NO_AUTOMOUNT, 0x7ff, (long)stx);
    if (cp_sigsys_Consume()) {
        o.stx_rc = -1;
        o.stx_err = EPERM;
    } else {
        err = 0;
        o.stx_rc = cp_from_svc(rc, &err);
        o.stx_err = err;
    }
    if (o.stx_rc != 0 && o.stx_err != 0) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        cp_sigsys_arm_reset();
        rc = cp_svc5(SYS_newfstatat, AT_FDCWD, (long)path, (long)&st, 0, 0);
        if (!cp_sigsys_Consume()) {
            int frc = cp_from_svc(rc, &err);
            if (frc == 0) {
                o.stx_rc = 0;
                o.stx_err = 0;
            }
        }
    }
    return o;
}

static inline int cp_obs_exists(const CpPathObs *o)
{
    return (o->libc_rc == 0 || o->sys_rc == 0 || o->svc_rc == 0 || o->stx_rc == 0) ? 1 : 0;
}

static inline int cp_obs_denied(const CpPathObs *o)
{
    if (cp_obs_exists(o)) {
        return 0;
    }
    if (o->libc_rc != 0 && (o->libc_err == EACCES || o->libc_err == EPERM)) return 1;
    if (o->sys_rc != 0 && (o->sys_err == EACCES || o->sys_err == EPERM)) return 1;
    if (o->svc_rc != 0 && (o->svc_err == EACCES || o->svc_err == EPERM)) return 1;
    return 0;
}

static inline int cp_obs_diverge(const CpPathObs *o)
{
    return (o->libc_rc != o->svc_rc ||
            (o->libc_rc != 0 && o->libc_err != o->svc_err && o->svc_err != 0)) ? 1 : 0;
}

static inline int cp_path_visible(const char *path)
{
    CpPathObs o;
    long fd;
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    o = cp_observe_path(path);
    if (cp_obs_exists(&o)) {
        return 1;
    }
    cp_sigsys_arm_reset();
    fd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0);
    if (!cp_sigsys_Consume() && fd >= 0L) {
        close((int)fd);
        return 1;
    }
    cp_sigsys_arm_reset();
    fd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_PATH | O_CLOEXEC, 0, 0);
    if (!cp_sigsys_Consume() && fd >= 0L) {
        close((int)fd);
        return 1;
    }
    return 0;
}

static inline ssize_t cp_read_file_buf(const char *path, char *buf, size_t cap)
{
    int fd;
    size_t total = 0U;
    if (buf == NULL || cap == 0U) {
        return -1;
    }
    buf[0] = '\0';
    if (path == NULL) {
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        long sfd;
        cp_sigsys_arm_reset();
        sfd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0);
        if (cp_sigsys_Consume() || sfd < 0L || sfd > 1000000L) {
            return -1;
        }
        fd = (int)sfd;
    }
    while (total + 1U < cap) {
        ssize_t n = read(fd, buf + total, cap - 1U - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

static inline char *cp_read_file_alloc(const char *path, size_t max_bytes, size_t *out_len)
{
    int fd;
    size_t cap = 8192U;
    size_t total = 0U;
    char *buf;

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (path == NULL || max_bytes == 0U) {
        return NULL;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        long sfd;
        cp_sigsys_arm_reset();
        sfd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0);
        if (cp_sigsys_Consume() || sfd < 0L || sfd > 1000000L) {
            return NULL;
        }
        fd = (int)sfd;
    }
    if (cap > max_bytes + 1U) {
        cap = max_bytes + 1U;
    }
    buf = (char *)malloc(cap);
    if (buf == NULL) {
        close(fd);
        return NULL;
    }
    while (total < max_bytes) {
        if (total + 1U >= cap) {
            size_t next_cap = cap * 2U;
            char *nb;
            if (next_cap > max_bytes + 1U) {
                next_cap = max_bytes + 1U;
            }
            nb = (char *)realloc(buf, next_cap);
            if (nb == NULL) {
                break;
            }
            buf = nb;
            cap = next_cap;
        }
        {
            ssize_t n = read(fd, buf + total, cap - 1U - total);
            if (n <= 0) {
                break;
            }
            total += (size_t)n;
        }
    }
    close(fd);
    buf[total] = '\0';
    if (out_len != NULL) {
        *out_len = total;
    }
    return buf;
}

static inline void cp_get_prop(const char *key, char *out, size_t cap)
{
    if (out == NULL || cap == 0U) {
        return;
    }
    out[0] = '\0';
    if (key == NULL || key[0] == '\0') {
        return;
    }
#ifdef __ANDROID__
    {
        char tmp[PROP_VALUE_MAX];
        tmp[0] = '\0';
        __system_property_get(key, tmp);
        cp_set_str(out, cap, tmp);
    }
#else
    {
        typedef int (*prop_fn_t)(const char *, char *);
        void *sym = dlsym(RTLD_DEFAULT, "__system_property_get");
        if (sym != NULL) {
            prop_fn_t fn = (prop_fn_t)0;
            char tmp[PROP_VALUE_MAX];
            tmp[0] = '\0';
            memcpy(&fn, &sym, sizeof(fn));
            (void)fn(key, tmp);
            cp_set_str(out, cap, tmp);
        }
    }
#endif
}

static inline void cp_popen_str(const char *cmd, char *out, size_t cap)
{
    FILE *fp;
    char line[256];
    cp_init_detail(out, cap);
    if (cmd == NULL || cmd[0] == '\0') {
        cp_set_str(out, cap, "popen fail");
        return;
    }
    if ((getuid() % 100000U) >= 90000U) {
        cp_set_str(out, cap, "popen skip isolate");
        return;
    }
    fp = popen(cmd, "r");
    if (fp == NULL) {
        cp_set_str(out, cap, "popen fail");
        return;
    }
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        cp_append(out, cap, line);
        if (strlen(out) + 16U >= cap) {
            break;
        }
    }
    pclose(fp);
    if (out[0] == '\0') {
        cp_set_str(out, cap, "(empty)");
    }
}

static inline int cp_dir_ents(const char *path, char *names, size_t nsz)
{
    DIR *d;
    struct dirent *e;
    int n = 0;
    if (names != NULL && nsz > 0U) {
        names[0] = '\0';
    }
    d = opendir(path);
    if (d == NULL) {
        return -1;
    }
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') {
            continue;
        }
        ++n;
        if (names != NULL && nsz > 0U) {
            size_t cur = strlen(names);
            size_t alen = strlen(e->d_name);
            if (cur + alen + 2U < nsz) {
                if (cur > 0U) {
                    cp_append(names, nsz, ",");
                }
                cp_append(names, nsz, e->d_name);
            }
        }
    }
    closedir(d);
    if (names != NULL && nsz > 1U && names[0] == '\0') {
        cp_set_str(names, nsz, "-");
    }
    return n;
}

typedef struct {
    CpPathObs adb;
    int present;
    int searchable;
    int ents;
    char names[96];
} CpAdbView;

static inline CpAdbView cp_inspect_adb(void)
{
    CpAdbView v;
    v.adb = cp_observe_path("/data/adb");
    v.present = cp_obs_exists(&v.adb);
    cp_set_str(v.names, sizeof(v.names), "-");
    v.ents = cp_dir_ents("/data/adb", v.names, sizeof(v.names));
    v.searchable = (v.ents >= 0) ? 1 : 0;
    return v;
}

static inline int cp_ksuctl(int cmd, void *arg1, void *arg2, int32_t *result_out)
{
    int32_t result = 0;
    int32_t result2 = 0;
    cp_sigsys_arm_reset();
    (void)cp_svc5(SYS_prctl, (long)CP_KSU_OPTION, cmd, (long)arg1, (long)arg2, (long)&result);
    (void)cp_sigsys_Consume();
    if (result == (int32_t)CP_KSU_OPTION) {
        if (result_out != NULL) {
            *result_out = result;
        }
        return 1;
    }
    (void)prctl((int)CP_KSU_OPTION, cmd, arg1, arg2, &result2);
    if (result_out != NULL) {
        *result_out = (result2 != 0) ? result2 : result;
    }
    return (result2 == (int32_t)CP_KSU_OPTION) ? 1 : 0;
}

static inline uint64_t cp_ticks_now(void)
{
#if defined(__aarch64__)
    uint64_t t = 0ULL;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t));
    if (t != 0ULL) {
        return t;
    }
#endif
    {
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
}

typedef struct {
    double avg;
    double dev;
    int n;
} CpTickStat;

static inline CpTickStat cp_ticks_stat(const uint64_t *v, int n, int skip)
{
    CpTickStat s;
    int m;
    int i;
    double sum = 0.0;
    double var = 0.0;
    s.avg = 0.0;
    s.dev = 0.0;
    s.n = 0;
    if (v == NULL || n <= skip) {
        return s;
    }
    m = n - skip;
    for (i = skip; i < n; ++i) {
        sum += (double)v[i];
    }
    s.avg = sum / (double)m;
    for (i = skip; i < n; ++i) {
        double d = (double)v[i] - s.avg;
        var += d * d;
    }
    s.dev = sqrt(var / (double)m);
    s.n = m;
    return s;
}

static inline void cp_unix_hits(const char *const *needles, char *out, size_t cap)
{
    char *ux;
    int i;
    cp_init_detail(out, cap);
    ux = cp_read_file_alloc("/proc/net/unix", 256U * 1024U, NULL);
    if (ux == NULL) {
        return;
    }
    for (i = 0; needles[i] != NULL; ++i) {
        if (cp_blob_has_ci(ux, needles[i])) {
            if (out[0] != '\0') {
                cp_append(out, cap, ",");
            }
            cp_append(out, cap, needles[i]);
        }
    }
    free(ux);
}

static inline void cp_leak_hits(const char *const *needles, char *out, size_t cap)
{
    DIR *d;
    size_t env_len = 0U;
    char *blob;
    int i;

    cp_init_detail(out, cap);
    d = opendir("/proc/self/fd");
    if (d != NULL) {
        struct dirent *e;
        char link_buf[256];
        char fd_path[96];
        while ((e = readdir(d)) != NULL) {
            ssize_t n;
            if (e->d_name[0] == '.') {
                continue;
            }
            snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%s", e->d_name);
            n = readlink(fd_path, link_buf, sizeof(link_buf) - 1U);
            if (n > 0) {
                link_buf[n] = '\0';
                for (i = 0; needles[i] != NULL; ++i) {
                    if (cp_blob_has_ci(link_buf, needles[i])) {
                        if (out[0] != '\0') cp_append(out, cap, ",");
                        cp_appendf(out, cap, "fd:%s", needles[i]);
                    }
                }
            }
        }
        closedir(d);
    }

    blob = cp_read_file_alloc("/proc/self/environ", 65536U, &env_len);
    if (blob != NULL) {
        size_t k;
        for (k = 0U; k < env_len; ++k) {
            if (blob[k] == '\0') {
                blob[k] = '\n';
            }
        }
        for (i = 0; needles[i] != NULL; ++i) {
            if (cp_blob_has_ci(blob, needles[i])) {
                if (out[0] != '\0') cp_append(out, cap, ",");
                cp_appendf(out, cap, "env:%s", needles[i]);
            }
        }
        free(blob);
    }

    blob = cp_read_file_alloc("/proc/modules", 65536U, NULL);
    if (blob != NULL) {
        for (i = 0; needles[i] != NULL; ++i) {
            if (cp_blob_has_ci(blob, needles[i])) {
                if (out[0] != '\0') cp_append(out, cap, ",");
                cp_appendf(out, cap, "kmod:%s", needles[i]);
            }
        }
        free(blob);
    }

    blob = cp_read_file_alloc("/proc/kallsyms", 65536U, NULL);
    if (blob != NULL) {
        for (i = 0; needles[i] != NULL; ++i) {
            if (cp_blob_has_ci(blob, needles[i])) {
                if (out[0] != '\0') cp_append(out, cap, ",");
                cp_appendf(out, cap, "ksym:%s", needles[i]);
            }
        }
        free(blob);
    }
}

static inline void cp_modules_matching(const char *needle, char *out, size_t cap)
{
    static const char *const roots[] = {
        "/data/adb/modules",
        "/data/adb/modules_update",
        "/sbin/.magisk/modules",
        "/debug_ramdisk/.magisk/modules",
        NULL
    };
    int r;
    cp_init_detail(out, cap);
    if (needle == NULL || needle[0] == '\0') {
        return;
    }
    for (r = 0; roots[r] != NULL; ++r) {
        DIR *d = opendir(roots[r]);
        struct dirent *e;
        if (d == NULL) {
            continue;
        }
        while ((e = readdir(d)) != NULL) {
            char prop_path[512];
            char body[2048];
            const char *idp;
            if (e->d_name[0] == '.') {
                continue;
            }
            snprintf(prop_path, sizeof(prop_path), "%s/%s/module.prop", roots[r], e->d_name);
            (void)cp_read_file_buf(prop_path, body, sizeof(body));
            if (!cp_blob_has_ci(e->d_name, needle) && !cp_blob_has_ci(body, needle)) {
                continue;
            }
            if (out[0] != '\0') {
                cp_append(out, cap, "\n");
            }
            cp_appendf(out, cap, "%s/%s", roots[r], e->d_name);
            idp = strstr(body, "id=");
            if (idp != NULL) {
                char id_line[96];
                size_t l = strcspn(idp, "\r\n");
                if (l >= sizeof(id_line)) {
                    l = sizeof(id_line) - 1U;
                }
                memcpy(id_line, idp, l);
                id_line[l] = '\0';
                cp_appendf(out, cap, " %s", id_line);
            }
        }
        closedir(d);
    }
}

typedef struct {
    const char *needle;
    int hit;
} CpPhdrCookie;

static inline int cp_phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    CpPhdrCookie *ck = (CpPhdrCookie *)data;
    (void)sz;
    if (info != NULL && info->dlpi_name != NULL && cp_blob_has_ci(info->dlpi_name, ck->needle)) {
        ck->hit = 1;
        return 1;
    }
    return 0;
}

static inline int cp_phdr_has(const char *needle)
{
    CpPhdrCookie ck;
    ck.needle = needle;
    ck.hit = 0;
    dl_iterate_phdr(cp_phdr_cb, &ck);
    return ck.hit;
}

typedef struct {
    unsigned long start;
    unsigned long end;
    unsigned long offset;
    unsigned long inode;
    unsigned int devmaj;
    unsigned int devmin;
    char perms[8];
    char path[384];
} CpMapEnt;

static inline int cp_parse_maps(CpMapEnt **out_arr)
{
    char *maps;
    const char *sp;
    int cap = 128;
    int cnt = 0;
    CpMapEnt *arr;

    *out_arr = NULL;
    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps == NULL) {
        return 0;
    }
    arr = (CpMapEnt *)malloc((size_t)cap * sizeof(CpMapEnt));
    if (arr == NULL) {
        free(maps);
        return 0;
    }
    sp = maps;
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        CpMapEnt e;
        char raw_path[384];

        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';

        memset(&e, 0, sizeof(e));
        raw_path[0] = '\0';
        if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu %383[^\n]",
                   &e.start, &e.end, e.perms, &e.offset, &e.devmaj, &e.devmin, &e.inode, raw_path) >= 5) {
            const char *p = raw_path;
            while (*p == ' ') {
                ++p;
            }
            cp_set_str(e.path, sizeof(e.path), p);
            if (cnt >= cap) {
                int next_cap = cap * 2;
                CpMapEnt *na = (CpMapEnt *)realloc(arr, (size_t)next_cap * sizeof(CpMapEnt));
                if (na == NULL) {
                    break;
                }
                arr = na;
                cap = next_cap;
            }
            arr[cnt++] = e;
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }
    free(maps);
    *out_arr = arr;
    return cnt;
}

static inline const CpMapEnt *cp_vma_at(const CpMapEnt *arr, int cnt, unsigned long addr)
{
    int i;
    for (i = 0; i < cnt; ++i) {
        if (addr >= arr[i].start && addr < arr[i].end) {
            return &arr[i];
        }
    }
    return NULL;
}

static inline int cp_ptr_readable(const CpMapEnt *arr, int cnt, const void *p, size_t n)
{
    unsigned long a = (unsigned long)(uintptr_t)p;
    const CpMapEnt *v;
    if (p == NULL || a < 4096UL) {
        return 0;
    }
    v = cp_vma_at(arr, cnt, a);
    if (v == NULL || strchr(v->perms, 'r') == NULL) {
        return 0;
    }
    if (n > 0U && a + n > v->end) {
        return 0;
    }
    return 1;
}

static inline int cp_tracer_pid(void)
{
    char st[4096];
    const char *pos;
    if (cp_read_file_buf("/proc/self/status", st, sizeof(st)) <= 0) {
        return -1;
    }
    pos = strstr(st, "TracerPid:");
    if (pos == NULL) {
        return -1;
    }
    return atoi(pos + 10);
}

static inline uint64_t cp_hunter_byte_sum(const uint8_t *p, size_t n)
{
    uint64_t s = 0ULL;
    size_t i;
    if (p == NULL) {
        return 0ULL;
    }
    for (i = 0U; i < n; ++i) {
        s += p[i];
    }
    return s;
}

static inline int cp_hunter_maps_precheck_addr(uint64_t addr, const CpHunterVma *vmas, int n)
{
    int i;
    if (vmas == NULL || n <= 0) {
        return 1;
    }
    for (i = 0; i < n; ++i) {
        if (addr >= vmas[i].start && addr < vmas[i].end) {
            return (strchr(vmas[i].perms, 'r') != NULL) ? 0 : 2;
        }
    }
    return 1;
}

static inline int cp_prop_serial_abnormal(uint32_t serial, const char *value)
{
    size_t n = (value != NULL) ? strlen(value) : 0U;
    uint32_t slen = serial >> 24;
    if (slen != (uint32_t)n) {
        return 1;
    }
    if (n == 0U && serial != 0U && (serial & 0x00FFFFFFu) != 0U) {
        return 1;
    }
    if ((serial & 1u) != 0U && n > 0U && slen == (uint32_t)n) {
        return 1;
    }
    return 0;
}

#endif /* ENVSCAN_CORE_PROBE_SUPPORT_H */
