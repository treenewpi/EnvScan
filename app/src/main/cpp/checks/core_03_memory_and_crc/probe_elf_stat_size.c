#include "core_probe_support.h"

#if defined(__aarch64__)
#ifndef SYS_lseek
#define SYS_lseek 62
#endif
#ifndef SYS_pread64
#define SYS_pread64 67
#endif
#ifndef SYS_fstat
#define SYS_fstat 80
#endif
#endif

#ifndef STATX_SIZE
#define STATX_SIZE 0x00000200U
#endif

/*
 * Pure-C11 Atomic Probe: Core Runtime ELF (libc.so / libart.so / linker64)
 * Kernel `stat` Size Spoofing vs Actual Disk EOF & ELF Section/Program Header Extent
 *
 * Background:
 *   UID-targeted kernel kstat hooks / SUSFS / VFS overlays sometimes spoof `stat.st_size`
 *   of modified `/apex/com.android.art/lib64/libart.so`, `libc.so`, or `linker64` back to
 *   a smaller stock file size (e.g., returning 12,842,376 / 0x00c3f588 while actual disk
 *   `e_shoff` lies at 0x00c49008). Any parser calling `mmap(NULL, st.st_size, ...)` and
 *   dereferencing `base + ehdr->e_shoff` then faults with `SIGSEGV (SEGV_ACCERR / SEGV_MAPERR)`.
 *
 * Without ever performing an unsafe `mmap` dereference, this probe cross-verifies 6 channels
 * for `libc`, `libart`, and `linker` and explicitly reports every mismatch:
 *   1. Multi-channel stat: libc `stat()`, raw `svc` `SYS_newfstatat`, `SYS_fstat`, `SYS_statx`,
 *      and `/proc/self/map_files/<vma>` inode `stat`;
 *   2. `:iso` isolated process (`uid 99xxx`) `stat` size (`iso_libc_sz` / `iso_art_sz` / `iso_linker_sz`);
 *   3. `SYS_lseek(fd, 0, SEEK_END)` (`inode->i_size`, bypassing `vfs_getattr` kstat hooks);
 *   4. True on-disk readable EOF via `SYS_pread64` boundary test + logarithmic binary search;
 *   5. ELF64 `Ehdr` / `Phdr` (`PT_LOAD`) / `Shdr` (`e_shoff + e_shnum * e_shentsize` and
 *      non-`SHT_NOBITS` section bodies) structural minimum file extent read safely via `pread64`.
 */

typedef struct {
    const char *tag;      /* "libc", "libart", "linker" */
    const char *iso_key;  /* "iso_libc_sz", "iso_art_sz", "iso_linker_sz" */
    char path[384];
    char map_file[128];
} CoreElfTarget;

static ssize_t safe_pread64(int fd, void *buf, size_t count, uint64_t offset)
{
    long rc;
    int err = 0;
#ifdef SYS_pread64
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_pread64, (long)fd, (long)buf, (long)count, (long)offset, 0L);
    if (!cp_sigsys_Consume()) {
        if (rc >= 0L) {
            return (ssize_t)rc;
        }
        (void)cp_from_svc(rc, &err);
        errno = err;
        return -1;
    }
#endif
    return pread(fd, buf, count, (off_t)offset);
}

static int64_t safe_lseek_end(int fd)
{
    long rc;
#ifdef SYS_lseek
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_lseek, (long)fd, 0L, SEEK_END, 0L, 0L);
    if (!cp_sigsys_Consume()) {
        if (rc >= 0L) {
            return (int64_t)rc;
        }
        return -1;
    }
#endif
    {
        off_t off = lseek(fd, 0, SEEK_END);
        return (off >= 0) ? (int64_t)off : -1;
    }
}

static int64_t safe_svc_fstatat_size(const char *path)
{
#ifdef SYS_newfstatat
    struct stat st;
    long rc;
    memset(&st, 0, sizeof(st));
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_newfstatat, AT_FDCWD, (long)path, (long)&st, 0L, 0L);
    if (!cp_sigsys_Consume() && rc == 0L && st.st_size >= 0) {
        return (int64_t)st.st_size;
    }
#else
    (void)path;
#endif
    return -1;
}

static int64_t safe_svc_fstat_size(int fd)
{
#ifdef SYS_fstat
    struct stat st;
    long rc;
    memset(&st, 0, sizeof(st));
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_fstat, (long)fd, (long)&st, 0L, 0L, 0L);
    if (!cp_sigsys_Consume() && rc == 0L && st.st_size >= 0) {
        return (int64_t)st.st_size;
    }
#else
    (void)fd;
#endif
    return -1;
}

static int64_t safe_svc_statx_size(const char *path)
{
#ifdef SYS_statx
    uint8_t stx[256];
    long rc;
    uint32_t mask = 0U;
    uint64_t sz = 0ULL;

    memset(stx, 0, sizeof(stx));
    cp_sigsys_arm_reset();
    rc = cp_svc5(SYS_statx, AT_FDCWD, (long)path, AT_NO_AUTOMOUNT, (long)STATX_SIZE, (long)stx);
    if (!cp_sigsys_Consume() && rc == 0L) {
        /* Linux struct statx ABI: stx_mask @ 0 (u32), stx_size @ 40 (u64) */
        memcpy(&mask, stx + 0, sizeof(mask));
        memcpy(&sz, stx + 40, sizeof(sz));
        if ((mask & STATX_SIZE) != 0U && sz <= (uint64_t)INT64_MAX) {
            return (int64_t)sz;
        }
    }
#else
    (void)path;
#endif
    return -1;
}

/*
 * Determine exact on-disk readable EOF via 1-byte pread64 probes + binary search.
 * Fast path (normal unspoofed file): 2 pread64 calls (at ref_size - 1 and ref_size).
 * Anomaly path (stat truncated or inflated): <= 28 pread64 calls to locate exact byte EOF.
 */
static int64_t measure_true_pread_eof(int fd, int64_t ref_size, int64_t hint_hi)
{
    uint8_t b = 0U;
    uint64_t lo;
    uint64_t hi;
    int step;

    if (ref_size < 0) {
        ref_size = 0;
    }

    if (ref_size > 0 && safe_pread64(fd, &b, 1U, (uint64_t)(ref_size - 1)) <= 0) {
        /* Premature EOF before reported stat size (inflated stat size) */
        lo = 0ULL;
        hi = (uint64_t)ref_size;
        for (step = 0; step < 30 && lo < hi; ++step) {
            uint64_t mid = lo + ((hi - lo) >> 1);
            if (safe_pread64(fd, &b, 1U, mid) == 1) {
                lo = mid + 1ULL;
            } else {
                hi = mid;
            }
        }
        return (int64_t)lo;
    }

    if (safe_pread64(fd, &b, 1U, (uint64_t)ref_size) <= 0) {
        /* Exact match: byte (ref_size - 1) is readable and byte ref_size is EOF */
        return ref_size;
    }

    /* Bytes exist BEYOND reported stat size (truncated stat spoof)! Find true disk EOF. */
    lo = (uint64_t)ref_size + 1ULL;
    hi = (hint_hi > ref_size) ? (uint64_t)hint_hi : ((uint64_t)ref_size + 65536ULL);
    for (step = 0; step < 16; ++step) {
        if (safe_pread64(fd, &b, 1U, hi) <= 0) {
            break;
        }
        lo = hi + 1ULL;
        if (hi > (256ULL << 20)) {
            return (int64_t)lo;
        }
        hi += (hi - (uint64_t)ref_size);
    }
    for (step = 0; step < 32 && lo < hi; ++step) {
        uint64_t mid = lo + ((hi - lo) >> 1);
        if (safe_pread64(fd, &b, 1U, mid) == 1) {
            lo = mid + 1ULL;
        } else {
            hi = mid;
        }
    }
    return (int64_t)lo;
}

static int path_matches_target(const char *map_path, const char *tag)
{
    const char *slash;
    const char *base;
    if (map_path == NULL || map_path[0] != '/' || strstr(map_path, "(deleted)") != NULL) {
        return 0;
    }
    slash = strrchr(map_path, '/');
    base = (slash != NULL) ? (slash + 1) : map_path;
    if (strcmp(tag, "libc") == 0) {
        return (strcmp(base, "libc.so") == 0) ? 1 : 0;
    }
    if (strcmp(tag, "libart") == 0) {
        return (strcmp(base, "libart.so") == 0) ? 1 : 0;
    }
    if (strcmp(tag, "linker") == 0) {
        return (strcmp(base, "linker64") == 0 || strcmp(base, "linker") == 0) ? 1 : 0;
    }
    return 0;
}

static void resolve_core_targets(const CpMapEnt *maps, int map_cnt, CoreElfTarget out[3])
{
    static const char *const tags[3] = { "libc", "libart", "linker" };
    static const char *const iso_keys[3] = { "iso_libc_sz", "iso_art_sz", "iso_linker_sz" };
    static const char *const fallbacks[3][3] = {
        { "/apex/com.android.runtime/lib64/bionic/libc.so", "/system/lib64/libc.so", NULL },
        { "/apex/com.android.art/lib64/libart.so", "/system/lib64/libart.so", NULL },
        { "/apex/com.android.runtime/bin/linker64", "/system/bin/linker64", NULL }
    };
    int t;
    int i;

    for (t = 0; t < 3; ++t) {
        out[t].tag = tags[t];
        out[t].iso_key = iso_keys[t];
        out[t].path[0] = '\0';
        out[t].map_file[0] = '\0';

        /* Prefer /apex/... loaded mapping first, otherwise any loaded mapping matching basename */
        for (i = 0; i < map_cnt; ++i) {
            if (path_matches_target(maps[i].path, tags[t])) {
                if (out[t].path[0] == '\0' || strncmp(maps[i].path, "/apex/", 6U) == 0) {
                    cp_set_str(out[t].path, sizeof(out[t].path), maps[i].path);
                    if (maps[i].inode != 0UL) {
                        snprintf(out[t].map_file, sizeof(out[t].map_file),
                                 "/proc/self/map_files/%lx-%lx", maps[i].start, maps[i].end);
                    }
                    if (strncmp(maps[i].path, "/apex/", 6U) == 0) {
                        break;
                    }
                }
            }
        }
        if (out[t].path[0] == '\0') {
            int f;
            for (f = 0; fallbacks[t][f] != NULL; ++f) {
                CpPathObs obs = cp_observe_path(fallbacks[t][f]);
                if (cp_obs_exists(&obs)) {
                    cp_set_str(out[t].path, sizeof(out[t].path), fallbacks[t][f]);
                    break;
                }
            }
        }
    }
}

int probe_elf_stat_size(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int map_cnt = cp_parse_maps(&maps);
    CoreElfTarget targets[3];
    const char *iso_snap = cp_isolate_snap();
    char mismatch_buf[2048];
    char table_buf[2048];
    int checked = 0;
    int mismatch_cnt = 0;
    int t;

    cp_init_detail(detail, cap);
    cp_init_detail(mismatch_buf, sizeof(mismatch_buf));
    cp_init_detail(table_buf, sizeof(table_buf));

    resolve_core_targets(maps, map_cnt, targets);
    if (maps != NULL) {
        free(maps);
    }

    for (t = 0; t < 3; ++t) {
        const char *tag = targets[t].tag;
        const char *path = targets[t].path;
        long sfd;
        int fd = -1;
        struct stat st_libc;
        int64_t libc_sz = -1;
        int64_t svc_at_sz = -1;
        int64_t svc_fd_sz = -1;
        int64_t statx_sz = -1;
        int64_t mapf_sz = -1;
        int64_t iso_sz = -1;
        int64_t lseek_sz = -1;
        int64_t pread_sz = -1;
        int64_t path_stat = -1;
        int64_t min_stat = -1;
        const char *min_stat_src = "stat";
        uint64_t phoff = 0ULL;
        uint64_t phdr_end = 0ULL;
        uint64_t max_pt_end = 0ULL;
        uint64_t shoff = 0ULL;
        uint64_t shnum = 0ULL;
        uint64_t shentsize = 0ULL;
        uint64_t shdr_end = 0ULL;
        uint64_t max_sec_end = 0ULL;
        uint64_t elf_min_sz = 0ULL;
        int max_sec_idx = -1;
        int shdr_on_disk = 0;
        int valid_elf = 0;
        int target_bad = 0;
        char iso_val_s[48];
        Elf64_Ehdr eh;

        if (path[0] == '\0') {
            cp_appendf(table_buf, sizeof(table_buf), "[%s] NA | path not found in maps/apex\n", tag);
            continue;
        }

        memset(&st_libc, 0, sizeof(st_libc));
        if (stat(path, &st_libc) == 0 && st_libc.st_size >= 0) {
            libc_sz = (int64_t)st_libc.st_size;
        }
        svc_at_sz = safe_svc_fstatat_size(path);
        statx_sz = safe_svc_statx_size(path);
        if (targets[t].map_file[0] != '\0') {
            mapf_sz = safe_svc_fstatat_size(targets[t].map_file);
        }
        if (cp_snap_str(iso_snap, targets[t].iso_key, iso_val_s, sizeof(iso_val_s))) {
            long long iv = strtoll(iso_val_s, NULL, 0);
            if (iv > 0LL) {
                iso_sz = (int64_t)iv;
            }
        }

        cp_sigsys_arm_reset();
        sfd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0L, 0L);
        if (!cp_sigsys_Consume() && sfd >= 0L) {
            fd = (int)sfd;
        }
        if (fd < 0) {
            fd = open(path, O_RDONLY | O_CLOEXEC);
        }
        if (fd < 0) {
            cp_appendf(table_buf, sizeof(table_buf),
                       "[%s] NA | %s (open errno=%d, stat=%lld)\n",
                       tag, path, errno, (long long)libc_sz);
            continue;
        }

        ++checked;
        svc_fd_sz = safe_svc_fstat_size(fd);
        lseek_sz = safe_lseek_end(fd);

        path_stat = (svc_at_sz >= 0) ? svc_at_sz : libc_sz;
        if (libc_sz >= 0) {
            min_stat = libc_sz;
            min_stat_src = "stat";
        }
        if (svc_at_sz >= 0 && (min_stat < 0 || svc_at_sz < min_stat)) {
            min_stat = svc_at_sz;
            min_stat_src = "newfstatat";
        }
        if (statx_sz >= 0 && (min_stat < 0 || statx_sz < min_stat)) {
            min_stat = statx_sz;
            min_stat_src = "statx";
        }
        if (svc_fd_sz >= 0 && (min_stat < 0 || svc_fd_sz < min_stat)) {
            min_stat = svc_fd_sz;
            min_stat_src = "fstat";
        }

        /* Safely parse ELF64 Ehdr / Phdr / Shdr via pread64 (never blind mmap!) */
        memset(&eh, 0, sizeof(eh));
        if (safe_pread64(fd, &eh, sizeof(eh), 0ULL) == (ssize_t)sizeof(eh) &&
            eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
            eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
            eh.e_ident[EI_CLASS] == ELFCLASS64) {
            uint32_t pi;
            uint32_t pcnt;
            valid_elf = 1;
            elf_min_sz = sizeof(Elf64_Ehdr);

            phoff = eh.e_phoff;
            if (phoff > 0ULL && eh.e_phnum > 0U && eh.e_phentsize >= sizeof(Elf64_Phdr) &&
                eh.e_phentsize <= 256U && eh.e_phnum <= 256U) {
                phdr_end = phoff + (uint64_t)eh.e_phnum * (uint64_t)eh.e_phentsize;
                if (phdr_end > elf_min_sz) {
                    elf_min_sz = phdr_end;
                }
                pcnt = (eh.e_phnum > 64U) ? 64U : (uint32_t)eh.e_phnum;
                for (pi = 0U; pi < pcnt; ++pi) {
                    Elf64_Phdr ph;
                    uint64_t off = phoff + (uint64_t)pi * (uint64_t)eh.e_phentsize;
                    if (safe_pread64(fd, &ph, sizeof(ph), off) == (ssize_t)sizeof(ph)) {
                        if (ph.p_filesz > 0ULL && ph.p_offset <= (1ULL << 32) &&
                            ph.p_filesz <= (1ULL << 32)) {
                            uint64_t pend = ph.p_offset + ph.p_filesz;
                            if (pend > max_pt_end) {
                                max_pt_end = pend;
                            }
                        }
                    }
                }
                if (max_pt_end > elf_min_sz) {
                    elf_min_sz = max_pt_end;
                }
            }

            shoff = eh.e_shoff;
            shentsize = (eh.e_shentsize > 0U) ? (uint64_t)eh.e_shentsize : (uint64_t)sizeof(Elf64_Shdr);
            shnum = (uint64_t)eh.e_shnum;
            if (shoff > 0ULL && shentsize >= sizeof(Elf64_Shdr) && shentsize <= 256ULL) {
                Elf64_Shdr sh0;
                memset(&sh0, 0, sizeof(sh0));
                if (safe_pread64(fd, &sh0, sizeof(sh0), shoff) == (ssize_t)sizeof(sh0)) {
                    shdr_on_disk = 1;
                    if (shnum == 0ULL && sh0.sh_size > 0ULL && sh0.sh_size <= 4096ULL) {
                        shnum = sh0.sh_size;
                    }
                }
                if (shnum > 0ULL && shnum <= 4096ULL) {
                    uint64_t scnt = (shnum > 256ULL) ? 256ULL : shnum;
                    uint64_t si;
                    shdr_end = shoff + shnum * shentsize;
                    if (shdr_end > elf_min_sz) {
                        elf_min_sz = shdr_end;
                    }
                    for (si = 0ULL; si < scnt; ++si) {
                        Elf64_Shdr sh;
                        uint64_t soff = shoff + si * shentsize;
                        if (safe_pread64(fd, &sh, sizeof(sh), soff) != (ssize_t)sizeof(sh)) {
                            break;
                        }
                        if (sh.sh_type != SHT_NOBITS && sh.sh_size > 0ULL &&
                            sh.sh_offset <= (1ULL << 32) && sh.sh_size <= (1ULL << 32)) {
                            uint64_t send = sh.sh_offset + sh.sh_size;
                            if (send > max_sec_end) {
                                max_sec_end = send;
                                max_sec_idx = (int)si;
                            }
                        }
                    }
                    if (max_sec_end > elf_min_sz) {
                        elf_min_sz = max_sec_end;
                    }
                }
            }
        }

        {
            int64_t hint_hi = lseek_sz;
            int64_t probe_base = (svc_fd_sz > min_stat) ? svc_fd_sz : min_stat;
            if ((int64_t)elf_min_sz > hint_hi) {
                hint_hi = (int64_t)elf_min_sz;
            }
            pread_sz = measure_true_pread_eof(fd, probe_base, hint_hi);
        }
        close(fd);

        /* ---- Cross-channel inconsistency checks (every mismatch explicitly logged) ---- */

        /* 1. ELF Section Header offset / table beyond reported stat size (SIGSEGV / SEGV_ACCERR root cause) */
        if (valid_elf && min_stat >= 0 && shoff > 0ULL &&
            ((uint64_t)min_stat <= shoff || (shdr_end > 0ULL && (uint64_t)min_stat < shdr_end))) {
            int64_t need = (shdr_end > 0ULL) ? (int64_t)shdr_end : (int64_t)shoff;
            int64_t diff = min_stat - need;
            target_bad = 1;
            ++mismatch_cnt;
            cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                       "[MISMATCH] %s (%s): %s=%lld (0x%08llx) < ELF Section Header e_shoff=0x%08llx..0x%08llx "
                       "(shnum=%llu, delta=%lld / -0x%llx, shdr_on_disk=%d -> SIGSEGV/SEGV_ACCERR)\n",
                       tag, path, min_stat_src,
                       (long long)min_stat, (unsigned long long)min_stat,
                       (unsigned long long)shoff, (unsigned long long)shdr_end,
                       (unsigned long long)shnum, (long long)diff,
                       (unsigned long long)(-diff), shdr_on_disk);
        }

        /* 2. ELF Program Header / PT_LOAD / non-NOBITS section body beyond reported stat size */
        if (valid_elf && min_stat >= 0) {
            if (max_pt_end > (uint64_t)min_stat || phdr_end > (uint64_t)min_stat) {
                uint64_t req = (max_pt_end > phdr_end) ? max_pt_end : phdr_end;
                target_bad = 1;
                ++mismatch_cnt;
                cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                           "[MISMATCH] %s (%s): %s=%lld (0x%08llx) < ELF Phdr/PT_LOAD end=%llu (0x%08llx), delta=%lld\n",
                           tag, path, min_stat_src,
                           (long long)min_stat, (unsigned long long)min_stat,
                           (unsigned long long)req, (unsigned long long)req,
                           (long long)(min_stat - (int64_t)req));
            }
            if (max_sec_end > (uint64_t)min_stat && max_sec_end > shdr_end) {
                target_bad = 1;
                ++mismatch_cnt;
                cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                           "[MISMATCH] %s (%s): %s=%lld (0x%08llx) < ELF sec[%d] end=%llu (0x%08llx), delta=%lld\n",
                           tag, path, min_stat_src,
                           (long long)min_stat, (unsigned long long)min_stat,
                           max_sec_idx, (unsigned long long)max_sec_end, (unsigned long long)max_sec_end,
                           (long long)(min_stat - (int64_t)max_sec_end));
            }
        }

        /* 3. stat size vs actual readable disk EOF (pread64) */
        if (min_stat >= 0 && pread_sz >= 0 && pread_sz != min_stat) {
            int64_t diff = min_stat - pread_sz;
            target_bad = 1;
            ++mismatch_cnt;
            cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                       "[MISMATCH] %s (%s): %s=%lld (0x%08llx) != disk_eof(pread)=%lld (0x%08llx), delta=%+lld bytes\n",
                       tag, path, min_stat_src,
                       (long long)min_stat, (unsigned long long)min_stat,
                       (long long)pread_sz, (unsigned long long)pread_sz,
                       (long long)diff);
        }

        /* 4. stat size vs lseek(SEEK_END) kernel inode->i_size */
        if (min_stat >= 0 && lseek_sz >= 0 && lseek_sz != min_stat) {
            int64_t diff = min_stat - lseek_sz;
            target_bad = 1;
            ++mismatch_cnt;
            cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                       "[MISMATCH] %s (%s): %s=%lld (0x%08llx) != lseek(SEEK_END)=%lld (0x%08llx), delta=%+lld bytes\n",
                       tag, path, min_stat_src,
                       (long long)min_stat, (unsigned long long)min_stat,
                       (long long)lseek_sz, (unsigned long long)lseek_sz,
                       (long long)diff);
        }

        /* 5. Multi-channel stat discrepancy (libc stat vs svc newfstatat vs svc fstat vs statx vs map_files) */
        if ((libc_sz >= 0 && svc_at_sz >= 0 && libc_sz != svc_at_sz) ||
            (svc_at_sz >= 0 && svc_fd_sz >= 0 && svc_at_sz != svc_fd_sz) ||
            (statx_sz >= 0 && svc_fd_sz >= 0 && statx_sz != svc_fd_sz) ||
            (statx_sz >= 0 && path_stat >= 0 && statx_sz != path_stat) ||
            (mapf_sz >= 0 && min_stat >= 0 && mapf_sz != min_stat)) {
            target_bad = 1;
            ++mismatch_cnt;
            cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                       "[MISMATCH] %s (%s): stat channels disagree -> stat=%lld(0x%08llx) newfstatat=%lld(0x%08llx) "
                       "statx=%lld(0x%08llx) vs fstat(fd)=%lld(0x%08llx)",
                       tag, path,
                       (long long)libc_sz, (unsigned long long)((libc_sz >= 0) ? libc_sz : 0),
                       (long long)svc_at_sz, (unsigned long long)((svc_at_sz >= 0) ? svc_at_sz : 0),
                       (long long)statx_sz, (unsigned long long)((statx_sz >= 0) ? statx_sz : 0),
                       (long long)svc_fd_sz, (unsigned long long)((svc_fd_sz >= 0) ? svc_fd_sz : 0));
            if (mapf_sz >= 0) {
                cp_appendf(mismatch_buf, sizeof(mismatch_buf), " map_files=%lld(0x%08llx)",
                           (long long)mapf_sz, (unsigned long long)mapf_sz);
            }
            cp_append(mismatch_buf, sizeof(mismatch_buf), "\n");
        }

        /* 6. App UID stat(path) vs `:iso` isolated process (uid 99xxx) stat(path) */
        if (iso_sz > 0 && path_stat >= 0 && iso_sz != path_stat) {
            int64_t diff = path_stat - iso_sz;
            target_bad = 1;
            ++mismatch_cnt;
            cp_appendf(mismatch_buf, sizeof(mismatch_buf),
                       "[MISMATCH] %s (%s): app_uid_stat=%lld (0x%08llx) != iso_uid_stat=%lld (0x%08llx), delta=%+lld bytes\n",
                       tag, path,
                       (long long)path_stat, (unsigned long long)path_stat,
                       (long long)iso_sz, (unsigned long long)iso_sz,
                       (long long)diff);
        }

        /* Per-library telemetry summary row */
        cp_appendf(table_buf, sizeof(table_buf),
                   "[%s] %s | %s\n"
                   "  stat(path)=%lld (0x%08llx) | fstat(fd)=%lld (0x%08llx) | statx=0x%08llx | lseek=0x%08llx | disk_eof=0x%08llx | iso_stat=",
                   tag, target_bad ? "MISMATCH" : "OK", path,
                   (long long)path_stat, (unsigned long long)((path_stat >= 0) ? path_stat : 0),
                   (long long)svc_fd_sz, (unsigned long long)((svc_fd_sz >= 0) ? svc_fd_sz : 0),
                   (unsigned long long)((statx_sz >= 0) ? statx_sz : 0),
                   (unsigned long long)((lseek_sz >= 0) ? lseek_sz : 0),
                   (unsigned long long)((pread_sz >= 0) ? pread_sz : 0));
        if (iso_sz > 0) {
            cp_appendf(table_buf, sizeof(table_buf), "0x%08llx", (unsigned long long)iso_sz);
        } else {
            cp_append(table_buf, sizeof(table_buf), "-");
        }
        if (mapf_sz >= 0) {
            cp_appendf(table_buf, sizeof(table_buf), " | map_files=0x%08llx", (unsigned long long)mapf_sz);
        }
        cp_appendf(table_buf, sizeof(table_buf),
                   "\n  elf_min=%llu (0x%08llx) | e_shoff=0x%08llx..0x%08llx (shnum=%llu) | pt_load_end=0x%08llx\n",
                   (unsigned long long)elf_min_sz, (unsigned long long)elf_min_sz,
                   (unsigned long long)shoff, (unsigned long long)shdr_end,
                   (unsigned long long)shnum, (unsigned long long)max_pt_end);
    }

    if (checked == 0) {
        cp_append(detail, cap, "unable to open libc/libart/linker for stat/ELF verification\n");
        cp_append(detail, cap, table_buf);
        return CP_NA;
    }

    if (mismatch_cnt > 0) {
        cp_append(detail, cap, mismatch_buf);
        cp_append(detail, cap, "--- Core ELF Size Ledger ---\n");
        cp_append(detail, cap, table_buf);
        return CP_HIT;
    }

    cp_appendf(detail, cap,
               "checked=%d/3 all_consistent=true (stat == statx == lseek == disk_eof >= elf_shdr_end)\n%s",
               checked, table_buf);
    return CP_CLEAN;
}
