#include "core_probe_support.h"

typedef struct {
    uint64_t vaddr;
    uint64_t filesz;
    uint64_t offset;
    uint64_t expected;
} ElfCrcXSeg;

typedef struct {
    const char *needle;
    int hit;
} ElfCrcPhdrCookie;

static int elf_crc_sdk_level(void)
{
    char sdk[PROP_VALUE_MAX];
    char preview[PROP_VALUE_MAX];
    cp_get_prop("ro.build.version.sdk", sdk, sizeof(sdk));
    cp_get_prop("ro.build.version.preview_sdk", preview, sizeof(preview));
    return atoi(sdk) + atoi(preview);
}

static int elf_crc_maps_precheck_status(const CpMapEnt *maps, int map_cnt, unsigned long addr)
{
    CpHunterVma buf[8];
    int n = 0;
    int i;
    for (i = 0; i < map_cnt; ++i) {
        if (addr < maps[i].start || addr >= maps[i].end) {
            continue;
        }
        if (n < 8) {
            buf[n].start = maps[i].start;
            buf[n].end = maps[i].end;
            memcpy(buf[n].perms, maps[i].perms, sizeof(buf[n].perms));
            ++n;
        }
    }
    return cp_hunter_maps_precheck_addr((uint64_t)addr, buf, n);
}

static void elf_crc_maps_precheck_hit(int st, unsigned long addr, const char *path,
                                      int *issues, char *detail, size_t cap)
{
    if (st == 0) {
        return;
    }
    (*issues)++;
    if (st == 2) {
        cp_appendf(detail, cap,
                   "maps pre-check: non-readable range for addr %lu\ncheck [%s] error\n",
                   addr, path);
    } else {
        cp_appendf(detail, cap,
                   "maps pre-check: range not fully mapped for addr %lu\ncheck [%s] error\n",
                   addr, path);
    }
}

static int elf_crc_fetch_xsegs(const char *path, ElfCrcXSeg *out, int max_segs, int *out_cnt,
                               char *err, size_t err_cap)
{
    long sfd;
    int fd = -1;
    struct stat st;
    size_t sz;
    void *mm;
    const Elf64_Ehdr *eh;
    const Elf64_Phdr *ph;
    int i;
    int cnt = 0;

    *out_cnt = 0;
    cp_init_detail(err, err_cap);

    cp_sigsys_arm_reset();
    sfd = cp_svc5(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0);
    if (!cp_sigsys_Consume() && sfd >= 0L) {
        fd = (int)sfd;
    }
    if (fd < 0) {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        cp_appendf(err, err_cap, "fetch_checksum_of_library open file error %s", path);
        return 0;
    }

    memset(&st, 0, sizeof(st));
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        cp_set_str(err, err_cap, "fetch_checksum_of_library invalid elf header");
        return 0;
    }
    {
        off_t real_end = lseek(fd, 0, SEEK_END);
        if (real_end > st.st_size && real_end <= (off_t)(128 * 1024 * 1024)) {
            st.st_size = real_end;
        }
    }

    sz = (size_t)st.st_size;
    mm = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mm == MAP_FAILED) {
        cp_appendf(err, err_cap, "allocate elf executable section error %s", path);
        return 0;
    }

    eh = (const Elf64_Ehdr *)mm;
    if (eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_phentsize != sizeof(Elf64_Phdr) ||
        eh->e_phoff > sz ||
        (size_t)eh->e_phnum * sizeof(Elf64_Phdr) > sz - (size_t)eh->e_phoff) {
        munmap(mm, sz);
        cp_set_str(err, err_cap, "fetch_checksum_of_library invalid elf header");
        return 0;
    }

    ph = (const Elf64_Phdr *)((const uint8_t *)mm + eh->e_phoff);
    for (i = 0; i < (int)eh->e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD || (ph[i].p_flags & PF_X) == 0U) {
            continue;
        }
        if (ph[i].p_offset > sz || ph[i].p_filesz > sz - (size_t)ph[i].p_offset) {
            continue;
        }
        if (cnt < max_segs) {
            out[cnt].vaddr = ph[i].p_vaddr;
            out[cnt].filesz = ph[i].p_filesz;
            out[cnt].offset = ph[i].p_offset;
            out[cnt].expected = cp_hunter_byte_sum((const uint8_t *)mm + ph[i].p_offset,
                                                   (size_t)ph[i].p_filesz);
            ++cnt;
        }
    }
    munmap(mm, sz);

    if (cnt == 0) {
        cp_set_str(err, err_cap, "detect_elf_checksum execSection == null");
        return 0;
    }
    *out_cnt = cnt;
    return 1;
}

static int elf_crc_map_files_any_ok(const CpMapEnt *maps, int map_cnt)
{
    int ok = 0;
    int i;
    for (i = 0; i < map_cnt; ++i) {
        char mf[96];
        if (maps[i].inode == 0UL || maps[i].path[0] != '/') {
            continue;
        }
        snprintf(mf, sizeof(mf), "/proc/self/map_files/%lx-%lx", maps[i].start, maps[i].end);
        if (faccessat(AT_FDCWD, mf, F_OK, 0) == 0) {
            ++ok;
            if (ok >= 2) {
                return 1;
            }
        }
    }
    return (ok > 0) ? 1 : 0;
}

static int elf_crc_phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    ElfCrcPhdrCookie *ck = (ElfCrcPhdrCookie *)data;
    (void)sz;
    if (info != NULL && info->dlpi_name != NULL && strstr(info->dlpi_name, ck->needle) != NULL) {
        ck->hit = 1;
        return 1;
    }
    return 0;
}

static int elf_crc_phdr_has_path(const char *needle)
{
    ElfCrcPhdrCookie ck;
    ck.needle = needle;
    ck.hit = 0;
    dl_iterate_phdr(elf_crc_phdr_cb, &ck);
    return ck.hit;
}

static void elf_crc_target_map_files(const CpMapEnt *maps, int map_cnt, const char *path,
                                     int mf_ok, int *issues, char *detail, size_t cap)
{
    int i;
    if (!mf_ok) {
        return;
    }
    for (i = 0; i < map_cnt; ++i) {
        char mf[96];
        int fd;
        struct stat st;
        char link_buf[512];
        ssize_t ln;

        if (strcmp(maps[i].path, path) != 0 || maps[i].inode == 0UL) {
            continue;
        }
        snprintf(mf, sizeof(mf), "/proc/self/map_files/%lx-%lx", maps[i].start, maps[i].end);
        fd = open(mf, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            (*issues)++;
            cp_appendf(detail, cap,
                       "File-backed probe memory exists in /proc/self/maps but missing in /proc/self/map_files.\n"
                       "check [%s] find hook\n",
                       path);
            return;
        }
        memset(&st, 0, sizeof(st));
        (void)fstat(fd, &st);
        memset(link_buf, 0, sizeof(link_buf));
        ln = readlink(mf, link_buf, sizeof(link_buf) - 1U);
        close(fd);
        if (maps[i].inode != 0UL && (unsigned long)st.st_ino != maps[i].inode) {
            (*issues)++;
            cp_appendf(detail, cap,
                       "Found inconsistent inode : %lu orig inode ->  : %lu\ncheck [%s] find hook\n",
                       (unsigned long)st.st_ino, maps[i].inode, path);
            return;
        }
        if (ln > 0) {
            link_buf[ln] = '\0';
            if (strstr(link_buf, "(deleted)") != NULL || strstr(link_buf, "/data/adb/") != NULL ||
                strstr(link_buf, "magisk") != NULL || strstr(link_buf, "zygisk") != NULL) {
                (*issues)++;
                cp_appendf(detail, cap, "find hook file %s\ncheck [%s] find hook\n", link_buf, path);
                return;
            }
        }
    }
}

static void elf_crc_pt_load_range(const CpMapEnt *maps, int map_cnt, const char *path,
                                  const ElfCrcXSeg *segs, int seg_cnt,
                                  int *issues, char *detail, size_t cap)
{
    long ps = sysconf(_SC_PAGESIZE);
    uint64_t ups;
    int i;
    int j;

    if (ps < 4096L) {
        ps = 4096L;
    }
    ups = (uint64_t)ps;

    for (i = 0; i < map_cnt; ++i) {
        int cover = 0;
        if (strcmp(maps[i].path, path) != 0 || maps[i].perms[2] != 'x') {
            continue;
        }
        for (j = 0; j < seg_cnt; ++j) {
            uint64_t aligned_filesz = (segs[j].filesz + ups - 1ULL) & ~(ups - 1ULL);
            uint64_t poff = segs[j].offset;
            uint64_t pend = poff + aligned_filesz;
            uint64_t voff = (uint64_t)maps[i].offset;
            uint64_t vend = voff + (uint64_t)(maps[i].end - maps[i].start);
            if (voff < pend && vend > poff) {
                cover = 1;
                break;
            }
            if (maps[i].offset == 0UL && segs[j].offset < (uint64_t)(maps[i].end - maps[i].start)) {
                cover = 1;
                break;
            }
        }
        if (!cover) {
            (*issues)++;
            cp_appendf(detail, cap,
                       "executable mapping is outside declared executable PT_LOAD offset=0x%lx\n"
                       "check [%s] find hook\n",
                       maps[i].offset, path);
            return;
        }
    }
}

static void elf_crc_checkfile_uid(const char *path, const CpMapEnt *maps, int map_cnt,
                                  int *issues, char *detail, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    char lpath[64];
    char got[512];
    ssize_t ln;
    uid_t ouid;
    gid_t ogid;
    uid_t me;
    int i;

    if (fd < 0) {
        return;
    }
    memset(&st, 0, sizeof(st));
    (void)fstat(fd, &st);
    snprintf(lpath, sizeof(lpath), "/proc/self/fd/%d", fd);
    memset(got, 0, sizeof(got));
    ln = readlink(lpath, got, sizeof(got) - 1U);
    ouid = st.st_uid;
    ogid = st.st_gid;
    close(fd);

    if (ln > 0) {
        got[ln] = '\0';
        if (strstr(got, "(deleted)") != NULL || strstr(got, "/data/adb/") != NULL ||
            strstr(got, "magisk") != NULL) {
            (*issues)++;
            cp_appendf(detail, cap,
                       "checkFileIsLegal path validation failed [%s]\ncheck [%s] find hook\n",
                       got, path);
            return;
        }
    }
    me = getuid();
    if (me >= 10000U && st.st_uid == me) {
        (*issues)++;
        cp_appendf(detail, cap,
                   "checkFileIsLegal uid&gid validation failed uid=%u gid=%u me=%u\ncheck [%s] find hook\n",
                   (unsigned int)st.st_uid, (unsigned int)st.st_gid, (unsigned int)me, path);
        return;
    }
    for (i = 0; i < map_cnt; ++i) {
        char mf[96];
        int mfd;
        struct stat ms;
        if (strcmp(maps[i].path, path) != 0 || maps[i].inode == 0UL) {
            continue;
        }
        snprintf(mf, sizeof(mf), "/proc/self/map_files/%lx-%lx", maps[i].start, maps[i].end);
        mfd = open(mf, O_RDONLY | O_CLOEXEC);
        if (mfd < 0) {
            break;
        }
        memset(&ms, 0, sizeof(ms));
        (void)fstat(mfd, &ms);
        close(mfd);
        if (ms.st_uid != ouid || ms.st_gid != ogid) {
            (*issues)++;
            cp_appendf(detail, cap,
                       "checkFileIsLegal uid&gid validation failed map %u:%u file %u:%u\ncheck [%s] find hook\n",
                       (unsigned int)ms.st_uid, (unsigned int)ms.st_gid,
                       (unsigned int)ouid, (unsigned int)ogid, path);
            return;
        }
        break;
    }
}

static void elf_crc_self_mapping(const void *self_sym, int *issues, char *detail, size_t cap)
{
    Dl_info di;
    const char *fname;
    const char *slash;
    const char *base;
    int deleted;

    memset(&di, 0, sizeof(di));
    if (dladdr(self_sym, &di) == 0 || di.dli_fname == NULL) {
        return;
    }
    fname = di.dli_fname;
    slash = strrchr(fname, '/');
    base = (slash != NULL) ? (slash + 1) : fname;
    deleted = (strstr(fname, "(deleted)") != NULL) ? 1 : 0;

    if (base[0] == '\0' || deleted) {
        (*issues)++;
        cp_appendf(detail, cap,
                   "invalidOrDeletedSelfMappingPath=true self=%s path=%s\ncheck [%s] find hook\n",
                   base, fname, fname);
    }
    if (!deleted && base[0] != '\0' && !elf_crc_phdr_has_path(base)) {
        (*issues)++;
        cp_appendf(detail, cap,
                   "dl_iterate_phdr registration missing=true self=%s\ncheck [%s] find hook\n",
                   base, base);
    }
}

int probe_elf_crc(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int map_cnt = cp_parse_maps(&maps);
    char body[4096];
    int issues = 0;
    int checked = 0;
    int sdk = elf_crc_sdk_level();
    char targets[3][384];
    int target_cnt = 0;
    int i;
    int t;

    cp_init_detail(body, sizeof(body));
    if (sdk > 29) {
        cp_set_str(targets[target_cnt++], sizeof(targets[0]), "/apex/com.android.runtime/lib64/bionic/libc.so");
        cp_set_str(targets[target_cnt++], sizeof(targets[0]), "/apex/com.android.runtime/bin/linker64");
    } else {
        cp_set_str(targets[target_cnt++], sizeof(targets[0]), "/system/lib64/libc.so");
        cp_set_str(targets[target_cnt++], sizeof(targets[0]), "/system/bin/linker64");
    }
    for (i = 0; i < map_cnt; ++i) {
        if (maps[i].path[0] == '/' && strstr(maps[i].path, "/libart.so") != NULL) {
            cp_set_str(targets[target_cnt++], sizeof(targets[0]), maps[i].path);
            break;
        }
    }

    for (t = 0; t < target_cnt; ++t) {
        const char *path = targets[t];
        ElfCrcXSeg segs[32];
        int seg_cnt = 0;
        char ferr[256];
        unsigned long bias = 0UL;
        int bias_ok = 0;
        int seen_maps = 0;
        int rwx = 0;
        int lib_issue = 0;
        struct stat st;
        int s;
        int mf_ok;

        ++checked;
        if (!elf_crc_fetch_xsegs(path, segs, 32, &seg_cnt, ferr, sizeof(ferr))) {
            ++issues;
            cp_appendf(body, sizeof(body), "%s\ncheck [%s] find hook\n", ferr, path);
            continue;
        }

        for (i = 0; i < map_cnt; ++i) {
            if (strcmp(maps[i].path, path) != 0) {
                continue;
            }
            seen_maps = 1;
            if (maps[i].offset == 0UL) {
                bias = maps[i].start;
                bias_ok = 1;
            } else if (!bias_ok) {
                bias = maps[i].start - maps[i].offset;
                bias_ok = 1;
            }
            if (maps[i].perms[0] == 'r' && maps[i].perms[1] == 'w' && maps[i].perms[2] == 'x') {
                rwx = 1;
            }
        }
        if (!seen_maps) {
            cp_appendf(body, sizeof(body), "detect_elf_checksum find in map not find %s\n", path);
            continue;
        }
        if (rwx) {
            ++issues;
            cp_appendf(body, sizeof(body), "check [%s] find hook rwx\n", path);
            continue;
        }

        memset(&st, 0, sizeof(st));
        if (stat(path, &st) == 0) {
            for (i = 0; i < map_cnt; ++i) {
                unsigned long st_maj;
                unsigned long st_min;
                if (strcmp(maps[i].path, path) != 0 || maps[i].inode == 0UL) {
                    continue;
                }
                st_maj = (unsigned long)major(st.st_dev);
                st_min = (unsigned long)minor(st.st_dev);
                if (maps[i].inode != (unsigned long)st.st_ino) {
                    ++issues;
                    cp_appendf(body, sizeof(body),
                               "checkFileIsLegal inode validation failed ,map get %u:%u ino=%lu file %lu:%lu ino=%lu\n"
                               "check [%s] find hook\n",
                               maps[i].devmaj, maps[i].devmin, maps[i].inode,
                               st_maj, st_min, (unsigned long)st.st_ino, path);
                    lib_issue = 1;
                    break;
                }
            }
            if (lib_issue) {
                continue;
            }
        }

        if (!bias_ok) {
            cp_appendf(body, sizeof(body), "%s maps bias unavailable\n", path);
            continue;
        }

        for (s = 0; s < seg_cnt; ++s) {
            unsigned long addr = (unsigned long)(bias + segs[s].vaddr);
            size_t left = (size_t)segs[s].filesz;
            uint64_t mem_sum = 0ULL;
            size_t hashed = 0U;
            size_t skipped_x = 0U;
            int unread_x = 0;
            unsigned long xend;
            int xst;
            const CpMapEnt *tail;

            while (left > 0U) {
                const CpMapEnt *v = cp_vma_at(maps, map_cnt, addr);
                size_t chunk;
                if (v == NULL) {
                    lib_issue = 1;
                    elf_crc_maps_precheck_hit(1, addr, path, &issues, body, sizeof(body));
                    break;
                }
                chunk = (size_t)(v->end - addr);
                if (chunk > left) {
                    chunk = left;
                }
                if (v->perms[0] == 'r' && v->perms[1] == 'w' && v->perms[2] == 'x') {
                    lib_issue = 1;
                    ++issues;
                    cp_appendf(body, sizeof(body), "check [%s] find hook rwx\n", path);
                    break;
                }
                if (strchr(v->perms, 'r') == NULL) {
                    unread_x = 1;
                    skipped_x += chunk;
                    addr += chunk;
                    left -= chunk;
                    continue;
                }
                mem_sum += cp_hunter_byte_sum((const uint8_t *)(uintptr_t)addr, chunk);
                hashed += chunk;
                addr += chunk;
                left -= chunk;
            }
            if (lib_issue) {
                break;
            }
            if (hashed == 0U || skipped_x > 0U) {
                if (unread_x) {
                    cp_appendf(body, sizeof(body),
                               "checksum inconclusive: execute-only mapping [%s] skipped=%zu\n",
                               path, skipped_x);
                }
                continue;
            }
            if (mem_sum != segs[s].expected) {
                lib_issue = 1;
                ++issues;
                cp_appendf(body, sizeof(body),
                           "check [%s] find hook bytesum=%llx expected=%llx comparedExecutableBytes=%zu\n",
                           path, (unsigned long long)mem_sum,
                           (unsigned long long)segs[s].expected, hashed);
                break;
            }

            xend = (unsigned long)(bias + segs[s].vaddr + segs[s].filesz);
            xst = elf_crc_maps_precheck_status(maps, map_cnt, xend);
            if (xst == 2) {
                cp_appendf(body, sizeof(body), "%s xend non-readable (page pad)\n", path);
            }
            tail = cp_vma_at(maps, map_cnt, (hashed > 0U) ? (xend - 1UL) : (unsigned long)(bias + segs[s].vaddr));
            if (tail != NULL) {
                int mst = elf_crc_maps_precheck_status(maps, map_cnt, tail->end);
                if (mst == 2) {
                    cp_appendf(body, sizeof(body), "%s maps_end non-readable (page pad)\n", path);
                }
            }
            if (tail != NULL && strchr(tail->perms, 'r') != NULL && tail->end > xend) {
                size_t extra_n = (size_t)(tail->end - xend);
                uint64_t extra = cp_hunter_byte_sum((const uint8_t *)(uintptr_t)xend, extra_n);
                cp_appendf(body, sizeof(body),
                           "%s r-x tail extra=%llx n=%zu filesz=%llx maps_end=%lx (page pad)\n",
                           path, (unsigned long long)extra, extra_n,
                           (unsigned long long)segs[s].filesz, tail->end);
            }
            cp_appendf(body, sizeof(body),
                       "%s bytesum=%llx expected=%llx comparedExecutableBytes=%zu match\n",
                       path, (unsigned long long)mem_sum,
                       (unsigned long long)segs[s].expected, hashed);
        }

        if (strstr(path, "libc.so") != NULL) {
            static const char *const fns[] = {
                "open", "openat", "faccessat", "execve", "prctl", "uname", "ptrace", NULL
            };
            int fi;
            for (fi = 0; fns[fi] != NULL; ++fi) {
                void *f = dlsym(RTLD_DEFAULT, fns[fi]);
                uint32_t w0 = 0U;
                uint32_t w1 = 0U;
                if (f == NULL || !cp_ptr_readable(maps, map_cnt, f, 8U)) {
                    continue;
                }
                memcpy(&w0, f, 4U);
                memcpy(&w1, (const char *)f + 4, 4U);
                if (w1 == 0xD61F0200u && (w0 & 0xFF00001Fu) == 0x58000010u) {
                    ++issues;
                    cp_appendf(body, sizeof(body), "check [%s] find hook %s trampoline\n", path, fns[fi]);
                }
            }
        }

        if (!lib_issue) {
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                for (i = 0; i < map_cnt; ++i) {
                    size_t n;
                    uint8_t *fbuf;
                    ssize_t got;
                    uint64_t fsum;
                    uint64_t msum;

                    if (strcmp(maps[i].path, path) != 0 || maps[i].perms[2] != 'x' ||
                        strchr(maps[i].perms, 'r') == NULL) {
                        continue;
                    }
                    n = (size_t)(maps[i].end - maps[i].start);
                    if (n == 0U || n > (8U << 20)) {
                        continue;
                    }
                    fbuf = (uint8_t *)malloc(n);
                    if (fbuf == NULL) {
                        continue;
                    }
                    got = pread(fd, fbuf, n, (off_t)maps[i].offset);
                    if (got <= 0) {
                        free(fbuf);
                        continue;
                    }
                    fsum = cp_hunter_byte_sum(fbuf, (size_t)got);
                    free(fbuf);
                    msum = cp_hunter_byte_sum((const uint8_t *)(uintptr_t)maps[i].start, (size_t)got);
                    if (fsum != msum) {
                        ++issues;
                        cp_appendf(body, sizeof(body),
                                   "runtime executable bytes differ from backing file offset=0x%lx [%s]\n"
                                   "check [%s] find hook\n",
                                   maps[i].offset, path, path);
                        break;
                    }
                }
                close(fd);
            }
        }

        mf_ok = elf_crc_map_files_any_ok(maps, map_cnt);
        elf_crc_target_map_files(maps, map_cnt, path, mf_ok, &issues, body, sizeof(body));
        elf_crc_pt_load_range(maps, map_cnt, path, segs, seg_cnt, &issues, body, sizeof(body));
        elf_crc_checkfile_uid(path, maps, map_cnt, &issues, body, sizeof(body));
    }

    elf_crc_self_mapping((const void *)(uintptr_t)&probe_elf_crc, &issues, body, sizeof(body));
    if (maps != NULL) {
        free(maps);
    }

    if (body[0] == '\0') {
        cp_set_str(body, sizeof(body), "no libc/linker to crc");
    }
    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "checked=%d issues=%d sdk=%d\n%s", checked, issues, sdk, body);
    return (issues > 0) ? CP_HIT : CP_CLEAN;
}
