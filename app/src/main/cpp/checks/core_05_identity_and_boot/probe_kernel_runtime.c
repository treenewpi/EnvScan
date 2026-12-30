#include "core_probe_support.h"

static int kernel_id_dirty(const char *s)
{
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    return (strstr(s, "dirty") != NULL ||
            strstr(s, "maybe-dirty") != NULL ||
            strstr(s, "Toybox") != NULL) ? 1 : 0;
}

static int status_field_int(const char *st, const char *key)
{
    const char *pos;
    if (st == NULL || key == NULL) {
        return -1;
    }
    pos = strstr(st, key);
    if (pos == NULL) {
        return -1;
    }
    return atoi(pos + strlen(key));
}

static int vma_anon_state_machine(char *d, size_t cap)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t n;
    void *p;
    const char *nm = "icheck.vma.sm";
    int named;
    CpMapEnt *maps1 = NULL;
    int cnt1;
    const CpMapEnt *v1;
    char *blob1;
    void *mid;
    unsigned long addr;
    unsigned long end;
    char *blob3;
    CpMapEnt *maps3 = NULL;
    int cnt3;
    const CpMapEnt *v3;

    if (ps < 4096L) {
        ps = 4096L;
    }
    n = (size_t)ps * 3U;
    errno = 0;
    p = mmap(NULL, n, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        cp_appendf(d, cap, "anonymous mmap unavailable errno=%d\n", errno);
        return 0;
    }

    named = prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)(uintptr_t)p, n,
                  (unsigned long)(uintptr_t)nm);

    cnt1 = cp_parse_maps(&maps1);
    v1 = cp_vma_at(maps1, cnt1, (unsigned long)(uintptr_t)p);
    if (v1 == NULL) {
        free(maps1);
        (void)munmap(p, n);
        cp_append(d, cap, "anonymous mmap succeeded but mapping absent from maps\n");
        return 1;
    }
    free(maps1);

    blob1 = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (named == 0 && (blob1 == NULL || strstr(blob1, nm) == NULL)) {
        free(blob1);
        cp_append(d, cap, "anonymous mmap named mapping missing from maps\n");
        (void)munmap(p, n);
        return 1;
    }
    free(blob1);

    mid = (char *)p + ps;
    errno = 0;
    if (mprotect(mid, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
        cp_appendf(d, cap, "anonymous mprotect middle RW unavailable errno=%d\n", errno);
    } else {
        CpMapEnt *maps2 = NULL;
        int cnt2 = cp_parse_maps(&maps2);
        const CpMapEnt *v2 = cp_vma_at(maps2, cnt2, (unsigned long)(uintptr_t)mid);
        if (v2 == NULL || v2->perms[1] != 'w') {
            free(maps2);
            cp_append(d, cap, "anonymous mprotect middle RW succeeded but maps perms lack w\n");
            (void)munmap(p, n);
            return 1;
        }
        free(maps2);
        errno = 0;
        if (mprotect(mid, (size_t)ps, PROT_READ) != 0) {
            cp_appendf(d, cap, "anonymous mprotect restore R unavailable errno=%d\n", errno);
        }
    }

    addr = (unsigned long)(uintptr_t)p;
    end = addr + n;
    errno = 0;
    if (munmap(p, n) != 0) {
        cp_appendf(d, cap, "anonymous munmap unavailable errno=%d\n", errno);
        return 0;
    }

    blob3 = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (named == 0 && blob3 != NULL && strstr(blob3, nm) != NULL) {
        free(blob3);
        cp_appendf(d, cap, "anonymous munmap succeeded but the uniquely named mapping remains: %s\n", nm);
        return 1;
    }
    free(blob3);

    cnt3 = cp_parse_maps(&maps3);
    v3 = cp_vma_at(maps3, cnt3, addr);
    if (v3 != NULL && v3->start == addr && v3->end == end && v3->inode == 0UL) {
        free(maps3);
        cp_append(d, cap, "anonymous munmap succeeded but the uniquely named mapping remains\n");
        return 1;
    }
    free(maps3);

    cp_append(d, cap, "Active VMA state machine: mmap -> maps -> mprotect -> maps -> munmap -> maps. anon=ok\n");
    return 0;
}

static int vma_memfd_state_machine(char *d, size_t cap)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t n;
    int fd;
    struct stat st;
    void *p;
    CpMapEnt *maps1 = NULL;
    int cnt1;
    const CpMapEnt *v1;
    unsigned long ino;
    unsigned int maj;
    unsigned int minv;
    unsigned long off;
    unsigned long v1_start;
    unsigned long v1_end;
    unsigned long addr;
    unsigned long end;
    char mf[96];
    int mfd;
    void *mid;
    CpMapEnt *maps3 = NULL;
    int cnt3;
    int i;

    if (ps < 4096L) {
        ps = 4096L;
    }
    n = (size_t)ps * 3U;
    errno = 0;
    fd = (int)syscall(__NR_memfd_create, "icheckmfd", MFD_CLOEXEC);
    if (fd < 0) {
        cp_appendf(d, cap, "memfd_create unavailable errno=%d\n", errno);
        return 0;
    }
    errno = 0;
    if (ftruncate(fd, (off_t)n) != 0) {
        cp_appendf(d, cap, "memfd ftruncate unavailable errno=%d\n", errno);
        close(fd);
        return 0;
    }
    memset(&st, 0, sizeof(st));
    errno = 0;
    if (fstat(fd, &st) != 0) {
        cp_appendf(d, cap, "memfd fstat unavailable errno=%d\n", errno);
        close(fd);
        return 0;
    }
    errno = 0;
    p = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        cp_appendf(d, cap, "memfd mmap unavailable errno=%d\n", errno);
        close(fd);
        return 0;
    }

    cnt1 = cp_parse_maps(&maps1);
    v1 = cp_vma_at(maps1, cnt1, (unsigned long)(uintptr_t)p);
    if (v1 == NULL) {
        free(maps1);
        (void)munmap(p, n);
        close(fd);
        cp_append(d, cap, "memfd mmap succeeded but mapping absent from maps\n");
        return 1;
    }
    ino = v1->inode;
    maj = v1->devmaj;
    minv = v1->devmin;
    off = v1->offset;
    v1_start = v1->start;
    v1_end = v1->end;
    free(maps1);

    addr = (unsigned long)(uintptr_t)p;
    end = addr + n;
    snprintf(mf, sizeof(mf), "/proc/self/map_files/%lx-%lx", v1_start, v1_end);
    errno = 0;
    mfd = open(mf, O_RDONLY | O_CLOEXEC);
    if (mfd < 0) {
        cp_appendf(d, cap, ": map_files readlink unavailable errno=%d\n", errno);
    } else {
        close(mfd);
        cp_appendf(d, cap, "map_files matched line: %s\n", mf);
    }

    mid = (char *)p + ps;
    errno = 0;
    if (mprotect(mid, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
        cp_appendf(d, cap, "memfd mprotect middle RW unavailable errno=%d\n", errno);
    } else {
        CpMapEnt *maps2 = NULL;
        int cnt2 = cp_parse_maps(&maps2);
        const CpMapEnt *v2 = cp_vma_at(maps2, cnt2, (unsigned long)(uintptr_t)mid);
        if (v2 == NULL || v2->perms[1] != 'w') {
            free(maps2);
            cp_append(d, cap, "memfd mprotect middle RW succeeded but maps perms lack w\n");
            (void)munmap(p, n);
            close(fd);
            return 1;
        }
        free(maps2);
        (void)mprotect(mid, (size_t)ps, PROT_READ);
    }

    errno = 0;
    if (munmap(p, n) != 0) {
        cp_appendf(d, cap, "memfd munmap unavailable errno=%d\n", errno);
        close(fd);
        return 0;
    }

    cnt3 = cp_parse_maps(&maps3);
    for (i = 0; i < cnt3; ++i) {
        if (maps3[i].start == addr && maps3[i].end == end && maps3[i].inode == ino &&
            maps3[i].devmaj == maj && maps3[i].devmin == minv && maps3[i].offset == off) {
            free(maps3);
            cp_appendf(d, cap, ": munmap succeeded but the same memfd mapping remains: inode=%lu\n", ino);
            close(fd);
            return 1;
        }
    }
    free(maps3);
    close(fd);

    cp_append(d, cap, "Active VMA state machine: mmap -> maps -> mprotect -> maps -> munmap -> maps. memfd=ok\n");
    return 0;
}

int probe_kernel_runtime(char *detail, size_t cap)
{
    struct utsname ul;
    struct utsname ur;
    long urc;
    int raw_ok;
    char os[128];
    size_t oslen;
    char ver[256];
    long pgsz;
    int gp;
    unsigned long auxp;
    pid_t pid;
    long pid_raw;
    char pmaxs[32];
    long pmax;
    int nnp_pr;
    long nnp_raw;
    int sc_pr;
    long sc_raw;
    char st[4096];
    int nnp_st;
    int sc_st;
    const char *iso;
    pid_t bad;
    long seize;
    int hit = 0;

    cp_init_detail(detail, cap);
    memset(&ul, 0, sizeof(ul));
    memset(&ur, 0, sizeof(ur));
    (void)uname(&ul);

    cp_sigsys_arm_reset();
    urc = cp_svc5(SYS_uname, (long)&ur, 0, 0, 0, 0);
    raw_ok = (!cp_sigsys_Consume() && !(urc < 0L && urc >= -4095L)) ? 1 : 0;

    os[0] = '\0';
    (void)cp_read_file_buf("/proc/sys/kernel/osrelease", os, sizeof(os));
    oslen = strlen(os);
    while (oslen > 0U && (os[oslen - 1U] == '\n' || os[oslen - 1U] == '\r')) {
        os[--oslen] = '\0';
    }

    ver[0] = '\0';
    (void)cp_read_file_buf("/proc/version", ver, sizeof(ver));

    pgsz = sysconf(_SC_PAGESIZE);
    gp = getpagesize();
    auxp = getauxval(AT_PAGESZ);

    pid = getpid();
    cp_sigsys_arm_reset();
    pid_raw = cp_svc5(SYS_getpid, 0, 0, 0, 0, 0);
    if (cp_sigsys_Consume()) {
        pid_raw = -1L;
    }

    pmaxs[0] = '\0';
    (void)cp_read_file_buf("/proc/sys/kernel/pid_max", pmaxs, sizeof(pmaxs));
    pmax = atol(pmaxs);

    nnp_pr = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    cp_sigsys_arm_reset();
    nnp_raw = cp_svc5(SYS_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (cp_sigsys_Consume()) {
        nnp_raw = -1L;
    }

    sc_pr = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    cp_sigsys_arm_reset();
    sc_raw = cp_svc5(SYS_prctl, PR_GET_SECCOMP, 0, 0, 0, 0);
    if (cp_sigsys_Consume()) {
        sc_raw = -1L;
    }

    st[0] = '\0';
    (void)cp_read_file_buf("/proc/self/status", st, sizeof(st));
    nnp_st = status_field_int(st, "NoNewPrivs:");
    sc_st = status_field_int(st, "Seccomp:");

    cp_appendf(detail, cap,
               "raw uname release=%s libc=%s osrelease=%s\n"
               "AT_PAGESZ vs getpagesize() auxp=%lu gp=%d sysconf=%ld\n"
               "impossiblePid= libc=%d raw=%ld pid_max=%ld\n"
               "NoNewPrivs: pr=%d raw=%ld st=%d\n"
               "Seccomp pr=%d raw=%ld st=%d",
               raw_ok ? ur.release : "-", ul.release, os,
               auxp, gp, pgsz,
               (int)pid, pid_raw, pmax,
               nnp_pr, nnp_raw, nnp_st,
               sc_pr, sc_raw, sc_st);

    if (raw_ok && ur.release[0] != '\0' && strcmp(ul.release, ur.release) != 0) {
        hit = 1;
        cp_append(detail, cap, "\nlibc/raw uname diverge");
    }
    if (os[0] != '\0' && strcmp(os, ul.release) != 0) {
        hit = 1;
        cp_append(detail, cap, "\nuname vs osrelease diverge");
    }
    if (auxp != 0UL && gp > 0 && (unsigned long)gp != auxp) {
        hit = 1;
        cp_append(detail, cap, "\nAT_PAGESZ vs getpagesize()");
    }
    if (pgsz > 0L && gp > 0 && pgsz != (long)gp) {
        hit = 1;
        cp_append(detail, cap, "\nAT_PAGESZ vs sysconf(_SC_PAGESIZE)");
    }
    if (pid_raw > 0L && pid_raw != (long)pid) {
        hit = 1;
        cp_append(detail, cap, "\ngetpid libc/raw");
    }
    if (pmax > 0L && ((long)pid >= pmax || pid < 1 || (pid_raw > 0L && pid_raw >= pmax))) {
        hit = 1;
        cp_append(detail, cap, "\nimpossiblePid");
    }
    if (nnp_st >= 0 && nnp_pr >= 0 && nnp_st != nnp_pr) {
        hit = 1;
        cp_append(detail, cap, "\nthread procfs NoNewPrivs vs raw prctl");
    }
    if (nnp_raw >= 0L && nnp_raw < 256L && nnp_pr >= 0 && nnp_raw != (long)nnp_pr) {
        hit = 1;
        cp_append(detail, cap, "\nNoNewPrivs libc/raw");
    }
    if (sc_st >= 0 && sc_pr >= 0 && sc_st != sc_pr) {
        hit = 1;
        cp_append(detail, cap, "\nSeccomp libc vs procfs");
    }
    if (sc_raw >= 0L && sc_raw < 256L && sc_pr >= 0 && sc_raw != (long)sc_pr) {
        hit = 1;
        cp_append(detail, cap, "\nSeccomp libc/raw");
    }
    if (ver[0] != '\0' && kernel_id_dirty(ul.release) != kernel_id_dirty(ver)) {
        hit = 1;
        cp_append(detail, cap, "\n/proc/version vs uname dirty split");
    }
    if (raw_ok && ur.release[0] != '\0' && kernel_id_dirty(ur.release) != kernel_id_dirty(ul.release)) {
        hit = 1;
        cp_append(detail, cap, "\nlibc/raw uname dirty split");
    }
    if (strstr(ul.version, "Toybox") != NULL || (raw_ok && strstr(ur.version, "Toybox") != NULL)) {
        hit = 1;
        cp_append(detail, cap, "\nuname.version Toybox");
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && strstr(iso, "timeout") == NULL) {
        char ru[128];
        char lu[128];
        (void)cp_snap_str(iso, "rawuname", ru, sizeof(ru));
        (void)cp_snap_str(iso, "uname", lu, sizeof(lu));
        if (ru[0] != '\0' && strcmp(ru, "-") != 0 && lu[0] != '\0' && strcmp(ru, lu) != 0) {
            hit = 1;
            cp_append(detail, cap, "\nisolate libc/raw uname diverge");
        }
    }

    if (os[0] == '\0') {
        int osfd;
        errno = 0;
        osfd = open("/proc/sys/kernel/osrelease", O_RDONLY | O_CLOEXEC);
        if (osfd < 0) {
            cp_appendf(detail, cap, "\n/proc/sys/kernel/osrelease unavailable errno=%d", errno);
        } else {
            cp_append(detail, cap, "\n/proc/sys/kernel/osrelease unavailable errno=");
            close(osfd);
        }
    }

    cp_append(detail, cap, "\n");
    if (vma_anon_state_machine(detail, cap)) {
        hit = 1;
    }
    if (vma_memfd_state_machine(detail, cap)) {
        hit = 1;
    }

    bad = (pmax > 1L) ? (pid_t)(pmax + 1L) : (pid_t)0x7ffffffe;
    errno = 0;
    seize = ptrace(PTRACE_SEIZE, bad, (void *)NULL, (void *)NULL);
    if (seize == 0L) {
        hit = 1;
        cp_appendf(detail, cap, "PTRACE_SEIZE unexpectedly succeeded for impossible pid=%d\n", (int)bad);
        (void)ptrace(PTRACE_DETACH, bad, (void *)NULL, (void *)NULL);
    }

    if (hit) {
        cp_append(detail, cap, "\nKernel Runtime Consistency Violation");
    } else {
        cp_append(detail, cap, "Kernel Runtime Consistency Check");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
