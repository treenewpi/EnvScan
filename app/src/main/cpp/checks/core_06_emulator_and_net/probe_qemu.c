#include "core_probe_support.h"

#if defined(__linux__) || defined(__ANDROID__)
#include <linux/perf_event.h>
#endif

#if defined(__aarch64__)
typedef long (*cp_addfn_t)(long);

static void icache_emit(uint32_t *code, uint32_t imm)
{
    code[0] = 0x91000000u | ((imm & 0xfffu) << 10);
    code[1] = 0xD65F03C0u;
}

static void icache_sync(void *page)
{
    __builtin___clear_cache((char *)page, (char *)page + 8);
    __asm__ volatile("isb" ::: "memory");
}

static int emuck_smc_once(void)
{
    void *page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *code;
    cp_addfn_t fn = (cp_addfn_t)0;
    long r1;
    long r2;
    long r3;

    if (page == MAP_FAILED) {
        return 255;
    }
    code = (uint32_t *)page;
    memcpy(&fn, &page, sizeof(fn));

    icache_emit(code, 1U);
    icache_sync(page);
    r1 = fn(0L);
    icache_emit(code, 100U);
    r2 = fn(0L);
    icache_sync(page);
    r3 = fn(0L);
    (void)munmap(page, 4096U);

    if (r1 == 1L && r2 == 1L && r3 == 100L) {
        return 10;
    }
    if (r1 == 1L && r2 == 100L && r3 == 100L) {
        return 1;
    }
    return 2;
}

static void emuck_on_sig(int sig)
{
    if (sig == SIGILL) {
        _exit(109);
    }
    if (sig == SIGSEGV) {
        _exit(111);
    }
    if (sig == SIGBUS) {
        _exit(107);
    }
    if (sig == SIGTRAP) {
        _exit(105);
    }
    if (sig == SIGABRT) {
        _exit(106);
    }
    _exit(50);
}

static int emuck_fork_check(void)
{
    pid_t pid;
    int st = 0;
    int i;

    if ((getuid() % 100000U) >= 90000U) {
        return -2;
    }
    pid = fork();
    if (pid < 0) {
        return 33;
    }
    if (pid == 0) {
        signal(SIGILL, emuck_on_sig);
        signal(SIGSEGV, emuck_on_sig);
        signal(SIGBUS, emuck_on_sig);
        signal(SIGTRAP, emuck_on_sig);
        signal(SIGABRT, emuck_on_sig);
        _exit(emuck_smc_once());
    }
    for (i = 0; i < 20; ++i) {
        if (waitpid(pid, &st, WNOHANG) == pid) {
            break;
        }
        usleep(50000);
        if (i == 19) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &st, 0);
            return 44;
        }
    }
    if (WIFSIGNALED(st)) {
        return 50;
    }
    if (WIFEXITED(st)) {
        return WEXITSTATUS(st);
    }
    return 50;
}

static uint64_t read_midr(int *got)
{
    char path[96];
    int cpu;

    if (got != NULL) {
        *got = 0;
    }
    for (cpu = 0; cpu < 8; ++cpu) {
        int fd;
        char buf[64];
        ssize_t n;

        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/regs/identification/midr_el1", cpu);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        memset(buf, 0, sizeof(buf));
        n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n <= 0) {
            continue;
        }
        buf[n] = '\0';
        if (got != NULL) {
            *got = 1;
        }
        return (uint64_t)strtoull(buf, NULL, 16);
    }
    return 0ULL;
}
#endif

int probe_qemu(char *detail, size_t cap)
{
    static const char *const emu_files[] = {
        "/dev/qemu_pipe",
        "/dev/goldfish_pipe",
        "/dev/socket/qemud",
        "/sys/qemu_trace",
        "/dev/socket/genyd",
        "/dev/socket/baseband_genyd",
        "/system/bin/qemu-props",
        "/init.goldfish.rc",
        "/init.ranchu.rc",
        "/sys/bus/platform/drivers/goldfish_pipe",
        "/sys/bus/platform/drivers/goldfish_sync",
        NULL
    };
    char q[PROP_VALUE_MAX];
    char qboot[PROP_VALUE_MAX];
    char hw[PROP_VALUE_MAX];
    char fp[PROP_VALUE_MAX];
    char prod[PROP_VALUE_MAX];
    char board[PROP_VALUE_MAX];
    char cpu[4096];
    int i;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.kernel.qemu", q, sizeof(q));
    cp_get_prop("ro.boot.qemu", qboot, sizeof(qboot));
    cp_get_prop("ro.hardware", hw, sizeof(hw));
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.product.model", prod, sizeof(prod));
    cp_get_prop("ro.product.board", board, sizeof(board));

    hit = (strcmp(q, "1") == 0 ||
           strcmp(qboot, "1") == 0 ||
           strstr(hw, "goldfish") != NULL ||
           strstr(hw, "ranchu") != NULL ||
           strstr(fp, "generic") != NULL ||
           cp_path_visible("/system/lib/libc_malloc_debug_qemu.so") ||
           cp_path_visible("/init.andy.cloud.rc")) ? 1 : 0;

    cp_appendf(detail, cap, "qemu=%s hw=%s", q, hw);

    for (i = 0; emu_files[i] != NULL; ++i) {
        if (cp_path_visible(emu_files[i])) {
            hit = 1;
            cp_appendf(detail, cap, " %s", emu_files[i]);
        }
    }

    cpu[0] = '\0';
    (void)cp_read_file_buf("/proc/cpuinfo", cpu, sizeof(cpu));
    if (cp_blob_has_ci(cpu, "goldfish") ||
        cp_blob_has_ci(cpu, "ranchu") ||
        cp_blob_has_ci(cpu, "hypervisor")) {
        hit = 1;
        cp_append(detail, cap, " cpuinfo-emu");
    }

    if (cp_blob_has_ci(prod, "sdk") ||
        cp_blob_has_ci(prod, "emulator") ||
        cp_blob_has_ci(board, "goldfish") ||
        cp_blob_has_ci(board, "ranchu")) {
        hit = 1;
        cp_appendf(detail, cap, " model=%s", prod);
    }

#if defined(__aarch64__)
    {
        uint64_t ctr = 0ULL;
        int dic;
        int idc;
        void *page;
        uint32_t *code;
        cp_addfn_t fn = (cp_addfn_t)0;
        long r1;
        long r2;
        long r3;
        const int n_iter = 120;
        uint64_t t0;
        uint64_t t1;
        uint64_t t2;
        uint64_t t3;
        double smc;
        double st_ticks;
        double smc_ratio;
        int harvard;
        int unified;
        int emuck;
        int midr_got = 0;
        uint64_t midr;
        unsigned int impl;
        unsigned int part;
        unsigned long hwcap;
        int aes;

        __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
        dic = (int)((ctr >> 29) & 1ULL);
        idc = (int)((ctr >> 28) & 1ULL);

        page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) {
            cp_append(detail, cap, " icache=mmap_fail");
            return hit ? CP_HIT : CP_CLEAN;
        }
        code = (uint32_t *)page;
        memcpy(&fn, &page, sizeof(fn));

        icache_emit(code, 1U);
        icache_sync(page);
        r1 = fn(0L);
        icache_emit(code, 100U);
        r2 = fn(0L);
        icache_sync(page);
        r3 = fn(0L);

        t0 = cp_ticks_now();
        for (i = 0; i < n_iter; ++i) {
            icache_emit(code, (uint32_t)(1 + (i & 1)));
            icache_sync(page);
            (void)fn(0L);
        }
        t1 = cp_ticks_now();
        t2 = cp_ticks_now();
        for (i = 0; i < n_iter; ++i) {
            (void)fn(0L);
        }
        t3 = cp_ticks_now();
        (void)munmap(page, 4096U);

        smc = (double)(t1 - t0);
        st_ticks = (double)(t3 - t2);
        smc_ratio = (st_ticks > 1.0) ? (smc / st_ticks) : 0.0;

        cp_appendf(detail, cap, " DIC=%d IDC=%d r1=%ld r2=%ld r3=%ld smc_ratio=%.1f",
                   dic, idc, r1, r2, r3, smc_ratio);

        harvard = (r1 == 1L && r2 == 1L && r3 == 100L) ? 1 : 0;
        unified = (r1 == 1L && r2 == 100L && r3 == 100L) ? 1 : 0;
        if (harvard) {
            cp_append(detail, cap, " Harvard I/D split");
        } else if (dic == 0 && unified) {
            hit = 1;
            cp_append(detail, cap, " dcache=ccache (store visible in I-cache without invalidate)");
        } else if (smc_ratio > 80.0 && r1 == 1L && r3 == 100L) {
            hit = 1;
            cp_append(detail, cap, " smc TB-cache slow (qemu/unidbg)");
        }

        emuck = emuck_fork_check();
        cp_appendf(detail, cap, " emuck=%d", emuck);
        if (emuck >= 0 && emuck != 10 && emuck != -2 && emuck != 33) {
            hit = 1;
            cp_append(detail, cap, " (emuck SMC not-Harvard)");
        }

        midr = read_midr(&midr_got);
        impl = (unsigned int)((midr >> 24) & 0xffULL);
        part = (unsigned int)((midr >> 4) & 0xfffULL);
        cp_appendf(detail, cap, " midr=%s0x%llx impl=0x%x part=0x%x",
                   midr_got ? "" : "na/", (unsigned long long)midr, impl, part);
        if (midr_got && midr == 0ULL) {
            hit = 1;
            cp_append(detail, cap, " (MIDR zero)");
        }
        if (midr_got && impl == 0x61U) {
            hit = 1;
            cp_append(detail, cap, " (Apple MIDR on Android)");
        }

        hwcap = getauxval(AT_HWCAP);
        aes = ((hwcap & (unsigned long)HWCAP_AES) != 0UL) ? 1 : 0;
        cp_append(detail, cap, aes ? " AES=1" : " AES=0");
        if (!aes && (strcmp(q, "1") == 0 || strstr(hw, "goldfish") != NULL || midr == 0ULL)) {
            hit = 1;
            cp_append(detail, cap, " (no AES + emu marks)");
        }

#if defined(__linux__) || defined(__ANDROID__)
        {
            struct perf_event_attr pe;
            long cfd;
            long ifd;

            memset(&pe, 0, sizeof(pe));
            pe.type = PERF_TYPE_HARDWARE;
            pe.size = (uint32_t)sizeof(pe);
            pe.config = PERF_COUNT_HW_CPU_CYCLES;
            pe.disabled = 1;
            pe.exclude_kernel = 1;
            pe.exclude_hv = 1;
            cfd = syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
            pe.config = PERF_COUNT_HW_INSTRUCTIONS;
            ifd = syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
            if (cfd >= 0L && ifd >= 0L) {
                volatile uint64_t acc = 1ULL;
                uint64_t cycles = 0ULL;
                uint64_t ins = 0ULL;
                double cpi;

                (void)ioctl((int)cfd, PERF_EVENT_IOC_RESET, 0);
                (void)ioctl((int)ifd, PERF_EVENT_IOC_RESET, 0);
                (void)ioctl((int)cfd, PERF_EVENT_IOC_ENABLE, 0);
                (void)ioctl((int)ifd, PERF_EVENT_IOC_ENABLE, 0);
                for (i = 0; i < 20000; ++i) {
                    acc = acc * 6364136223846793005ULL + (uint64_t)i;
                }
                (void)ioctl((int)cfd, PERF_EVENT_IOC_DISABLE, 0);
                (void)ioctl((int)ifd, PERF_EVENT_IOC_DISABLE, 0);
                (void)read((int)cfd, &cycles, sizeof(cycles));
                (void)read((int)ifd, &ins, sizeof(ins));
                close((int)cfd);
                close((int)ifd);

                cpi = (ins != 0ULL) ? ((double)cycles / (double)ins) : 0.0;
                cp_appendf(detail, cap, " pmc_cpi=%.3f cyc=%llu ins=%llu",
                           cpi, (unsigned long long)cycles, (unsigned long long)ins);
                (void)acc;
                if (cycles == 0ULL && ins == 0ULL) {
                    hit = 1;
                    cp_append(detail, cap, " (PMC zero)");
                }
            } else {
                cp_append(detail, cap, " pmc=na");
                if (cfd >= 0L) {
                    close((int)cfd);
                }
                if (ifd >= 0L) {
                    close((int)ifd);
                }
            }
        }
#else
        cp_append(detail, cap, " pmc=na");
#endif
    }
#else
    cp_append(detail, cap, " icache=not_arm64");
#endif

    return hit ? CP_HIT : CP_CLEAN;
}
