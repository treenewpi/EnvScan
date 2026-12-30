#include "core_probe_support.h"

#if defined(__linux__) || defined(__ANDROID__)
#include <sched.h>
#endif

#ifndef HWCAP_CPUID
#define HWCAP_CPUID (1UL << 11)
#endif

/*
 * Pure-C11 Atomic Probe: ARM64 MIDR_EL1 server-CPU detection & 4-way cross-verification
 *
 * Risk tags emitted when anomalies are detected:
 *   - cpu midr error(kind=server_midr, chip=..., midr=0x...) :
 *       Hardware/sysfs/isolate MIDR_EL1 identifies a datacenter server or VM host CPU
 *       (ARM Neoverse N1/V1/N2/E1/V2/V3/N3, HiSilicon Kunpeng, Ampere Altra/One,
 *        Phytium, Cavium ThunderX, Fujitsu A64FX, Apple Silicon HVF, QEMU virtual CPU).
 *   - cpu midr error(kind=sysfs_missing) :
 *       App cannot read /sys/devices/system/cpu/cpuN/regs/identification/midr_el1.
 *   - cpu midr error(kind=hidden_cpu_cores) :
 *       readdir(/sys/devices/system/cpu) hides upper server cores while stat/svc reveals them.
 *   - cpu midr error(kind=sysfs_register_mismatch) :
 *       Spoofed sysfs midr_el1 disagrees with hardware EL0 `mrs midr_el1`.
 *   - cpu midr error(kind=cpuinfo_mismatch) :
 *       Spoofed /proc/cpuinfo cores disagree with hardware `mrs midr_el1` or sysfs `midr_el1`.
 *   - cpu midr error(kind=isolate_midr_mismatch) :
 *       `:iso` isolated process (uid 99xxx) observes a different MIDR_EL1 than main process.
 */

typedef struct {
    unsigned int impl;
    unsigned int part;
} CpCoreId;

static int core_set_has(const CpCoreId *arr, int cnt, unsigned int impl, unsigned int part)
{
    int i;
    for (i = 0; i < cnt; ++i) {
        if (arr[i].impl == impl && arr[i].part == part) {
            return 1;
        }
    }
    return 0;
}

static void core_set_add(CpCoreId *arr, int *cnt, int max_cnt, unsigned int impl, unsigned int part)
{
    if (*cnt < max_cnt && !core_set_has(arr, *cnt, impl, part)) {
        arr[*cnt].impl = impl;
        arr[*cnt].part = part;
        (*cnt)++;
    }
}

static const char *classify_server_or_vm_midr(unsigned int impl, unsigned int part)
{
    if (impl == 0x00U || part == 0x000U) {
        return "QEMU_Virtual_CPU";
    }
    if (impl == 0x61U) {
        return "Apple_Silicon_HVF_VM";
    }
    if (impl == 0xC0U) {
        return "Ampere_Altra_AmpereOne_Server";
    }
    if (impl == 0x70U) {
        return "Phytium_ARM_Server";
    }
    if (impl == 0x43U) {
        return "Cavium_Marvell_ThunderX_Server";
    }
    if (impl == 0x50U) {
        return "AppliedMicro_XGene_Server";
    }
    if (impl == 0x46U) {
        return "Fujitsu_A64FX_Server";
    }
    if (impl == 0x48U && (part == 0xD01U || part == 0xD02U || part == 0xD22U)) {
        return "HiSilicon_Kunpeng_Server";
    }
    if (impl == 0x41U) {
        switch (part) {
            case 0xD00U: return "ARM_Foundation_Simulator";
            case 0xD0CU: return "ARM_Neoverse-N1_Server";
            case 0xD40U: return "ARM_Neoverse-V1_Server";
            case 0xD49U: return "ARM_Neoverse-N2_Server";
            case 0xD4AU: return "ARM_Neoverse-E1_Server";
            case 0xD4FU: return "ARM_Neoverse-V2_Server";
            case 0xD83U: return "ARM_Neoverse-V3AE_Server";
            case 0xD84U: return "ARM_Neoverse-V3_Server";
            case 0xD8EU: return "ARM_Neoverse-N3_Server";
            default:
                break;
        }
    }
    return NULL;
}

static int parse_cpuinfo_cores(const char *cpuinfo, CpCoreId *out_cores, int max_cores)
{
    const char *sp = cpuinfo;
    int have_impl = 0;
    unsigned int cur_impl = 0U;
    int count = 0;

    if (cpuinfo == NULL) {
        return 0;
    }
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[256];
        const char *colon;

        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';

        colon = strchr(line, ':');
        if (colon != NULL) {
            if (strncmp(line, "CPU implementer", 15U) == 0) {
                cur_impl = (unsigned int)strtoul(colon + 1, NULL, 0);
                have_impl = 1;
            } else if (strncmp(line, "CPU part", 8U) == 0) {
                unsigned int part = (unsigned int)strtoul(colon + 1, NULL, 0);
                unsigned int impl = have_impl ? cur_impl : 0x41U;
                core_set_add(out_cores, &count, max_cores, impl, part);
            }
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }
    return count;
}

int probe_cpu_midr(char *detail, size_t cap)
{
#if defined(__aarch64__)
    uint64_t sysfs_val[64];
    int sysfs_ok[64];
    CpCoreId sysfs_cores[16];
    CpCoreId hw_cores[16];
    CpCoreId ci_cores[16];
    int sysfs_cnt = 0;
    int sysfs_core_cnt = 0;
    int hw_core_cnt = 0;
    int ci_core_cnt = 0;
    int present_cpus = 0;
    int readdir_cpus = 0;
    int online_missing_midr = 0;
    int first_sysfs_errno = 0;
    int sysfs_reg_mismatch = 0;
    int cpuinfo_mismatch = 0;
    const char *server_chip = NULL;
    uint64_t server_midr_val = 0ULL;
    const char *server_source = "hw_mrs";
    uint64_t first_hw_midr = 0ULL;
    uint64_t first_sys_midr = 0ULL;
    unsigned long hwcap;
    int has_el0_cpuid;
    char *cpuinfo;
    const char *iso_snap;
    char iso_mrs_hex[32];
    char iso_sys_hex[32];
    int cpu;
    int i;
    int hit = 0;

    cp_init_detail(detail, cap);
    memset(sysfs_val, 0, sizeof(sysfs_val));
    memset(sysfs_ok, 0, sizeof(sysfs_ok));

    /* 0. Count visible cpuN entries via readdir(/sys/devices/system/cpu) */
    {
        DIR *cdir = opendir("/sys/devices/system/cpu");
        if (cdir != NULL) {
            struct dirent *de;
            while ((de = readdir(cdir)) != NULL) {
                if (strncmp(de->d_name, "cpu", 3U) == 0 &&
                    de->d_name[3] >= '0' && de->d_name[3] <= '9') {
                    int k = 3;
                    while (de->d_name[k] >= '0' && de->d_name[k] <= '9') {
                        ++k;
                    }
                    if (de->d_name[k] == '\0') {
                        int cid = atoi(de->d_name + 3);
                        if (cid >= 0 && cid < 64) {
                            ++readdir_cpus;
                        }
                    }
                }
            }
            closedir(cdir);
        }
    }

    /* 1. Read /sys/devices/system/cpu/cpuN/regs/identification/midr_el1 (via libc + raw svc) */
    for (cpu = 0; cpu < 64; ++cpu) {
        char cpu_dir[80];
        char midr_path[112];
        CpPathObs dir_obs;
        char buf[64];

        snprintf(cpu_dir, sizeof(cpu_dir), "/sys/devices/system/cpu/cpu%d", cpu);
        dir_obs = cp_observe_path(cpu_dir);
        if (!cp_obs_exists(&dir_obs)) {
            continue;
        }
        ++present_cpus;

        snprintf(midr_path, sizeof(midr_path),
                 "/sys/devices/system/cpu/cpu%d/regs/identification/midr_el1", cpu);
        errno = 0;
        if (cp_read_file_buf(midr_path, buf, sizeof(buf)) <= 0) {
            char on_path[96];
            char on_buf[16];
            if (first_sysfs_errno == 0) {
                first_sysfs_errno = errno ? errno : ENOENT;
            }
            snprintf(on_path, sizeof(on_path), "/sys/devices/system/cpu/cpu%d/online", cpu);
            if (cpu == 0 ||
                (cp_read_file_buf(on_path, on_buf, sizeof(on_buf)) > 0 && on_buf[0] != '0')) {
                ++online_missing_midr;
            }
            continue;
        }
        {
            uint64_t v = (uint64_t)strtoull(buf, NULL, 0) & 0xFFFFFFFFULL;
            if (v != 0ULL) {
                unsigned int impl = (unsigned int)((v >> 24) & 0xFFULL);
                unsigned int part = (unsigned int)((v >> 4) & 0xFFFULL);
                const char *sc = classify_server_or_vm_midr(impl, part);
                sysfs_val[cpu] = v;
                sysfs_ok[cpu] = 1;
                ++sysfs_cnt;
                if (first_sys_midr == 0ULL) {
                    first_sys_midr = v;
                }
                core_set_add(sysfs_cores, &sysfs_core_cnt, 16, impl, part);
                if (sc != NULL && server_chip == NULL) {
                    server_chip = sc;
                    server_midr_val = v;
                    server_source = "sysfs";
                }
            }
        }
    }

    if (sysfs_cnt == 0 || online_missing_midr > 0) {
        hit = 1;
        cp_appendf(detail, cap,
                   "cpu midr error(kind=sysfs_missing) readable=%d present_cpus=%d online_missing=%d errno=%d\n",
                   sysfs_cnt, present_cpus, online_missing_midr, first_sysfs_errno);
    }
    if (readdir_cpus > 0 && present_cpus > readdir_cpus) {
        hit = 1;
        cp_appendf(detail, cap,
                   "cpu midr error(kind=hidden_cpu_cores) readdir_cpus=%d stat_cpus=%d sysfs_midr=%d\n",
                   readdir_cpus, present_cpus, sysfs_cnt);
    }

    /* 2. Read hardware MIDR_EL1 via ARM64 EL0 MRS trap (probing all CPUs 0..63 including hidden cores) */
    hwcap = getauxval(AT_HWCAP);
    has_el0_cpuid = ((hwcap & HWCAP_CPUID) != 0UL) ? 1 : 0;
    if (!has_el0_cpuid) {
        hit = 1;
        cp_append(detail, cap, "cpu midr error(kind=el0_cpuid_unavailable) AT_HWCAP lacks HWCAP_CPUID\n");
    } else {
        uint64_t cur_reg = 0ULL;
        __asm__ volatile("mrs %0, midr_el1" : "=r"(cur_reg));
        cur_reg &= 0xFFFFFFFFULL;
        if (cur_reg == 0ULL) {
            hit = 1;
            cp_append(detail, cap, "cpu midr error(kind=el0_cpuid_unavailable) mrs midr_el1 returned 0\n");
        } else {
            unsigned int cimpl = (unsigned int)((cur_reg >> 24) & 0xFFULL);
            unsigned int cpart = (unsigned int)((cur_reg >> 4) & 0xFFFULL);
            const char *sc = classify_server_or_vm_midr(cimpl, cpart);
            first_hw_midr = cur_reg;
            core_set_add(hw_cores, &hw_core_cnt, 16, cimpl, cpart);
            if (sc != NULL) {
                server_chip = sc;
                server_midr_val = cur_reg;
                server_source = "hw_mrs";
            }
        }

#if defined(__linux__) || defined(__ANDROID__)
        {
            cpu_set_t orig_mask;
            CPU_ZERO(&orig_mask);
            if (sched_getaffinity(0, sizeof(orig_mask), &orig_mask) == 0) {
                for (cpu = 0; cpu < 64; ++cpu) {
                    cpu_set_t pin;
                    CPU_ZERO(&pin);
                    CPU_SET(cpu, &pin);
                    /* Deliberately attempt pinning even beyond orig_mask to probe hidden server cores */
                    if (sched_setaffinity(0, sizeof(pin), &pin) == 0) {
                        uint64_t r = 0ULL;
                        unsigned int rimpl;
                        unsigned int rpart;
                        const char *sc;
                        __asm__ volatile("mrs %0, midr_el1" : "=r"(r));
                        r &= 0xFFFFFFFFULL;
                        rimpl = (unsigned int)((r >> 24) & 0xFFULL);
                        rpart = (unsigned int)((r >> 4) & 0xFFFULL);
                        if (r != 0ULL) {
                            core_set_add(hw_cores, &hw_core_cnt, 16, rimpl, rpart);
                            sc = classify_server_or_vm_midr(rimpl, rpart);
                            if (sc != NULL) {
                                server_chip = sc;
                                server_midr_val = r;
                                server_source = "hw_mrs_pinned";
                            }
                            if (sysfs_ok[cpu] && sysfs_val[cpu] != r) {
                                sysfs_reg_mismatch = 1;
                            }
                        }
                    }
                }
                (void)sched_setaffinity(0, sizeof(orig_mask), &orig_mask);
            }
        }
#endif
    }

    if (sysfs_core_cnt > 0 && hw_core_cnt > 0) {
        for (i = 0; i < hw_core_cnt; ++i) {
            if (!core_set_has(sysfs_cores, sysfs_core_cnt, hw_cores[i].impl, hw_cores[i].part)) {
                sysfs_reg_mismatch = 1;
                break;
            }
        }
    }

    /* 3. Cross-check `:iso` isolated process (uid 99xxx) MIDR_EL1 against main process */
    iso_snap = cp_isolate_snap();
    iso_mrs_hex[0] = '\0';
    iso_sys_hex[0] = '\0';
    if (cp_snap_str(iso_snap, "iso_mrs", iso_mrs_hex, sizeof(iso_mrs_hex))) {
        uint64_t im = (uint64_t)strtoull(iso_mrs_hex, NULL, 0) & 0xFFFFFFFFULL;
        if (im != 0ULL) {
            unsigned int iimpl = (unsigned int)((im >> 24) & 0xFFULL);
            unsigned int ipart = (unsigned int)((im >> 4) & 0xFFFULL);
            const char *sc = classify_server_or_vm_midr(iimpl, ipart);
            if (sc != NULL && server_chip == NULL) {
                server_chip = sc;
                server_midr_val = im;
                server_source = "isolated_mrs";
            }
            if (hw_core_cnt > 0 &&
                !core_set_has(hw_cores, hw_core_cnt, iimpl, ipart) &&
                (sysfs_core_cnt == 0 || !core_set_has(sysfs_cores, sysfs_core_cnt, iimpl, ipart))) {
                hit = 1;
                cp_appendf(detail, cap,
                           "cpu midr error(kind=isolate_midr_mismatch) iso_mrs=0x%08llx main_mrs=0x%08llx\n",
                           (unsigned long long)im, (unsigned long long)first_hw_midr);
            }
        }
    }
    if (cp_snap_str(iso_snap, "iso_sys_midr", iso_sys_hex, sizeof(iso_sys_hex))) {
        uint64_t ism = (uint64_t)strtoull(iso_sys_hex, NULL, 0) & 0xFFFFFFFFULL;
        if (ism != 0ULL) {
            unsigned int iimpl = (unsigned int)((ism >> 24) & 0xFFULL);
            unsigned int ipart = (unsigned int)((ism >> 4) & 0xFFFULL);
            const char *sc = classify_server_or_vm_midr(iimpl, ipart);
            if (sc != NULL && server_chip == NULL) {
                server_chip = sc;
                server_midr_val = ism;
                server_source = "isolated_sysfs";
            }
            if (sysfs_core_cnt > 0 && !core_set_has(sysfs_cores, sysfs_core_cnt, iimpl, ipart)) {
                hit = 1;
                cp_appendf(detail, cap,
                           "cpu midr error(kind=isolate_midr_mismatch) iso_sys_midr=0x%08llx main_sys_midr=0x%08llx\n",
                           (unsigned long long)ism, (unsigned long long)first_sys_midr);
            }
        }
    }

    /* 4. Cross-verify /proc/cpuinfo against hardware MIDR_EL1 & sysfs midr_el1 */
    cpuinfo = cp_read_file_alloc("/proc/cpuinfo", 65536U, NULL);
    ci_core_cnt = parse_cpuinfo_cores(cpuinfo, ci_cores, 16);
    if (cpuinfo != NULL) {
        free(cpuinfo);
    }

    for (i = 0; i < ci_core_cnt; ++i) {
        const char *sc = classify_server_or_vm_midr(ci_cores[i].impl, ci_cores[i].part);
        if (sc != NULL && server_chip == NULL) {
            server_chip = sc;
            server_midr_val = ((uint64_t)ci_cores[i].impl << 24) | ((uint64_t)ci_cores[i].part << 4);
            server_source = "cpuinfo";
        }
    }

    if (ci_core_cnt > 0) {
        if (hw_core_cnt > 0) {
            for (i = 0; i < hw_core_cnt; ++i) {
                if (!core_set_has(ci_cores, ci_core_cnt, hw_cores[i].impl, hw_cores[i].part)) {
                    cpuinfo_mismatch = 1;
                    break;
                }
            }
        }
        if (sysfs_core_cnt > 0) {
            for (i = 0; i < ci_core_cnt; ++i) {
                if (!core_set_has(sysfs_cores, sysfs_core_cnt, ci_cores[i].impl, ci_cores[i].part)) {
                    cpuinfo_mismatch = 1;
                    break;
                }
            }
        }
    }

    if (server_chip != NULL) {
        hit = 1;
        cp_appendf(detail, cap,
                   "cpu midr error(kind=server_midr, chip=%s, source=%s, midr=0x%08llx)\n",
                   server_chip, server_source, (unsigned long long)server_midr_val);
    }
    if (sysfs_reg_mismatch) {
        hit = 1;
        cp_appendf(detail, cap,
                   "cpu midr error(kind=sysfs_register_mismatch) hw_mrs=0x%08llx sysfs=0x%08llx\n",
                   (unsigned long long)first_hw_midr, (unsigned long long)first_sys_midr);
    }
    if (cpuinfo_mismatch) {
        hit = 1;
        cp_append(detail, cap,
                  "cpu midr error(kind=cpuinfo_mismatch) /proc/cpuinfo cores disagree with hardware MIDR_EL1\n");
    }

    /* Append full diagnostic telemetry */
    cp_appendf(detail, cap, "sysfs_cpus=%d/%d(readdir=%d) hw_mrs=0x%08llx iso_mrs=%s hw_clusters=[",
               sysfs_cnt, present_cpus, readdir_cpus,
               (unsigned long long)first_hw_midr,
               iso_mrs_hex[0] ? iso_mrs_hex : "-");
    for (i = 0; i < hw_core_cnt; ++i) {
        cp_appendf(detail, cap, "%s0x%02x:0x%03x", (i > 0) ? "," : "", hw_cores[i].impl, hw_cores[i].part);
    }
    cp_append(detail, cap, "] sysfs_clusters=[");
    for (i = 0; i < sysfs_core_cnt; ++i) {
        cp_appendf(detail, cap, "%s0x%02x:0x%03x", (i > 0) ? "," : "", sysfs_cores[i].impl, sysfs_cores[i].part);
    }
    cp_append(detail, cap, "] cpuinfo_clusters=[");
    for (i = 0; i < ci_core_cnt; ++i) {
        cp_appendf(detail, cap, "%s0x%02x:0x%03x", (i > 0) ? "," : "", ci_cores[i].impl, ci_cores[i].part);
    }
    cp_append(detail, cap, "]");

    return hit ? CP_HIT : CP_CLEAN;
#else
    cp_set_str(detail, cap, "ARM64 MIDR_EL1 check requires aarch64 target");
    return CP_NA;
#endif
}
