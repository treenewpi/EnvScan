#include "risk_checks.h"
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/syscall.h>
#endif

/*
 * Detection Point 03: Direct faccessat syscall vs libc access() dual-channel probe
 * Vendors:
 *   - 02_爱加密 (libijm-emulator.so: Java_cn_ijiami_callm_m_Ceu_n0 @ 0xc3e0)
 *     Calls libc access(path, F_OK); if it fails, invokes raw __NR_faccessat (48)
 *     with AT_FDCWD (-100) to uncover root/emulator files hidden by PLT/inline hooks.
 */
int check_faccessat_direct_syscall(void)
{
#if defined(__linux__) || defined(__ANDROID__)
    static const char *const probe_paths[] = {
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/su/bin/su",
        "/dev/qemu_pipe",
        "/data/data/com.bignox"
    };
    size_t i;

    for (i = 0; i < sizeof(probe_paths) / sizeof(probe_paths[0]); ++i) {
        int libc_rc = access(probe_paths[i], F_OK);
        long sys_rc;
#if defined(__aarch64__)
        register long x0 __asm__("x0") = -100L; /* AT_FDCWD */
        register const char *x1 __asm__("x1") = probe_paths[i];
        register long x2 __asm__("x2") = F_OK;
        register long x3 __asm__("x3") = 0L;
        register long x8 __asm__("x8") = 48L;   /* __NR_faccessat on AArch64 */
        __asm__ volatile("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                         : "memory", "cc");
        sys_rc = x0;
#elif defined(SYS_faccessat)
        sys_rc = syscall(SYS_faccessat, AT_FDCWD, probe_paths[i], F_OK, 0);
#else
        sys_rc = (long)libc_rc;
#endif
        if (libc_rc == 0 || sys_rc == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
#else
    return RISK_ERROR;
#endif
}
