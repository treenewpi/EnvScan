#include "risk_checks.h"
#include <ctype.h>
#include <sys/utsname.h>

/*
 * Detection Point 60: uname() kernel architecture mismatch & emulator kernel release
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): uname() syscall / libc probe
 */
int check_uname_kernel_arch_and_release(void)
{
    struct utsname uts;
    char rel[256];
    size_t i;

    if (uname(&uts) != 0) {
        return RISK_ERROR;
    }

#if defined(__aarch64__) || defined(__arm__)
    /* ARM/ARM64 guest running atop an x86/x86_64 emulator kernel */
    if (strstr(uts.machine, "x86") != NULL ||
        strstr(uts.machine, "i686") != NULL ||
        strstr(uts.machine, "i386") != NULL) {
        return RISK_DETECTED;
    }
#endif

    snprintf(rel, sizeof(rel), "%s %s", uts.release, uts.version);
    for (i = 0; rel[i] != '\0'; ++i) {
        rel[i] = (char)tolower((unsigned char)rel[i]);
    }
    if (strstr(rel, "goldfish") != NULL ||
        strstr(rel, "ranchu") != NULL ||
        strstr(rel, "qemu") != NULL ||
        strstr(rel, "vbox") != NULL ||
        strstr(rel, "bluestacks") != NULL) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
