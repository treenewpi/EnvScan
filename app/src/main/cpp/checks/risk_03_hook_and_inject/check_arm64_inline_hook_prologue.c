#include "risk_checks.h"
#include <stdint.h>

/*
 * Detection Point 29: AArch64 function prologue inline-hook / software-breakpoint scan
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): InlineHook prologue verification on core exports
 *     Detects Dobby / And64InlineHook / Frida Gum trampolines:
 *       - LDR X16/X17, #8 ; BR X16/X17 (0x58000050/51 + 0xd61f0200/20)
 *       - Software breakpoint BRK #imm16 (0xd4200000 mask)
 */
int check_arm64_inline_hook_prologue(void)
{
#if defined(__aarch64__)
    static const char *const watched_syms[] = {
        "open",
        "openat",
        "access",
        "faccessat",
        "readlink",
        "fopen",
        "__system_property_get"
    };
    size_t i;

    for (i = 0; i < sizeof(watched_syms) / sizeof(watched_syms[0]); ++i) {
        void *sym = dlsym(RTLD_DEFAULT, watched_syms[i]);
        const uint32_t *insns;
        uint32_t i0;
        uint32_t i1;

        if (sym == NULL) {
            continue;
        }
        insns = (const uint32_t *)((uintptr_t)sym & 0x0000ffffffffffffULL);
        i0 = insns[0];
        i1 = insns[1];

        /* Software breakpoint BRK #imm */
        if ((i0 & 0xffe0001fU) == 0xd4200000U ||
            (i1 & 0xffe0001fU) == 0xd4200000U) {
            return RISK_DETECTED;
        }

        /* Absolute literal trampoline: LDR Xn, #8 ; BR Xn */
        if ((i0 & 0xffffffe0U) == 0x58000040U &&
            (i1 & 0xfffffc1fU) == 0xd61f0000U &&
            ((i0 & 0x1fU) == ((i1 >> 5) & 0x1fU))) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
#else
    return RISK_ERROR;
#endif
}
