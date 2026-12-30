#include "risk_checks.h"
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
#include <elf.h>
#include <link.h>
extern ElfW(Dyn) _DYNAMIC[] __attribute__((weak));
#endif

/*
 * Detection Point 14: ELF PT_DYNAMIC DT_DEBUG / linker r_debug inspection
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): DT_DEBUG dynamic tag scan
 *   - 02_爱加密   (libexec.so): linker r_debug (__dl__ZL12r_debug_tail) check
 */
int check_elf_dt_debug_rdebug(void)
{
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
    const ElfW(Dyn) *dyn;

    if (_DYNAMIC == NULL) {
        return RISK_ERROR;
    }
    for (dyn = _DYNAMIC; dyn->d_tag != DT_NULL; ++dyn) {
        if (dyn->d_tag == DT_DEBUG && dyn->d_un.d_ptr != 0) {
            const struct r_debug *dbg =
                (const struct r_debug *)(uintptr_t)dyn->d_un.d_ptr;
            if (dbg->r_state != RT_CONSISTENT) {
                return RISK_DETECTED;
            }
        }
    }
    return RISK_CLEAN;
#else
    return RISK_ERROR;
#endif
}
