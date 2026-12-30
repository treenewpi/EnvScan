#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 02: Custom rooted ROM / engineering backdoor binaries
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /system/(x)bin/{conbb,cufaevdd,cufsdosck,cufsmgr}
 */
int check_su_custom_rom_backdoors(void)
{
    static const char *const backdoor_paths[] = {
        "/system/bin/conbb",
        "/system/bin/cufaevdd",
        "/system/bin/cufsdosck",
        "/system/bin/cufsmgr",
        "/system/xbin/conbb",
        "/system/xbin/cufaevdd",
        "/system/xbin/cufsdosck",
        "/system/xbin/cufsmgr"
    };
    size_t i;

    for (i = 0; i < sizeof(backdoor_paths) / sizeof(backdoor_paths[0]); ++i) {
        if (access(backdoor_paths[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
