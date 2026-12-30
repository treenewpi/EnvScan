#include "risk_checks.h"

/*
 * Detection Point 28: Runtime VM library property tamper (persist.sys.dalvik.vm.lib*)
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): persist.sys.dalvik.vm.lib / .2
 *   - 03_娜迦加固 (libxloader.so): persist.sys.dalvik.vm.lib / .2
 */
int check_dalvik_vm_lib_tamper(void)
{
    char val[128];

    RISK_GET_PROP("persist.sys.dalvik.vm.lib.2", val, sizeof(val));
    if (val[0] != '\0' && strcmp(val, "libart.so") != 0 &&
        strcmp(val, "libartd.so") != 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("persist.sys.dalvik.vm.lib", val, sizeof(val));
    if (val[0] != '\0' && strcmp(val, "libart.so") != 0 &&
        strcmp(val, "libartd.so") != 0) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
