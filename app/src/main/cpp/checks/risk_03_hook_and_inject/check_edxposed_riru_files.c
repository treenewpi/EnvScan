#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 20: EdXposed / Riru / Xposed filesystem artifacts
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /system/lib/libriru_edxp.so, /system/lib64/libriru_edxp.so
 */
int check_edxposed_riru_files(void)
{
    static const char *const files[] = {
        "/system/lib/libriru_edxp.so",
        "/system/lib64/libriru_edxp.so",
        "/system/framework/XposedBridge.jar",
        "/system/bin/app_process.orig",
        "/system/bin/app_process32_xposed",
        "/system/bin/app_process64_xposed",
        "/data/misc/riru",
        "/data/adb/lspd"
    };
    size_t i;

    for (i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        if (access(files[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
