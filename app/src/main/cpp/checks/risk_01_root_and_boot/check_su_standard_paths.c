#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 01: Standard su binary paths
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /sbin/su, /su/bin/su, /system/bin/su, ...
 *   - 01_梆梆加固 (libbangcle_risk.so): ROOT check
 *   - 02_爱加密   (libexec.so): standard root path probe
 */
int check_su_standard_paths(void)
{
    static const char *const su_paths[] = {
        "/sbin/su",
        "/su/bin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/system/bin/failsafe/su",
        "/system/sd/xbin/su",
        "/system_ext/bin/su",
        "/product/bin/su",
        "/vendor/bin/su",
        "/odm/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/apex/com.android.runtime/bin/su"
    };
    size_t i;

    for (i = 0; i < sizeof(su_paths) / sizeof(su_paths[0]); ++i) {
        if (access(su_paths[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
