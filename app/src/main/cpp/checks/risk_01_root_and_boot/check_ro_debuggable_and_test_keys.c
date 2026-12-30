#include "risk_checks.h"

/*
 * Detection Point 08: ro.debuggable=1, ro.secure=0, or ro.build.tags=test-keys
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): ro.debuggable check
 *   - 01_梆梆加固 (libbangcle_risk.so): ROOT / RISK_ENV build property checks
 */
int check_ro_debuggable_and_test_keys(void)
{
    char val[128];

    RISK_GET_PROP("ro.debuggable", val, sizeof(val));
    if (strcmp(val, "1") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.secure", val, sizeof(val));
    if (strcmp(val, "0") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.build.tags", val, sizeof(val));
    if (val[0] != '\0' && strstr(val, "test-keys") != NULL) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
