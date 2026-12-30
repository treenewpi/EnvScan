#include "risk_checks.h"

/*
 * Detection Point 10: OEM Unlock Allowed switch enabled
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): ro.oem_unlock_allowed
 */
int check_oem_unlock_allowed(void)
{
    char val[128];

    RISK_GET_PROP("ro.oem_unlock_allowed", val, sizeof(val));
    if (strcmp(val, "1") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("sys.oem_unlock_allowed", val, sizeof(val));
    if (strcmp(val, "1") == 0) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
