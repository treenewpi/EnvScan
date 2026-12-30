#include "risk_checks.h"

/*
 * Detection Point 16: USB debugging / adbd daemon active
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): usb_debug
 *   - 03_娜迦加固 (libxloader.so): persist.sys.usb.config
 */
int check_usb_debugging_enabled(void)
{
    char val[128];

    RISK_GET_PROP("init.svc.adbd", val, sizeof(val));
    if (strcmp(val, "running") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("sys.usb.state", val, sizeof(val));
    if (val[0] != '\0' && strstr(val, "adb") != NULL) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("persist.sys.usb.config", val, sizeof(val));
    if (val[0] != '\0' && strstr(val, "adb") != NULL) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
