#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 61: Rockchip ARM cloud-phone board farm, FireOS & x86 SDK model
 * Vendors:
 *   - 02_爱加密   (libexec.so): ro.rksdk.version, ro.build.version.fireos
 *   - 03_娜迦加固 (libxloader.so): "android sdk built for x86"
 */
int check_cloud_phone_rockchip_board(void)
{
    char val[256];
    size_t i;

    RISK_GET_PROP("ro.rksdk.version", val, sizeof(val));
    if (val[0] != '\0') {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.build.version.fireos", val, sizeof(val));
    if (val[0] != '\0') {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.product.model", val, sizeof(val));
    for (i = 0; val[i] != '\0'; ++i) {
        val[i] = (char)tolower((unsigned char)val[i]);
    }
    if (strstr(val, "android sdk built for x86") != NULL ||
        strstr(val, "cloudphone") != NULL ||
        strstr(val, "redroid") != NULL) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
