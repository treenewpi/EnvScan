#include "risk_checks.h"

/*
 * Detection Point 09: Bootloader lock, AVB vbmeta, verifiedbootstate & dm-verity
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so):
 *       ro.boot.flash.locked, ro.boot.vbmeta.device_state,
 *       ro.boot.verifiedbootstate, ro.boot.veritymode, ro.secureboot.lockstate
 */
int check_bootloader_verified_boot_state(void)
{
    char val[128];

    RISK_GET_PROP("ro.boot.flash.locked", val, sizeof(val));
    if (strcmp(val, "0") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.boot.vbmeta.device_state", val, sizeof(val));
    if (strcmp(val, "unlocked") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.boot.verifiedbootstate", val, sizeof(val));
    if (val[0] != '\0' && strcmp(val, "green") != 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.boot.veritymode", val, sizeof(val));
    if (strcmp(val, "disabled") == 0 || strcmp(val, "logging") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.secureboot.lockstate", val, sizeof(val));
    if (strcmp(val, "unlocked") == 0) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
