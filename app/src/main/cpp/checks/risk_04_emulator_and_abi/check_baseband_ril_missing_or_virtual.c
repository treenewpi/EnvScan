#include "risk_checks.h"
#include <ctype.h>
#include <unistd.h>

/*
 * Detection Point 73: Baseband missing / virtual RIL check
 * Vendors:
 *   - 02_爱加密 (libijm-emulator.so @ 0xea3c, libexec.so): baseband & RIL property checks
 *   - 01_梆梆加固 (libbangcle_risk.so): gsm.version.baseband / ro.boot.noril check
 */
int check_baseband_ril_missing_or_virtual(void)
{
    static const char *const virtual_ril_tokens[] = {
        "goldfish",
        "ranchu",
        "cuttlefish",
        "1.0.0.0",
        "virtual-ril",
        "nox",
        "vbox"
    };
    char baseband[256];
    char ril_impl[256];
    char noril[128];
    char carrier[128];
    size_t i;

    if (access("/system/build.prop", F_OK) != 0 &&
        dlsym(RTLD_DEFAULT, "__system_property_get") == NULL) {
        return RISK_ERROR;
    }

    RISK_GET_PROP("ro.boot.noril", noril, sizeof(noril));
    if (strcmp(noril, "1") == 0 || strcmp(noril, "yes") == 0 ||
        strcmp(noril, "true") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("gsm.version.baseband", baseband, sizeof(baseband));
    RISK_GET_PROP("gsm.version.ril-impl", ril_impl, sizeof(ril_impl));

    for (i = 0; baseband[i] != '\0'; ++i) {
        baseband[i] = (char)tolower((unsigned char)baseband[i]);
    }
    for (i = 0; ril_impl[i] != '\0'; ++i) {
        ril_impl[i] = (char)tolower((unsigned char)ril_impl[i]);
    }

    for (i = 0; i < sizeof(virtual_ril_tokens) / sizeof(virtual_ril_tokens[0]); ++i) {
        if ((baseband[0] != '\0' && strstr(baseband, virtual_ril_tokens[i]) != NULL) ||
            (ril_impl[0] != '\0' && strstr(ril_impl, virtual_ril_tokens[i]) != NULL)) {
            return RISK_DETECTED;
        }
    }

    /* reference-ril is virtual only when no real hardware baseband firmware is present */
    if ((baseband[0] == '\0' || strcmp(baseband, "unknown") == 0) &&
        strstr(ril_impl, "reference-ril") != NULL) {
        return RISK_DETECTED;
    }

    /* Flag completely absent baseband + RIL on non-wifi-only Android targets */
    RISK_GET_PROP("ro.carrier", carrier, sizeof(carrier));
    if (baseband[0] == '\0' && ril_impl[0] == '\0' &&
        strcmp(carrier, "wifi-only") != 0) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
