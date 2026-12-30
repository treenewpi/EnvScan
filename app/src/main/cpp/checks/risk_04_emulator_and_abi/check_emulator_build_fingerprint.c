#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>

/*
 * Detection Point 41: Generic emulator build fingerprint, hardware, model & brand
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so & libbangcle_risk.so): fingerprint/brand/model
 *   - 02_爱加密   (libexec.so): ro.hardware / ro.bootloader / ro.product.model
 *   - 03_娜迦加固 (libxloader.so): ro.build.flavor / ro.product.manufacturer / model
 */
int check_emulator_build_fingerprint(void)
{
    static const char *const props[] = {
        "ro.build.fingerprint",
        "ro.product.build.fingerprint",
        "ro.build.flavor",
        "ro.product.model",
        "ro.product.brand",
        "ro.product.manufacturer",
        "ro.hardware",
        "ro.bootloader"
    };
    static const char *const tokens[] = {
        "generic",
        "sdk_gphone",
        "vbox86",
        "goldfish",
        "ranchu",
        "emulator",
        "genymotion",
        "ttvm_hdragon",
        "droid4x",
        "andy"
    };
    char val[256];
    size_t i;

    for (i = 0; i < sizeof(props) / sizeof(props[0]); ++i) {
        size_t j;
        RISK_GET_PROP(props[i], val, sizeof(val));
        if (val[0] == '\0') {
            continue;
        }
        for (j = 0; val[j] != '\0'; ++j) {
            val[j] = (char)tolower((unsigned char)val[j]);
        }
        for (j = 0; j < sizeof(tokens) / sizeof(tokens[0]); ++j) {
            if (strstr(val, tokens[j]) != NULL) {
                return RISK_DETECTED;
            }
        }
    }

    return RISK_CLEAN;
}
