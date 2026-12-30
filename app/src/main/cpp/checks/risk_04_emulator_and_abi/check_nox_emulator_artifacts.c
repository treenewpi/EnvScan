#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 34: Nox (夜神模拟器) package directory & persist.nox.* properties
 * Vendors:
 *   - 02_爱加密 (libijm-emulator.so @ 0x3c040..0x3c1d0 & libexec.so):
 *       /data/data/com.bignox, init.svc.noxd, persist.nox.{device,fingerprint,
 *       androidid,manufacturer,baseband,hardware,model,brand}
 */
int check_nox_emulator_artifacts(void)
{
    static const char *const nox_files[] = {
        "/data/data/com.bignox",
        "/data/data/com.bignox.app.store.hd",
        "/system/bin/nox-prop",
        "/system/bin/noxd"
    };
    static const char *const nox_props[] = {
        "init.svc.noxd",
        "persist.nox.device",
        "persist.nox.fingerprint",
        "persist.nox.androidid",
        "persist.nox.manufacturer",
        "persist.nox.baseband",
        "persist.nox.hardware",
        "persist.nox.model",
        "persist.nox.brand"
    };
    char val[128];
    size_t i;

    for (i = 0; i < sizeof(nox_files) / sizeof(nox_files[0]); ++i) {
        if (access(nox_files[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    for (i = 0; i < sizeof(nox_props) / sizeof(nox_props[0]); ++i) {
        RISK_GET_PROP(nox_props[i], val, sizeof(val));
        if (val[0] != '\0') {
            return RISK_DETECTED;
        }
    }

    return RISK_CLEAN;
}
