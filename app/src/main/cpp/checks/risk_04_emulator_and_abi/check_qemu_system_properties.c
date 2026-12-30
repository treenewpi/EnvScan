#include "risk_checks.h"
#include <stddef.h>

/*
 * Detection Point 33: QEMU kernel & init service system properties
 * Vendors:
 *   - 02_爱加密 (libexec.so):
 *       ro.kernel.qemu, ro.kernel.android.qemud, ro.kernel.qemu.gles,
 *       init.svc.qemud, init.svc.qemu-props, qemu.hw.mainkeys,
 *       qemu.sf.fake_camera, qemu.sf.lcd_density
 */
int check_qemu_system_properties(void)
{
    static const char *const non_empty_props[] = {
        "ro.kernel.android.qemud",
        "init.svc.qemud",
        "init.svc.qemu-props",
        "qemu.hw.mainkeys",
        "qemu.sf.fake_camera",
        "qemu.sf.lcd_density"
    };
    char val[128];
    size_t i;

    RISK_GET_PROP("ro.kernel.qemu", val, sizeof(val));
    if (strcmp(val, "1") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("ro.kernel.qemu.gles", val, sizeof(val));
    if (val[0] != '\0' && strcmp(val, "0") != 0) {
        return RISK_DETECTED;
    }

    for (i = 0; i < sizeof(non_empty_props) / sizeof(non_empty_props[0]); ++i) {
        RISK_GET_PROP(non_empty_props[i], val, sizeof(val));
        if (val[0] != '\0') {
            return RISK_DETECTED;
        }
    }

    return RISK_CLEAN;
}
