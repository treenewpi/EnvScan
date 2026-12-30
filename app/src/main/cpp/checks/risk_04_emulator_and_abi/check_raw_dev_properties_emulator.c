#include "risk_checks.h"
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

/*
 * Detection Point 39: Direct /dev/__properties__ binary arena scan bypassing libc hooks
 * Vendors:
 *   - 02_爱加密 (libijm-emulator.so @ 0x3c240..0x3c310):
 *       Directly reads /dev/__properties__/u:object_r:{default_prop,
 *       exported_dalvik_prop,dalvik_config_prop,dalvik_prop}:s0 & /system/build.prop
 *       to detect Nox/QEMU properties hidden by __system_property_get hooks.
 */
int check_raw_dev_properties_emulator(void)
{
    static const char *const prop_files[] = {
        "/dev/__properties__/u:object_r:default_prop:s0",
        "/dev/__properties__/u:object_r:exported_dalvik_prop:s0",
        "/dev/__properties__/u:object_r:dalvik_config_prop:s0",
        "/dev/__properties__/u:object_r:dalvik_prop:s0",
        "/system/build.prop"
    };
    static const char *const needles[] = {
        "ro.nox.",
        "persist.nox.",
        "init.svc.noxd",
        "ro.kernel.qemu",
        "goldfish"
    };
    uint8_t buf[8192];
    size_t i;
    int opened_any = 0;

    for (i = 0; i < sizeof(prop_files) / sizeof(prop_files[0]); ++i) {
        int fd = open(prop_files[i], O_RDONLY);
        ssize_t n;

        if (fd < 0) {
            continue;
        }
        opened_any = 1;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            size_t k;
            for (k = 0; k < sizeof(needles) / sizeof(needles[0]); ++k) {
                size_t nlen = strlen(needles[k]);
                ssize_t pos;
                for (pos = 0; pos + (ssize_t)nlen <= n; ++pos) {
                    if (memcmp(buf + pos, needles[k], nlen) == 0) {
                        close(fd);
                        return RISK_DETECTED;
                    }
                }
            }
        }
        close(fd);
    }

    return opened_any ? RISK_CLEAN : RISK_ERROR;
}
