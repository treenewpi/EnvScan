#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 46: Alibaba YunOS / Lemur VM & Samsung Knox container environment
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): ro.yunos.version, ro.yunos.version.release
 *   - 02_爱加密   (libexec.so): ro.yunos.*, libvmkid_lemur.so, ro.config.knox
 *   - 03_娜迦加固 (libxloader.so & libnMg.so): ro.yunos.version
 */
int check_yunos_and_knox_env(void)
{
    static const char *const vm_libs[] = {
        "/system/lib/libvmkid_lemur.so",
        "/system/lib/libvmkid_aot.so",
        "/system/lib/libaoc.so"
    };
    static const char *const props[] = {
        "ro.yunos.version",
        "ro.yunos.build.version",
        "init.svc.yunos_sensor",
        "dev.knoxapp.running"
    };
    char val[128];
    size_t i;

    for (i = 0; i < sizeof(vm_libs) / sizeof(vm_libs[0]); ++i) {
        if (access(vm_libs[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    for (i = 0; i < sizeof(props) / sizeof(props[0]); ++i) {
        RISK_GET_PROP(props[i], val, sizeof(val));
        if (val[0] != '\0' && strcmp(val, "0") != 0 && strcmp(val, "false") != 0) {
            return RISK_DETECTED;
        }
    }

    return RISK_CLEAN;
}
