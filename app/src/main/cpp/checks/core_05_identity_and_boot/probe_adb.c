#include "core_probe_support.h"

int probe_adb(char *detail, size_t cap)
{
    char adbd[PROP_VALUE_MAX];
    char usb[PROP_VALUE_MAX];
    char power[PROP_VALUE_MAX];
    const CpJavaFindings *jf;
    int settings_adb;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("init.svc.adbd", adbd, sizeof(adbd));
    cp_get_prop("sys.usb.config", usb, sizeof(usb));
    cp_get_prop("sys.powerboot.adbd", power, sizeof(power));

    jf = cp_java_findings();
    settings_adb = (jf != NULL && strstr(jf->pkgs, "settings_adb=1") != NULL) ? 1 : 0;
    hit = (power[0] != '\0') ? 1 : 0;

    cp_appendf(detail, cap, "adbd=%s usb=%s settings_adb=%d", adbd, usb, settings_adb);
    if (power[0] != '\0') {
        cp_appendf(detail, cap, " sys.powerboot.adbd=%s", power);
    }
    return hit ? CP_HIT : CP_CLEAN;
}
