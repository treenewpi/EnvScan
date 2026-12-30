#include "core_probe_support.h"

int probe_device_unlock(char *detail, size_t cap)
{
    char fl[PROP_VALUE_MAX];
    char vb[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.boot.flash.locked", fl, sizeof(fl));
    cp_get_prop("ro.boot.vbmeta.device_state", vb, sizeof(vb));

    hit = (strcmp(fl, "0") == 0 || strcmp(vb, "unlocked") == 0) ? 1 : 0;

    cp_appendf(detail, cap, "flash.locked=%s vbmeta.device_state=%s", fl, vb);
    if (hit) {
        cp_append(detail, cap, "\ntee check device unlock");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
