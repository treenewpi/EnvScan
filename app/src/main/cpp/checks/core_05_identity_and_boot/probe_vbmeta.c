#include "core_probe_support.h"

int probe_vbmeta(char *detail, size_t cap)
{
    char vbs[PROP_VALUE_MAX];
    char vb[PROP_VALUE_MAX];
    char locked[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.boot.verifiedbootstate", vbs, sizeof(vbs));
    cp_get_prop("ro.boot.vbmeta.device_state", vb, sizeof(vb));
    cp_get_prop("ro.boot.flash.locked", locked, sizeof(locked));

    hit = (strcmp(vbs, "orange") == 0 ||
           strcmp(vbs, "yellow") == 0 ||
           strcmp(vb, "unlocked") == 0 ||
           strcmp(locked, "0") == 0) ? 1 : 0;

    cp_appendf(detail, cap, "verifiedbootstate=%s vbmeta=%s locked=%s", vbs, vb, locked);
    return hit ? CP_HIT : CP_CLEAN;
}
