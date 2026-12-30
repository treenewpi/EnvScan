#include "core_probe_support.h"

int probe_verified_boot(char *detail, size_t cap)
{
    char v[PROP_VALUE_MAX];
    char vb[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.boot.verifiedbootstate", v, sizeof(v));
    cp_get_prop("ro.boot.vbmeta.device_state", vb, sizeof(vb));

    hit = (strcmp(v, "orange") == 0 ||
           strcmp(v, "yellow") == 0 ||
           strcmp(v, "red") == 0 ||
           strcmp(vb, "unlocked") == 0) ? 1 : 0;

    cp_appendf(detail, cap, "verifiedbootstate=%s vbmeta.device_state=%s", v, vb);
    if (hit) {
        cp_append(detail, cap, "\nFind Verified Boot Mark");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
