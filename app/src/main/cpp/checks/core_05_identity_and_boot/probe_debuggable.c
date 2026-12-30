#include "core_probe_support.h"

int probe_debuggable(char *detail, size_t cap)
{
    char d[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.debuggable", d, sizeof(d));

    hit = (strcmp(d, "1") == 0) ? 1 : 0;
    cp_appendf(detail, cap, "ro.debuggable=%s", d);
    return hit ? CP_HIT : CP_CLEAN;
}
