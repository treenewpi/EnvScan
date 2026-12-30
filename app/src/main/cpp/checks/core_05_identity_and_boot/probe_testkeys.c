#include "core_probe_support.h"

int probe_testkeys(char *detail, size_t cap)
{
    char tags[PROP_VALUE_MAX];
    char type[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.tags", tags, sizeof(tags));
    cp_get_prop("ro.build.type", type, sizeof(type));

    hit = (strstr(tags, "test-keys") != NULL ||
           strcmp(type, "userdebug") == 0 ||
           strcmp(type, "eng") == 0) ? 1 : 0;

    cp_appendf(detail, cap, "tags=%s type=%s", tags, type);
    return hit ? CP_HIT : CP_CLEAN;
}
