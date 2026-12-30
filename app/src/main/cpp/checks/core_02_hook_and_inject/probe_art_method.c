#include "core_probe_support.h"

int probe_art_method(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt;
    unsigned long b = 0UL;
    int i;

    cp_init_detail(detail, cap);

    cnt = cp_parse_maps(&maps);
    if (cnt == 0 && maps == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }

    for (i = 0; i < cnt; ++i) {
        if (strstr(maps[i].path, "libart.so") != NULL && strchr(maps[i].perms, 'x') != NULL) {
            b = maps[i].start;
            break;
        }
    }
    if (maps != NULL) {
        free(maps);
    }

    if (b != 0UL) {
        cp_appendf(detail, cap, "libart x-base=%lu (check_jvm_method walks ArtMethod*)", b);
        return CP_CLEAN;
    }
    cp_set_str(detail, cap, "libart.so not mapped");
    return CP_HIT;
}
