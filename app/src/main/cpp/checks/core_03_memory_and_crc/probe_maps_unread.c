#include "core_probe_support.h"

int probe_maps_unread(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt = cp_parse_maps(&maps);
    int bad = 0;
    char d[512];
    int i;

    cp_init_detail(d, sizeof(d));
    for (i = 0; i < cnt; ++i) {
        const char *path = maps[i].path;
        if (path[0] != '/') {
            continue;
        }
        if (strchr(maps[i].perms, 'r') != NULL) {
            continue;
        }
        if (strncmp(path, "/system/", 8) == 0 ||
            strncmp(path, "/apex/", 6) == 0 ||
            strncmp(path, "/vendor/", 8) == 0 ||
            strncmp(path, "/product/", 9) == 0) {
            continue;
        }
        if (strstr(path, ".so") == NULL && strstr(path, "linker") == NULL) {
            continue;
        }
        ++bad;
        if (strlen(d) < 400U) {
            cp_appendf(d, sizeof(d), "%s %s\n", path, maps[i].perms);
        }
    }
    if (maps != NULL) {
        free(maps);
    }

    if (bad > 0) {
        cp_init_detail(detail, cap);
        cp_appendf(detail, cap, "non-readable file-backed so: %d\n%s", bad, d);
        return CP_HIT;
    }
    cp_set_str(detail, cap, "no non-readable so VMA");
    return CP_CLEAN;
}
