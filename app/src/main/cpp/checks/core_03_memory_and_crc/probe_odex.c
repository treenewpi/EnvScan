#include "core_probe_support.h"

int probe_odex(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt = cp_parse_maps(&maps);
    int n = 0;
    int i;

    cp_init_detail(detail, cap);
    for (i = 0; i < cnt; ++i) {
        const char *path = maps[i].path;
        int ok;

        if (strstr(path, ".odex") == NULL &&
            strstr(path, ".oat") == NULL &&
            strstr(path, ".vdex") == NULL) {
            continue;
        }
        if (strchr(maps[i].perms, 'x') == NULL) {
            continue;
        }
        ok = (strstr(path, "/dalvik-cache/") != NULL ||
              strstr(path, "/apex/") != NULL ||
              strstr(path, "/data/app/") != NULL ||
              strncmp(path, "/system/", 8) == 0 ||
              strncmp(path, "/system_ext/", 12) == 0 ||
              strncmp(path, "/product/", 9) == 0 ||
              strncmp(path, "/vendor/", 8) == 0 ||
              strncmp(path, "/odm/", 5) == 0) ? 1 : 0;
        if (!ok) {
            ++n;
            cp_appendf(detail, cap, "%s\n", path);
        }
    }
    if (maps != NULL) {
        free(maps);
    }

    if (n == 0) {
        cp_set_str(detail, cap, "odex/oat maps expected");
        return CP_CLEAN;
    }
    return CP_HIT;
}
