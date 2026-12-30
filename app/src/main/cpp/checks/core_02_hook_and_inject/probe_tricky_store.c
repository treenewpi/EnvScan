#include "core_probe_support.h"

int probe_tricky_store(char *detail, size_t cap)
{
    int hit = 0;
    char *maps;
    char mods[512];

    cp_init_detail(detail, cap);

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (strstr(maps, "tricky_store") != NULL || strstr(maps, "libpif") != NULL) {
            hit = 1;
            cp_append(detail, cap, "maps tricky_store/pif\n");
        }
        free(maps);
    }

    if (cp_path_visible("/data/adb/tricky_store") ||
        cp_path_visible("/data/adb/modules/tricky_store")) {
        hit = 1;
        cp_append(detail, cap, "tricky_store module path\n");
    }

    cp_modules_matching("tricky_store", mods, sizeof(mods));
    if (mods[0] != '\0') {
        hit = 1;
        cp_appendf(detail, cap, "%s\n", mods);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no tricky store");
        return CP_CLEAN;
    }
    cp_append(detail, cap, "Tricky Store Hook");
    return CP_HIT;
}
