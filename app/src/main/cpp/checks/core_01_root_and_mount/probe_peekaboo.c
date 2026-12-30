#include "core_probe_support.h"

int probe_peekaboo(char *detail, size_t cap)
{
    static const char *const xs[] = {
        "/data/adb/kpm/cherish_peekaboo.kpm",
        "/data/adb/kpm/cherish_peekaboo",
        "/data/adb/modules/cherish_peekaboo",
        "/data/adb/ksu/modules/peekaboo",
        NULL
    };
    int hit = 0;
    int i;
    char mods[512];
    char *maps;

    cp_init_detail(detail, cap);

    for (i = 0; xs[i] != NULL; ++i) {
        if (cp_path_visible(xs[i])) {
            hit = 1;
            cp_appendf(detail, cap, "%s\n", xs[i]);
        }
    }

    cp_modules_matching("peekaboo", mods, sizeof(mods));
    if (mods[0] != '\0') {
        hit = 1;
        cp_appendf(detail, cap, "%s\n", mods);
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (cp_blob_has_ci(maps, "peekaboo") || cp_blob_has_ci(maps, "cherish_peekaboo")) {
            hit = 1;
            cp_append(detail, cap, "maps peekaboo\n");
        }
        free(maps);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no peekaboo KPM");
        return CP_CLEAN;
    }
    return CP_HIT;
}
