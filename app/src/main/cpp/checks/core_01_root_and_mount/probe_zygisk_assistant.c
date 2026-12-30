#include "core_probe_support.h"

int probe_zygisk_assistant(char *detail, size_t cap)
{
    static const char *const xs[] = {
        "/data/adb/modules/zygisk_assistant",
        "/data/adb/modules/zygisk-assistant",
        "/data/adb/modules/Zygisk-Assistant",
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

    cp_modules_matching("zygisk-assistant", mods, sizeof(mods));
    if (mods[0] == '\0') {
        cp_modules_matching("zygisk_assistant", mods, sizeof(mods));
    }
    if (mods[0] != '\0') {
        hit = 1;
        cp_appendf(detail, cap, "%s\n", mods);
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (cp_blob_has_ci(maps, "zygisk_assistant") || cp_blob_has_ci(maps, "zygisk-assistant")) {
            hit = 1;
            cp_append(detail, cap, "maps zygisk-assistant\n");
        }
        free(maps);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no zygisk-assistant");
        return CP_CLEAN;
    }
    return CP_HIT;
}
