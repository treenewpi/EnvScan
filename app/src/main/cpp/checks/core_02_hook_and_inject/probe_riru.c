#include "core_probe_support.h"

static const char *const k_riru_paths[] = {
    "/data/misc/riru/modules/edxp",
    "/data/misc/riru/modules/dreamland",
    "/sbin/.magisk/modules/riru_lsposed",
    "/data/adb/riru/modules/edxp.prop",
    "/data/adb/riru/modules/dreamland",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_riru(char *detail, size_t cap)
{
    int hit = 0;
    int i;
    char mods[512];
    char *maps;

    cp_init_detail(detail, cap);

    for (i = 0; k_riru_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_riru_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_riru_paths[i]);
        }
    }

    cp_modules_matching("riru", mods, sizeof(mods));
    if (mods[0] != '\0') {
        hit = 1;
        append_line(detail, cap, mods);
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (cp_blob_has_ci(maps, "libriru") || cp_blob_has_ci(maps, "riru")) {
            hit = 1;
            append_line(detail, cap, "maps riru");
        }
        free(maps);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no riru");
        return CP_CLEAN;
    }
    return CP_HIT;
}
