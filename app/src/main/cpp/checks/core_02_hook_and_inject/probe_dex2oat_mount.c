#include "core_probe_support.h"

int probe_dex2oat_mount(char *detail, size_t cap)
{
    int hit = 0;
    char *mi;
    char *maps;

    cp_init_detail(detail, cap);

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);

    if (mi != NULL && (strstr(mi, "dex2oat") != NULL || strstr(mi, "lspd") != NULL)) {
        hit = 1;
        cp_append(detail, cap, "mountinfo dex2oat/lspd\n");
    }
    if (maps != NULL && strstr(maps, "lspd") != NULL && strstr(maps, "dex2oat") != NULL) {
        hit = 1;
        cp_append(detail, cap, "maps lspd+dex2oat\n");
    }

    if (mi != NULL) free(mi);
    if (maps != NULL) free(maps);

    if (cp_path_visible("/data/adb/lspd/dex2oat")) {
        hit = 1;
        cp_append(detail, cap, "/data/adb/lspd/dex2oat\n");
    }

    if (!hit) {
        cp_set_str(detail, cap, "no lspd dex2oat mount");
        return CP_CLEAN;
    }
    return CP_HIT;
}
