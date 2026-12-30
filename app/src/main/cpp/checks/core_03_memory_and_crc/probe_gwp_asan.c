#include "core_probe_support.h"

int probe_gwp_asan(char *detail, size_t cap)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    int has = (maps != NULL &&
               (strstr(maps, "GWP-ASan") != NULL || strstr(maps, "gwp_asan") != NULL)) ? 1 : 0;

    if (maps != NULL) {
        free(maps);
    }
    cp_set_str(detail, cap,
               has ? "GWP-ASan mapping present (safety check pass)" : "no GWP-ASan maps");
    return CP_CLEAN;
}
