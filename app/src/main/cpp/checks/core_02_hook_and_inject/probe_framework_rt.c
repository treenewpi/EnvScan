#include "core_probe_support.h"

int probe_framework_rt(char *detail, size_t cap)
{
    char *maps;
    int fw;

    cp_init_detail(detail, cap);

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }

    fw = (strstr(maps, "/system/framework/") != NULL ||
          strstr(maps, "/apex/com.android.art/") != NULL) ? 1 : 0;
    free(maps);

    cp_set_str(detail, cap, fw ? "framework/art mapped" : "framework/art missing");
    return fw ? CP_CLEAN : CP_HIT;
}
