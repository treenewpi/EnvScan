#include "core_probe_support.h"

int probe_apk_integrity(char *detail, size_t cap)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    int apk = (maps != NULL && strstr(maps, ".apk") != NULL) ? 1 : 0;

    if (maps != NULL) {
        free(maps);
    }
    cp_set_str(detail, cap, apk ? "apk mapped" : "no apk in maps");
    return apk ? CP_CLEAN : CP_HIT;
}
