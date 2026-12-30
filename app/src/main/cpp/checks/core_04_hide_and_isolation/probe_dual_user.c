#include "core_probe_support.h"

int probe_dual_user(char *detail, size_t cap)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    int hit = (maps != NULL &&
               strstr(maps, "/data/user/") != NULL &&
               strstr(maps, "/data/user/0/") == NULL) ? 1 : 0;

    if (maps != NULL) {
        free(maps);
    }
    cp_set_str(detail, cap, hit ? "maps has /data/user/N n!=0" : "single user maps");
    return hit ? CP_HIT : CP_CLEAN;
}
