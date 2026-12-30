#include "core_probe_support.h"

int probe_partition_mount(char *detail, size_t cap)
{
    char *mi;
    int hit;

    cp_init_detail(detail, cap);

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (mi == NULL) {
        cp_set_str(detail, cap, "mountinfo unreadable");
        return CP_NA;
    }

    hit = (strstr(mi, " /system ") != NULL &&
           (strstr(mi, "overlay") != NULL || strstr(mi, "magisk") != NULL)) ? 1 : 0;
    free(mi);

    cp_set_str(detail, cap, hit ? "system overlay/magisk in mountinfo" : "system mount clean");
    return hit ? CP_HIT : CP_CLEAN;
}
