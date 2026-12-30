#include "core_probe_support.h"

int probe_bind_mount(char *detail, size_t cap)
{
    char *mi;
    int rootish;
    int hit = 0;

    cp_init_detail(detail, cap);

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (mi == NULL) {
        cp_set_str(detail, cap, "mountinfo unreadable");
        return CP_NA;
    }

    rootish = (cp_blob_has_ci(mi, "magisk") || cp_blob_has_ci(mi, "/data/adb") ||
               cp_blob_has_ci(mi, "kernelsu") || cp_blob_has_ci(mi, "debug_ramdisk")) ? 1 : 0;
    if (rootish && (strstr(mi, "bind") != NULL || strstr(mi, "overlay") != NULL)) {
        hit = 1;
        cp_set_str(detail, cap, "root-related bind/overlay in mountinfo");
    } else {
        cp_set_str(detail, cap, "no magisk/ksu bind");
    }

    free(mi);
    return hit ? CP_HIT : CP_CLEAN;
}
