#include "core_probe_support.h"

int probe_procfs_fd(char *detail, size_t cap)
{
    char maps[4096];
    char fdinfo[256];
    ssize_t mn = cp_read_file_buf("/proc/self/maps", maps, sizeof(maps));
    ssize_t fn = cp_read_file_buf("/proc/self/fdinfo/0", fdinfo, sizeof(fdinfo));
    size_t fsz = (fn > 0) ? (size_t)fn : 0U;

    if (mn <= 0 || maps[0] == '\0') {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_HIT;
    }

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "maps readable fdinfo0=%zu", fsz);
    return CP_CLEAN;
}
