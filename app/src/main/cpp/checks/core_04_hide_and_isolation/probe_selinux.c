#include "core_probe_support.h"

int probe_selinux(char *detail, size_t cap)
{
    char e[64];
    ssize_t n = cp_read_file_buf("/sys/fs/selinux/enforce", e, sizeof(e));
    int hit;

    if (n <= 0 || e[0] == '\0') {
        cp_set_str(detail, cap, "enforce unreadable");
        return CP_CLEAN;
    }

    hit = (strchr(e, '0') != NULL) ? 1 : 0;
    cp_set_str(detail, cap, hit ? "Permissive" : "Enforcing");
    return hit ? CP_HIT : CP_CLEAN;
}
