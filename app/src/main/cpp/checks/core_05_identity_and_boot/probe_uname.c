#include "core_probe_support.h"

int probe_uname(char *detail, size_t cap)
{
    struct utsname u;
    char os[256];
    size_t len;
    int hit;

    cp_init_detail(detail, cap);
    memset(&u, 0, sizeof(u));
    (void)uname(&u);

    os[0] = '\0';
    (void)cp_read_file_buf("/proc/sys/kernel/osrelease", os, sizeof(os));
    len = strlen(os);
    while (len > 0U && (os[len - 1U] == '\n' || os[len - 1U] == '\r')) {
        os[--len] = '\0';
    }

    hit = (os[0] != '\0' && strcmp(os, u.release) != 0) ? 1 : 0;
    cp_appendf(detail, cap, "uname=%s osrelease=%s", u.release, os);
    return hit ? CP_HIT : CP_CLEAN;
}
