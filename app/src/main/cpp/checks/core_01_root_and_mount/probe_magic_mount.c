#include "core_probe_support.h"

int probe_magic_mount(char *detail, size_t cap)
{
    char *mi;
    char *maps;
    int dmaj = 0;
    int dmin = 0;
    const char *sp;
    dev_t data_dev;
    int count = 0;

    cp_init_detail(detail, cap);

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (mi == NULL) {
        cp_set_str(detail, cap, "no /data in mountinfo");
        return CP_NA;
    }

    sp = mi;
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';
        if (strstr(line, " /data ") != NULL) {
            (void)sscanf(line, "%*d %*d %d:%d", &dmaj, &dmin);
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }
    free(mi);

    if (dmaj == 0 && dmin == 0) {
        cp_set_str(detail, cap, "no /data in mountinfo");
        return CP_CLEAN;
    }

    data_dev = makedev((unsigned int)dmaj, (unsigned int)dmin);
    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }

    sp = maps;
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';
        if (strstr(line, " /system/") != NULL || strstr(line, " /vendor/") != NULL) {
            unsigned int f = 0U;
            unsigned int s = 0U;
            if (sscanf(line, "%*s %*s %*s %x:%x", &f, &s) >= 2) {
                if (makedev(f, s) == data_dev) {
                    ++count;
                }
            }
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }
    free(maps);

    cp_appendf(detail, cap, "magic_mount_count=%d", count);
    return (count > 0) ? CP_HIT : CP_CLEAN;
}
