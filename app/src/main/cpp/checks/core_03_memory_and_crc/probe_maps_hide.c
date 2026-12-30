#include "core_probe_support.h"

int probe_maps_hide(char *detail, size_t cap)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    int mismatch = 0;
    const char *sp;

    if (maps == NULL || maps[0] == '\0') {
        if (maps != NULL) {
            free(maps);
        }
        cp_set_str(detail, cap, "maps unreadable");
        return CP_CLEAN;
    }

    sp = maps;
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        int interesting;

        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';

        interesting = (strstr(line, "frida") != NULL ||
                       strstr(line, "magisk") != NULL ||
                       strstr(line, "zygisk") != NULL ||
                       strstr(line, "xposed") != NULL ||
                       strstr(line, "lsposed") != NULL) ? 1 : 0;
        if (interesting && strstr(line, " /") != NULL) {
            unsigned long start = 0UL;
            unsigned long end = 0UL;
            if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
                char mf[96];
                snprintf(mf, sizeof(mf), "/proc/self/map_files/%lx-%lx", start, end);
                if (faccessat(AT_FDCWD, mf, F_OK, 0) != 0) {
                    ++mismatch;
                }
            }
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }

    free(maps);
    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "map_files mismatch=%d", mismatch);
    return (mismatch > 8) ? CP_HIT : CP_CLEAN;
}
