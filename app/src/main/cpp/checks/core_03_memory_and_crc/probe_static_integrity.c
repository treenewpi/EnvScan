#include "core_probe_support.h"

int probe_static_integrity(char *detail, size_t cap)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    Dl_info di;
    const char *self = "?";
    int hit = 0;

    memset(&di, 0, sizeof(di));
    if (dladdr((const void *)(uintptr_t)&probe_static_integrity, &di) != 0 &&
        di.dli_fname != NULL && di.dli_fname[0] != '\0') {
        self = di.dli_fname;
    }

    cp_init_detail(detail, cap);
    if (strcmp(self, "?") == 0 || maps == NULL || strstr(maps, self) == NULL) {
        hit = 1;
        cp_appendf(detail, cap, "own native library not mapped self=%s", self);
    } else if (strstr(self, "(deleted)") != NULL) {
        hit = 1;
        cp_appendf(detail, cap, "own native library mapping is deleted self=%s", self);
    } else {
        cp_appendf(detail, cap, "own native library mapped self=%s", self);
    }

    if (maps != NULL) {
        free(maps);
    }
    return hit ? CP_HIT : CP_CLEAN;
}
