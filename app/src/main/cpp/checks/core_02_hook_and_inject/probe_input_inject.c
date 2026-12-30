#include "core_probe_support.h"

int probe_input_inject(char *detail, size_t cap)
{
    char *maps;
    int hit;

    cp_init_detail(detail, cap);

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }

    hit = (strstr(maps, "libinput.so") != NULL && strstr(maps, "uinput") != NULL) ? 1 : 0;
    free(maps);

    cp_set_str(detail, cap, hit ? "uinput mapped with libinput" : "no uinput injection maps");
    return hit ? CP_HIT : CP_CLEAN;
}
