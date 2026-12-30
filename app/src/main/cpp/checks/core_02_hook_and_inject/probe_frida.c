#include "core_probe_support.h"

int probe_frida(char *detail, size_t cap)
{
    int hit = 0;
    char *maps;
    char *ux;

    cp_init_detail(detail, cap);

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    ux = cp_read_file_alloc("/proc/net/unix", 256U * 1024U, NULL);

    if (maps != NULL &&
        (strstr(maps, "frida") != NULL || strstr(maps, "gadget") != NULL ||
         strstr(maps, "linjector") != NULL)) {
        hit = 1;
        cp_append(detail, cap, "maps frida/gadget/linjector\n");
    }
    if (ux != NULL && (strstr(ux, "frida") != NULL || strstr(ux, "linjector") != NULL)) {
        hit = 1;
        cp_append(detail, cap, "unix frida/linjector\n");
    }

    if (maps != NULL) free(maps);
    if (ux != NULL) free(ux);

    if (!hit) {
        cp_set_str(detail, cap, "no frida");
        return CP_CLEAN;
    }
    return CP_HIT;
}
