#include "core_probe_support.h"

int probe_network_trust(char *detail, size_t cap)
{
    char *ux;
    int hit;

    cp_init_detail(detail, cap);

    ux = cp_read_file_alloc("/proc/net/unix", 65536U, NULL);
    if (ux == NULL) {
        cp_set_str(detail, cap, "unix unreadable");
        return CP_NA;
    }

    hit = (strstr(ux, "frida") != NULL) ? 1 : 0;
    free(ux);

    cp_set_str(detail, cap, hit ? "unix frida" : "unix clean");
    return hit ? CP_HIT : CP_CLEAN;
}
