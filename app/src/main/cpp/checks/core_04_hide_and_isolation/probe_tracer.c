#include "core_probe_support.h"

int probe_tracer(char *detail, size_t cap)
{
    int tp = cp_tracer_pid();
    int hit = (tp > 0) ? 1 : 0;
    const char *iso = cp_isolate_snap();

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "TracerPid=%d", tp);

    if (iso != NULL) {
        const char *pos = strstr(iso, "tracer=");
        if (pos != NULL) {
            int iso_t = atoi(pos + 7);
            cp_appendf(detail, cap, " isolate=%s", iso);
            if (iso_t > 0) {
                hit = 1;
            }
        }
    }
    return hit ? CP_HIT : CP_CLEAN;
}
