#include "core_probe_support.h"

int probe_iso_unknown_exec(char *detail, size_t cap)
{
    const char *iso = cp_isolate_snap();
    int unk;
    const char *mp;
    char loop_detail[CP_DETAIL_CAP];
    int loop_hit;
    int hit = 0;

    if (iso == NULL) {
        iso = "";
    }
    unk = cp_snap_field(iso, "unk");

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "isolate %s", (iso[0] == '\0') ? "empty" : iso);

    mp = strstr(iso, "misspages=");
    if (mp != NULL) {
        cp_appendf(detail, cap, "\n%.240s", mp);
    }

    cp_init_detail(loop_detail, sizeof(loop_detail));
    loop_hit = probe_unknown_exec(loop_detail, sizeof(loop_detail));

    if (unk > 0) {
        hit = 1;
        cp_appendf(detail, cap, "\nmissing page, suspicious execution procedure -> unk=%d", unk);
    }
    if (loop_hit == CP_HIT) {
        hit = 1;
        cp_appendf(detail, cap, "\nISO Loop Thread Check Mem Error\n%s", loop_detail);
    }
    if (!hit) {
        if (iso[0] == '\0' || strstr(iso, "timeout") != NULL) {
            cp_append(detail, cap, "\niso unknown-exec unavailable");
        } else {
            cp_append(detail, cap, "\nexec maps in whitelist");
        }
    }
    return hit ? CP_HIT : CP_CLEAN;
}
