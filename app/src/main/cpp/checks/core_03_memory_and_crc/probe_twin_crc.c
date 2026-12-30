#include "core_probe_support.h"

int probe_twin_crc(char *detail, size_t cap)
{
    const char *blob = cp_twin_crc_blob();
    int hit;

    cp_init_detail(detail, cap);
    if (blob == NULL || blob[0] == '\0' ||
        strstr(blob, "timeout") != NULL || strstr(blob, "bind_fail") != NULL) {
        cp_appendf(detail, cap, "TWIN crc unavailable: %s",
                   (blob == NULL || blob[0] == '\0') ? "empty" : blob);
        return CP_CLEAN;
    }

    hit = (strncmp(blob, "hit=1", 5) == 0 ||
           strstr(blob, "pre-check") != NULL ||
           strstr(blob, " MISMATCH") != NULL ||
           strstr(blob, "find hook") != NULL) ? 1 : 0;
    cp_set_str(detail, cap, blob);
    return hit ? CP_HIT : CP_CLEAN;
}
