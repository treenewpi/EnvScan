#include "core_probe_support.h"

static int crc_locality_sum_token(const char *blob, const char *needle, char *out, size_t cap)
{
    const char *pos;
    const char *m;
    size_t len;

    cp_init_detail(out, cap);
    if (blob == NULL || needle == NULL) {
        return 0;
    }
    pos = strstr(blob, needle);
    if (pos == NULL) {
        return 0;
    }
    m = strstr(pos, "bytesum=");
    if (m == NULL || (size_t)(m - pos) > 280U) {
        m = strstr(pos, " mem=");
        if (m == NULL || (size_t)(m - pos) > 240U) {
            return 0;
        }
        m += 5;
        len = strlen(m);
        if (len > 8U) {
            len = 8U;
        }
        if (len >= cap) {
            len = cap - 1U;
        }
        memcpy(out, m, len);
        out[len] = '\0';
        return (out[0] != '\0') ? 1 : 0;
    }
    m += 8;
    len = strcspn(m, " \n");
    if (m[len] == '\0' && len > 16U) {
        len = 16U;
    }
    if (len >= cap) {
        len = cap - 1U;
    }
    memcpy(out, m, len);
    out[len] = '\0';
    return (out[0] != '\0') ? 1 : 0;
}

int probe_crc_locality(char *detail, size_t cap)
{
    static const char *const libs[] = { "/libc.so", "/linker64", "/libart.so", NULL };
    char main_crc[4096];
    const char *iso = cp_iso_crc_blob();
    const char *twin = cp_twin_crc_blob();
    int diffs = 0;
    int i;
    int main_hook;
    int iso_hook;
    int twin_valid;
    int twin_hook;

    if (iso == NULL) {
        iso = "";
    }
    if (twin == NULL) {
        twin = "";
    }
    cp_crc_report(main_crc, sizeof(main_crc));

    cp_init_detail(detail, cap);
    cp_append(detail, cap, " remote compare crc start\n");
    cp_appendf(detail, cap, "get iso crc info -> %.160s\n", iso);
    cp_appendf(detail, cap, "loction crc info  [main] -> %.160s\n", main_crc);
    cp_appendf(detail, cap, "locality crc -> %.120s\n", main_crc);
    cp_appendf(detail, cap, "remote service crc -> %.120s\n", iso);
    cp_appendf(detail, cap, "twin crc -> %.120s\n", twin);

    if (iso[0] == '\0' || strstr(iso, "timeout") != NULL || strstr(iso, "bind_fail") != NULL) {
        cp_append(detail, cap, "Location CRC map is empty");
        return CP_CLEAN;
    }

    for (i = 0; libs[i] != NULL; ++i) {
        char a[64];
        char b[64];
        if (!crc_locality_sum_token(main_crc, libs[i], a, sizeof(a)) ||
            !crc_locality_sum_token(iso, libs[i], b, sizeof(b))) {
            continue;
        }
        if (strcmp(a, b) != 0) {
            ++diffs;
            cp_appendf(detail, cap, "%s locality=%s remote=%s\n", libs[i], a, b);
        }
    }

    main_hook = (strstr(main_crc, "find hook") != NULL) ? 1 : 0;
    iso_hook = (strstr(iso, "find hook") != NULL) ? 1 : 0;
    twin_valid = (twin[0] != '\0' && strstr(twin, "timeout") == NULL) ? 1 : 0;
    twin_hook = (twin_valid && strstr(twin, "find hook") != NULL) ? 1 : 0;

    if (main_hook != iso_hook || (twin_valid && main_hook != twin_hook)) {
        ++diffs;
        cp_append(detail, cap, "find-hook locality vs remote\n");
    }

    if (diffs > 0) {
        cp_append(detail, cap, "ISO CRC NOT MATCH LOCALITY CRC\n");
    }
    cp_append(detail, cap, " remote compare crc finish\n");
    return (diffs > 0) ? CP_HIT : CP_CLEAN;
}
