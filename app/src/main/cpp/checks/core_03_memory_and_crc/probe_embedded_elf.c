#include "core_probe_support.h"

int probe_embedded_elf(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt = cp_parse_maps(&maps);
    int n = 0;
    int i;

    cp_init_detail(detail, cap);
    for (i = 0; i < cnt; ++i) {
        unsigned char mag[4] = { 0U, 0U, 0U, 0U };

        if (strchr(maps[i].perms, 'x') == NULL) {
            continue;
        }
        if (maps[i].path[0] == '/') {
            continue;
        }
        if (strstr(maps[i].path, "[vdso]") != NULL || strstr(maps[i].path, "jit") != NULL) {
            continue;
        }
        if (maps[i].end <= maps[i].start || (maps[i].end - maps[i].start) < 0x10000UL) {
            continue;
        }
        if (strchr(maps[i].perms, 'r') == NULL) {
            continue;
        }
        memcpy(mag, (const void *)(uintptr_t)maps[i].start, 4U);
        if (mag[0] == 0x7fU && mag[1] == (unsigned char)'E' &&
            mag[2] == (unsigned char)'L' && mag[3] == (unsigned char)'F') {
            ++n;
            cp_appendf(detail, cap, "anon ELF @%lu\n", maps[i].start);
        }
    }
    if (maps != NULL) {
        free(maps);
    }

    if (n == 0) {
        cp_set_str(detail, cap, "no anonymous ELF exec");
        return CP_CLEAN;
    }
    return CP_HIT;
}
