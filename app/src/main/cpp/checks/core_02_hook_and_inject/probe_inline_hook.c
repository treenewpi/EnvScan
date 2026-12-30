#include "core_probe_support.h"

int probe_inline_hook(char *detail, size_t cap)
{
    static const char *const keys[] = {
        "dobby", "Dobby", "lspatch", "sandhook", "And64InlineHook",
        "libhook", "libwhale", "shadowhook", "bytehook", NULL
    };
    int hit = 0;
    int i;
    char *maps_blob;
    CpMapEnt *maps = NULL;
    int cnt;

    cp_init_detail(detail, cap);

    maps_blob = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps_blob == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }
    for (i = 0; keys[i] != NULL; ++i) {
        if (strstr(maps_blob, keys[i]) != NULL) {
            hit = 1;
            cp_appendf(detail, cap, "%s in maps\n", keys[i]);
        }
    }
    free(maps_blob);

    cnt = cp_parse_maps(&maps);
    for (i = 0; i < cnt; ++i) {
        if (strstr(maps[i].path, "libc.so") == NULL || strchr(maps[i].perms, 'x') == NULL) {
            continue;
        }
        if (strchr(maps[i].perms, 'r') == NULL || maps[i].end - maps[i].start < 8UL) {
            continue;
        }
        {
            uint32_t w = 0U;
            uint32_t w1 = 0U;
            memcpy(&w, (const void *)(uintptr_t)maps[i].start, 4U);
            memcpy(&w1, (const void *)(uintptr_t)(maps[i].start + 4UL), 4U);
            if (w1 == 0xD61F0200u && (w & 0xFF00001Fu) == 0x58000010u) {
                hit = 1;
                cp_append(detail, cap, "libc x-base trampoline\n");
            }
        }
        break;
    }

    for (i = 0; i < cnt; ++i) {
        size_t len;
        size_t k;
        int hooks = 0;

        if (strstr(maps[i].path, "libart.so") == NULL || strchr(maps[i].perms, 'x') == NULL) {
            continue;
        }
        /* A10+ XOM maps libart --xp. Reading it without 'r' causes SEGV_ACCERR. */
        if (strchr(maps[i].perms, 'r') == NULL) {
            continue;
        }
        len = (size_t)(maps[i].end - maps[i].start);
        if (len > 4096U) {
            len = 4096U;
        }
        for (k = 0U; k + 1U < len / 4U; ++k) {
            uint32_t a = 0U;
            uint32_t b = 0U;
            const uint8_t *base = (const uint8_t *)(uintptr_t)maps[i].start;
            memcpy(&a, base + k * 4U, 4U);
            memcpy(&b, base + (k + 1U) * 4U, 4U);
            if (b == 0xD61F0200u && (a & 0xFF000000u) == 0x58000000u) {
                ++hooks;
            }
        }
        if (hooks > 8) {
            hit = 1;
            cp_appendf(detail, cap, "libart trampoline_count=%d\n", hooks);
        }
        break;
    }

    if (maps != NULL) {
        free(maps);
    }

    if (!hit && (detail == NULL || cap == 0U || detail[0] == '\0')) {
        cp_set_str(detail, cap, "no dobby/trampoline");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
