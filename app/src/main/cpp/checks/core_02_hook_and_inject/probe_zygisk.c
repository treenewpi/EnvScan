#include "core_probe_support.h"

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_zygisk(char *detail, size_t cap)
{
    static const char *const ux_needles[] = { "zygisk", NULL };
    static const char *const leak_needles[] = { "zygisk", NULL };
    int hit = 0;
    char *maps;
    const char *ld;
    char nb[PROP_VALUE_MAX];
    char ux[256];
    char leak[512];

    cp_init_detail(detail, cap);

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (strstr(maps, "libzygisk") != NULL || strstr(maps, "libzygisk_loader") != NULL ||
            strstr(maps, "zygisk_next") != NULL || strstr(maps, "rezygisk") != NULL) {
            hit = 1;
            append_line(detail, cap, "maps zygisk");
        }
        free(maps);
    }

    if (cp_phdr_has("zygisk")) {
        hit = 1;
        append_line(detail, cap, "dl_iterate_phdr zygisk");
    }

    if (cp_path_visible("/system/lib64/libzygisk.so") ||
        cp_path_visible("/system/lib64/libzygisk_loader.so")) {
        hit = 1;
        append_line(detail, cap, "libzygisk.so");
    }

    ld = getenv("LD_PRELOAD");
    if (ld != NULL && ld[0] != '\0' && cp_blob_has_ci(ld, "zygisk")) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "LD_PRELOAD=%s", ld);
    }

    cp_get_prop("ro.dalvik.vm.native.bridge", nb, sizeof(nb));
    if (nb[0] != '\0' && strcmp(nb, "0") != 0 && cp_blob_has_ci(nb, "zygisk")) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "native.bridge=%s", nb);
    }

    cp_unix_hits(ux_needles, ux, sizeof(ux));
    if (ux[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "unix %s", ux);
    }

    cp_leak_hits(leak_needles, leak, sizeof(leak));
    if (leak[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "leak %s", leak);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no zygisk");
        return CP_CLEAN;
    }
    return CP_HIT;
}
