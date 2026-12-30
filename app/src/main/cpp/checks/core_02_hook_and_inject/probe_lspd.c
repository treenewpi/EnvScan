#include "core_probe_support.h"

static const char *const k_lspd_paths[] = {
    "/data/adb/lspd",
    "/sbin/.magisk/modules/zygisk_lsposed",
    "/debug_ramdisk/.magisk/modules/zygisk_lsposed",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_lspd(char *detail, size_t cap)
{
    static const char *const leak_needles[] = { "lspd", "lsposed", "lsplant", NULL };
    int hit = 0;
    int i;
    char mods[512];
    char *maps;
    char *mi;
    char *ux;
    const CpJavaFindings *jf;
    char leak[512];
    const char *iso;

    cp_init_detail(detail, cap);

    for (i = 0; k_lspd_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_lspd_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_lspd_paths[i]);
        }
    }

    cp_modules_matching("lsposed", mods, sizeof(mods));
    if (mods[0] != '\0') {
        hit = 1;
        append_line(detail, cap, mods);
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    ux = cp_read_file_alloc("/proc/net/unix", 256U * 1024U, NULL);

    if (maps != NULL &&
        (cp_blob_has_ci(maps, "lspd") || cp_blob_has_ci(maps, "lsposed") ||
         cp_blob_has_ci(maps, "LSPHooker"))) {
        hit = 1;
        append_line(detail, cap, "maps lspd");
    }
    if ((mi != NULL && cp_blob_has_ci(mi, "lspd")) ||
        (ux != NULL && cp_blob_has_ci(ux, "lspd"))) {
        hit = 1;
        append_line(detail, cap, "mount/unix lspd");
    }
    if (maps != NULL && strstr(maps, "liblsplant") != NULL) {
        hit = 1;
        append_line(detail, cap, "maps liblsplant");
    }

    if (maps != NULL) free(maps);
    if (mi != NULL) free(mi);
    if (ux != NULL) free(ux);

    jf = cp_java_findings();
    if (jf != NULL) {
        if (jf->lsposed_cls || jf->lsp_pkg) {
            hit = 1;
            append_line(detail, cap, "FindClass/pkg LSPosed");
        }
        if (jf->stack_lsp || jf->cl_lsp || jf->dex_lsp) {
            hit = 1;
            append_line(detail, cap, "stack/cl/dex LSPosed");
        }
    }

    if (cp_phdr_has("lspd") || cp_phdr_has("lsplant") || cp_phdr_has("liblsplant")) {
        hit = 1;
        append_line(detail, cap, "dl_iterate_phdr lspd");
    }

    cp_leak_hits(leak_needles, leak, sizeof(leak));
    if (leak[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "leak %s", leak);
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && cp_snap_field(iso, "maps_lsp") == 1) {
        hit = 1;
        append_line(detail, cap, "isolate maps_lsp");
    }

    if (!hit) {
        cp_set_str(detail, cap, "no lspd");
        return CP_CLEAN;
    }
    return CP_HIT;
}
