#include "core_probe_support.h"

static const char *const k_xposed_paths[] = {
    "/system/lib64/libxposed_art.so",
    "/system/lib/libxposed_art.so",
    "/system/framework/XposedBridge.jar",
    "/system/xposed.prop",
    "/sbin/.magisk/modules/zygisk_lsposed",
    "/sbin/.magisk/modules/riru_lsposed",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_xposed(char *detail, size_t cap)
{
    int hit = 0;
    int i;
    char *maps;
    const CpJavaFindings *jf;
    char oat[PROP_VALUE_MAX];

    cp_init_detail(detail, cap);

    for (i = 0; k_xposed_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_xposed_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_xposed_paths[i]);
        }
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    if (maps != NULL) {
        if (strstr(maps, "xposed") != NULL || strstr(maps, "LSPHooker") != NULL ||
            strstr(maps, "lsposed") != NULL || strstr(maps, "liblsplant") != NULL) {
            hit = 1;
            append_line(detail, cap, "maps xposed/lsposed/lsplant");
        }
        free(maps);
    }

    jf = cp_java_findings();
    if (jf != NULL) {
        if (jf->xposed_cls || jf->lsposed_cls) {
            hit = 1;
            append_line(detail, cap, "FindClass Xposed/LSPosed");
        }
        if (jf->stack_lsp) {
            hit = 1;
            append_line(detail, cap, "stacktrace lspd/xposed");
        }
        if (jf->cl_lsp) {
            hit = 1;
            append_line(detail, cap, "ClassLoader lspd");
        }
        if (jf->dex_lsp) {
            hit = 1;
            append_line(detail, cap, "dexElements lspd");
        }
    }

    cp_get_prop("dalvik.vm.dex2oat-flags", oat, sizeof(oat));
    if (oat[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "dalvik.vm.dex2oat-flags=%s", oat);
    }

    if (cp_phdr_has("lsplant") || cp_phdr_has("lspd")) {
        hit = 1;
        append_line(detail, cap, "dl_iterate_phdr lspd/lsplant");
    }

    /*
     * xposedminversion on a 3rd-party APK is an unactivated module sitting on
     * disk — recorded as diagnostic metadata, not an active hook hit by itself.
     */
    if (jf != NULL && jf->xp_meta) {
        append_line(detail, cap, "xposedminversion metadata (module APK, not hook)");
    }
    if (jf != NULL && jf->pkgs[0] != '\0' && (hit || jf->xp_meta)) {
        append_line(detail, cap, jf->pkgs);
    }

    if (!hit && (detail == NULL || cap == 0U || detail[0] == '\0')) {
        cp_set_str(detail, cap, "no xposed");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
