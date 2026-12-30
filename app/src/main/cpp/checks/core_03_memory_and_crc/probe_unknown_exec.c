#include "core_probe_support.h"

static int unknown_exec_stock(const char *path)
{
    if (strstr(path, "[vdso]") != NULL || strstr(path, "[vvar]") != NULL ||
        strstr(path, "[uprobes]") != NULL || strstr(path, "[sigpage]") != NULL) {
        return 1;
    }
    if (strstr(path, "memfd:jit-cache") != NULL ||
        strstr(path, "memfd:jit-zygote-cache") != NULL ||
        strstr(path, "jit-cache") != NULL ||
        strstr(path, "jit-zygote-cache") != NULL) {
        return 1;
    }
    if (strstr(path, "/data/app/") != NULL || strstr(path, "/data/dalvik-cache/") != NULL) {
        return 1;
    }
    if (strncmp(path, "/system/", 8) == 0 || strncmp(path, "/apex/", 6) == 0 ||
        strncmp(path, "/vendor/", 8) == 0 || strncmp(path, "/product/", 9) == 0 ||
        strncmp(path, "/system_ext/", 12) == 0) {
        return 1;
    }
    if (strstr(path, "libenvscan.so") != NULL ||
        strstr(path, "libhunter.so") != NULL ||
        strstr(path, "libmahoshojo.so") != NULL ||
        strstr(path, "libnullptr.so") != NULL ||
        strstr(path, "libicheck.so") != NULL) {
        return 1;
    }
    return 0;
}

int probe_unknown_exec(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt = cp_parse_maps(&maps);
    int unk = 0;
    int rwx = 0;
    char d[1024];
    char misspages[256];
    int i;

    cp_init_detail(d, sizeof(d));
    cp_init_detail(misspages, sizeof(misspages));

    for (i = 0; i < cnt; ++i) {
        const char *path = maps[i].path;
        int is_rwx;

        if (strchr(maps[i].perms, 'x') == NULL) {
            continue;
        }
        is_rwx = (strchr(maps[i].perms, 'r') != NULL &&
                  strchr(maps[i].perms, 'w') != NULL &&
                  strchr(maps[i].perms, 'x') != NULL) ? 1 : 0;
        if (is_rwx && !unknown_exec_stock(path)) {
            ++rwx;
            if (strlen(d) < 600U) {
                cp_appendf(d, sizeof(d), "find rwx item %s %s\n",
                           (path[0] == '\0') ? "?" : path, maps[i].perms);
            }
        }
        if (path[0] == '\0') {
            ++unk;
            if (strlen(d) < 800U) {
                cp_appendf(d, sizeof(d),
                           "------------------------------\n"
                           "exec address start-> 0x%lx\n"
                           "exec address end-> 0x%lx\n"
                           "mem size -> %lu\n",
                           maps[i].start, maps[i].end, maps[i].end - maps[i].start);
            }
            if (strlen(misspages) < 180U) {
                cp_appendf(misspages, sizeof(misspages), "%lx-%lx ", maps[i].start, maps[i].end);
            }
        } else if (!unknown_exec_stock(path) && path[0] == '/' &&
                   (strstr(path, "/data/adb/") != NULL ||
                    strstr(path, "dobby") != NULL ||
                    strstr(path, "lsposed") != NULL ||
                    strstr(path, "riru") != NULL ||
                    strstr(path, "lsplant") != NULL)) {
            ++unk;
            if (strlen(d) < 800U) {
                cp_appendf(d, sizeof(d), "%s unsafe executable mapping perms=%s\n",
                           path, maps[i].perms);
            }
        }
    }

    if (maps != NULL) {
        free(maps);
    }

    if (unk == 0 && rwx == 0) {
        cp_set_str(detail, cap, "unknown=0 rwx=0 exec maps in whitelist");
        return CP_CLEAN;
    }

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "unknown=%d rwx=%d", unk, rwx);
    if (misspages[0] != '\0') {
        cp_appendf(detail, cap, " misspages=%s", misspages);
    }
    cp_appendf(detail, cap, "\nmissing page, suspicious execution procedure -> \n%s", d);
    return CP_HIT;
}
