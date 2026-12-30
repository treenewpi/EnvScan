#include "core_probe_support.h"

int probe_magisk_modules(char *detail, size_t cap)
{
    static const char *const roots[] = {
        "/data/adb/modules",
        "/data/adb/modules_update",
        NULL
    };
    int hit = 0;
    int n = 0;
    int i;
    CpAdbView adb;
    const char *iso;

    cp_init_detail(detail, cap);
    adb = cp_inspect_adb();

    for (i = 0; roots[i] != NULL; ++i) {
        CpPathObs o = cp_observe_path(roots[i]);
        DIR *d;
        struct dirent *e;

        if (adb.searchable && cp_obs_denied(&o)) {
            hit = 1;
            if (detail != NULL && cap > 0U && detail[0] != '\0') {
                cp_append(detail, cap, "\n");
            }
            cp_appendf(detail, cap, "%s EACCES (parent searchable)", roots[i]);
        }
        if (adb.searchable && cp_obs_diverge(&o)) {
            hit = 1;
            if (detail != NULL && cap > 0U && detail[0] != '\0') {
                cp_append(detail, cap, "\n");
            }
            cp_appendf(detail, cap, "%s libc/svc diverge", roots[i]);
        }

        d = opendir(roots[i]);
        if (d == NULL) {
            continue;
        }
        while ((e = readdir(d)) != NULL) {
            char buf[PATH_MAX];
            if (e->d_name[0] == '.') {
                continue;
            }
            snprintf(buf, sizeof(buf), "%s/%s/module.prop", roots[i], e->d_name);
            if (cp_path_visible(buf)) {
                ++n;
                if (detail != NULL && cap > 0U && detail[0] != '\0') {
                    cp_append(detail, cap, "\n");
                }
                cp_append(detail, cap, e->d_name);
            }
        }
        closedir(d);
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && cp_snap_field(iso, "mods") == 1 && n == 0) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_append(detail, cap, "isolate sees modules, main does not");
    }

    if (n > 0) {
        hit = 1;
    }

    if (!hit) {
        if (adb.present && !adb.searchable) {
            cp_set_str(detail, cap, "no module.prop ( /data/adb present, not searchable )");
        } else {
            cp_set_str(detail, cap, "no modules");
        }
        return CP_CLEAN;
    }
    return CP_HIT;
}
