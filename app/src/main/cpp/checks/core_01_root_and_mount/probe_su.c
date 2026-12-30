#include "core_probe_support.h"

static const char *const k_su_paths[] = {
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/sbin/nvsu",
    "/su/bin/su",
    "/cache/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/debug_ramdisk/su",
    "/system/bin/.ext/su",
    "/system/bin/.ext/.su",
    "/vendor/bin/su",
    "/vendor/xbin/su",
    "/odm/bin/su",
    "/product/bin/su",
    "/system_ext/bin/su",
    "/apex/com.android.runtime/bin/su",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_su(char *detail, size_t cap)
{
    int hit = 0;
    int i;
    const char *env_path;
    CpPathObs su;
    const char *iso;

    cp_init_detail(detail, cap);

    for (i = 0; k_su_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_su_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_su_paths[i]);
        }
    }

    env_path = getenv("PATH");
    if (env_path != NULL && env_path[0] != '\0') {
        size_t plen = strlen(env_path);
        char *copy = (char *)malloc(plen + 1U);
        if (copy != NULL) {
            char *save = NULL;
            char *tok;
            memcpy(copy, env_path, plen + 1U);
            for (tok = strtok_r(copy, ":", &save); tok != NULL; tok = strtok_r(NULL, ":", &save)) {
                char buf[PATH_MAX];
                if (tok[0] == '\0') {
                    continue;
                }
                snprintf(buf, sizeof(buf), "%s/su", tok);
                if (cp_path_visible(buf)) {
                    hit = 1;
                    append_line(detail, cap, buf);
                }
            }
            free(copy);
        }
    }

    su = cp_observe_path("/system/bin/su");
    if (cp_obs_diverge(&su)) {
        hit = 1;
        append_line(detail, cap, "libc/svc diverge su");
    }
    if (cp_obs_denied(&su)) {
        hit = 1;
        append_line(detail, cap, "su EACCES/EPERM (present, hidden)");
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && cp_snap_field(iso, "su") == 1 && !cp_obs_exists(&su)) {
        hit = 1;
        append_line(detail, cap, "isolate sees su, main does not");
    }

    if (!hit) {
        cp_set_str(detail, cap, "no su");
        return CP_CLEAN;
    }
    return CP_HIT;
}
