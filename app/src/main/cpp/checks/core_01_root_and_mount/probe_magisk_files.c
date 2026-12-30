#include "core_probe_support.h"

static const char *const k_magisk_paths[] = {
    "/sbin/.magisk",
    "/data/adb/magisk",
    "/data/magisk.apk",
    "/system/bin/magisk",
    "/system/bin/magisk32",
    "/system/etc/init/magisk.rc",
    "/cache/magisk.log",
    "/dev/magisk/img",
    "/data/adb/modules",
    "/data/adb/modules/",
    "/debug_ramdisk/.magisk",
    "/debug_ramdisk/magisk",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_magisk_files(char *detail, size_t cap)
{
    static const char *const ux_needles[] = { "magisk", "magiskd", NULL };
    static const char *const leak_needles[] = { "magisk", "magiskd", NULL };
    int hit = 0;
    int i;
    char *maps;
    char *mi;
    DIR *d;
    char ux[256];
    char leak[512];
    CpAdbView adb;
    CpPathObs mag;
    const CpJavaFindings *jf;
    const char *iso;

    cp_init_detail(detail, cap);

    for (i = 0; k_magisk_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_magisk_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_magisk_paths[i]);
        }
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (maps != NULL && (cp_blob_has_ci(maps, "magisk") || cp_blob_has_ci(maps, ".magisk"))) {
        hit = 1;
        append_line(detail, cap, "maps magisk");
    }
    if (mi != NULL && cp_blob_has_ci(mi, "magisk")) {
        hit = 1;
        append_line(detail, cap, "mountinfo magisk");
    }
    if (maps != NULL) {
        free(maps);
    }
    if (mi != NULL) {
        free(mi);
    }

    d = opendir("/debug_ramdisk");
    if (d != NULL) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.') {
                continue;
            }
            if (cp_blob_has_ci(e->d_name, "magisk")) {
                char dr_hit[320];
                hit = 1;
                snprintf(dr_hit, sizeof(dr_hit), "/debug_ramdisk/%s", e->d_name);
                append_line(detail, cap, dr_hit);
            }
        }
        closedir(d);
    }

    cp_unix_hits(ux_needles, ux, sizeof(ux));
    if (ux[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "unix %s", ux);
    }

    /* Stock USB debugging uses 700 /data/adb for adb_keys. That is not Magisk. */
    adb = cp_inspect_adb();
    mag = cp_observe_path("/data/adb/magisk");
    if (adb.searchable && cp_obs_denied(&mag)) {
        hit = 1;
        append_line(detail, cap, "/data/adb/magisk EACCES (parent searchable)");
    }
    if (cp_obs_diverge(&adb.adb) || (adb.searchable && cp_obs_diverge(&mag))) {
        hit = 1;
        append_line(detail, cap, "libc/svc diverge /data/adb");
    }

    cp_leak_hits(leak_needles, leak, sizeof(leak));
    if (leak[0] != '\0') {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "leak %s", leak);
    }

    jf = cp_java_findings();
    if (jf != NULL && jf->magisk_pkg) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "magisk pkg %s", jf->pkgs);
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && cp_snap_field(iso, "mag") == 1 && !cp_obs_exists(&mag)) {
        hit = 1;
        append_line(detail, cap, "isolate sees magisk, main does not");
    }

    if (!hit) {
        cp_set_str(detail, cap, "no magisk paths");
        return CP_CLEAN;
    }
    return CP_HIT;
}
