#include "core_probe_support.h"

static const char *const k_ksu_paths[] = {
    "/data/adb/kpatch",
    "/data/adb/ksu",
    "/data/adb/ksud",
    "/data/adb/ksu/bin",
    "/data/adb/apd",
    "/data/adb/ap",
    "/data/adb/ap/bin",
    "/data/adb/ap/version",
    "/data/adb/ap/log/bin/kpatch",
    "/data/adb/ap/log/bin/apd",
    "/data/adb/ap/log/bin/magiskpolicy",
    "/data/adb/ap/su_path",
    NULL
};

static void append_line(char *dst, size_t cap, const char *line)
{
    if (dst != NULL && cap > 0U && dst[0] != '\0') {
        cp_append(dst, cap, "\n");
    }
    cp_append(dst, cap, line);
}

int probe_ksu_apatch(char *detail, size_t cap)
{
    static const char *const ux_needles[] = { "ksud", "kernelsu", "apatch", NULL };
    static const char *const leak_needles[] = { "kernelsu", "ksud", "kpatch", "apatch", NULL };
    int hit = 0;
    int i;
    char *maps;
    char *mi;
    CpPathObs adb;
    CpAdbView adbroot;
    int32_t ver = 0;
    int32_t result = 0;
    int32_t umount = 0;
    int32_t mgr = 0;
    int cookie;
    char ux[256];
    char leak[512];
    const CpJavaFindings *jf;
    const char *iso;

    cp_init_detail(detail, cap);

    for (i = 0; k_ksu_paths[i] != NULL; ++i) {
        if (cp_path_visible(k_ksu_paths[i])) {
            hit = 1;
            append_line(detail, cap, k_ksu_paths[i]);
        }
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (maps != NULL &&
        (cp_blob_has_ci(maps, "kernelsu") || cp_blob_has_ci(maps, "kpatch") ||
         cp_blob_has_ci(maps, "apatch") || cp_blob_has_ci(maps, "ksud"))) {
        hit = 1;
        append_line(detail, cap, "maps ksu/apatch");
    }
    if (mi != NULL && (cp_blob_has_ci(mi, "kernelsu") || cp_blob_has_ci(mi, "apatch"))) {
        hit = 1;
        append_line(detail, cap, "mountinfo ksu/apatch");
    }
    if (maps != NULL) {
        free(maps);
    }
    if (mi != NULL) {
        free(mi);
    }

    if (cp_path_visible("/sys/module/kernelsu") || cp_path_visible("/proc/ksu")) {
        hit = 1;
        append_line(detail, cap, "ksu sysfs/proc");
    }

    adb = cp_observe_path("/data/adb/ksu");
    adbroot = cp_inspect_adb();
    if (adbroot.present && !adbroot.searchable) {
        append_line(detail, cap, "/data/adb present, not searchable");
    }
    if (adbroot.searchable && cp_obs_denied(&adb)) {
        hit = 1;
        append_line(detail, cap, "/data/adb/ksu EACCES (parent searchable)");
    }
    if (adbroot.searchable && (cp_obs_diverge(&adb) || cp_obs_diverge(&adbroot.adb))) {
        hit = 1;
        append_line(detail, cap, "libc/svc diverge ksu");
    }

    cookie = cp_ksuctl(CP_KSU_CMD_GET_VERSION, &ver, NULL, &result);
    (void)cp_ksuctl(CP_KSU_CMD_UID_SHOULD_UMOUNT, &umount, NULL, &result);
    (void)cp_ksuctl(CP_KSU_CMD_GET_MANAGER_UID, &mgr, NULL, &result);
    if (cookie || ver > 0) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "ksuctl cookie ver=%d", (int)ver);
    }
    if (umount != 0) {
        hit = 1;
        append_line(detail, cap, "ksu uid_should_umount=1");
    }
    if (mgr > 0) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "ksu manager_uid=%d", (int)mgr);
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

    jf = cp_java_findings();
    if (jf != NULL && jf->ksu_pkg) {
        hit = 1;
        if (detail != NULL && cap > 0U && detail[0] != '\0') {
            cp_append(detail, cap, "\n");
        }
        cp_appendf(detail, cap, "pkg=%s", jf->pkgs);
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0') {
        if (cp_snap_field(iso, "ksu") == 1 && !cp_obs_exists(&adb)) {
            hit = 1;
            append_line(detail, cap, "isolate sees ksu files, main does not");
        }
        if (cp_snap_field(iso, "ksu_cookie") == 1 && !cookie) {
            hit = 1;
            append_line(detail, cap, "isolate ksuctl cookie, main hooked");
        }
    }

    if (!hit) {
        cp_set_str(detail, cap, "no ksu/apatch");
        return CP_CLEAN;
    }
    return CP_HIT;
}
