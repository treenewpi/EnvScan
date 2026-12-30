#include "core_probe_support.h"

static CpTickStat bench_faccess_svc(const char *path, int n)
{
    uint64_t v[48];
    int m = (n > 48) ? 48 : n;
    int i;
    for (i = 0; i < m; ++i) {
        uint64_t a;
        uint64_t b;
        cp_sigsys_arm_reset();
        a = cp_ticks_now();
        (void)cp_svc5(SYS_faccessat, AT_FDCWD, (long)path, F_OK, 0, 0);
        b = cp_ticks_now();
        (void)cp_sigsys_Consume();
        v[i] = b - a;
    }
    return cp_ticks_stat(v, m, 4);
}

static CpTickStat bench_faccess_libc(const char *path, int n)
{
    uint64_t v[48];
    int m = (n > 48) ? 48 : n;
    int i;
    for (i = 0; i < m; ++i) {
        uint64_t a = cp_ticks_now();
        (void)faccessat(AT_FDCWD, path, F_OK, 0);
        uint64_t b = cp_ticks_now();
        v[i] = b - a;
    }
    return cp_ticks_stat(v, m, 4);
}

static CpTickStat bench_fstatat_svc(const char *path, int n)
{
    uint64_t v[48];
    int m = (n > 48) ? 48 : n;
    struct stat st;
    int i;
    memset(&st, 0, sizeof(st));
    for (i = 0; i < m; ++i) {
        uint64_t a;
        uint64_t b;
        cp_sigsys_arm_reset();
        a = cp_ticks_now();
        (void)cp_svc5(SYS_newfstatat, AT_FDCWD, (long)path, (long)&st, 0, 0);
        b = cp_ticks_now();
        (void)cp_sigsys_Consume();
        v[i] = b - a;
    }
    return cp_ticks_stat(v, m, 4);
}

static int timing_hooked(const CpTickStat *hidden, const CpTickStat *gone)
{
    if (hidden->avg <= 0.0 || gone->avg <= 0.0) {
        return 0;
    }
    if (hidden->dev * 10.0 > hidden->avg || gone->dev * 10.0 > gone->avg) {
        return 0;
    }
    if (hidden->avg < gone->avg * 0.55) {
        return 1; /* fake ENOENT, no VFS walk */
    }
    if (hidden->avg > gone->avg * 2.2) {
        return 1; /* extra hide work */
    }
    return 0;
}

int probe_shamiko(char *detail, size_t cap)
{
    static const char *const files[] = {
        "/debug_ramdisk/shamiko/module.prop",
        "/debug_ramdisk/shamiko",
        "/data/adb/shamiko",
        "/data/adb/shamiko/whitelist",
        "/data/adb/modules/zygisk_shamiko",
        "/data/adb/modules/zygisk_shamiko/module.prop",
        "/data/adb/modules/shamiko",
        "/data/adb/modules/shamiko/module.prop",
        "/sbin/.magisk/modules/zygisk_shamiko",
        "/debug_ramdisk/.magisk/modules/zygisk_shamiko",
        NULL
    };
    const int tn = 20;
    int path_hits = 0;
    int dr_n = 0;
    int i;
    DIR *dr;
    char mods[512];
    char *maps;
    char *mi;
    char *mnt;
    char *ux;
    char *init_mi;
    int in_maps;
    int in_mnt;
    int in_ux;
    CpAdbView adb;
    CpPathObs sha;
    int libc_sys_diverge;
    int hidden_adb;
    int ns_unmount;
    int iso_unmount = 0;
    const char *iso;
    const CpJavaFindings *jf;
    CpTickStat t_exist, t_gone, t_su, t_sux, t_gone_x, t_mod, t_gone_dr, t_su_st, t_gone_st, t_su_libc;
    int sc_fast;
    int sc_libc;
    char tbuf[280];
    int hit;

    cp_init_detail(detail, cap);

    for (i = 0; files[i] != NULL; ++i) {
        if (cp_path_visible(files[i])) {
            ++path_hits;
            cp_appendf(detail, cap, "%s\n", files[i]);
        }
    }

    dr = opendir("/debug_ramdisk");
    if (dr != NULL) {
        struct dirent *e;
        while ((e = readdir(dr)) != NULL) {
            if (e->d_name[0] == '.') {
                continue;
            }
            ++dr_n;
            if (cp_blob_has_ci(e->d_name, "shamiko")) {
                ++path_hits;
                cp_appendf(detail, cap, "/debug_ramdisk/%s\n", e->d_name);
            }
        }
        closedir(dr);
    }

    cp_modules_matching("shamiko", mods, sizeof(mods));
    if (mods[0] != '\0') {
        cp_appendf(detail, cap, "%s\n", mods);
    }

    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    mnt = cp_read_file_alloc("/proc/self/mounts", 1024U * 1024U, NULL);
    ux = cp_read_file_alloc("/proc/net/unix", 256U * 1024U, NULL);

    in_maps = (maps != NULL && (cp_blob_has_ci(maps, "shamiko") || cp_blob_has_ci(maps, "zygisk_shamiko"))) ? 1 : 0;
    in_mnt = ((mi != NULL && cp_blob_has_ci(mi, "shamiko")) ||
              (mnt != NULL && cp_blob_has_ci(mnt, "shamiko"))) ? 1 : 0;
    in_ux = (ux != NULL && cp_blob_has_ci(ux, "shamiko")) ? 1 : 0;

    if (in_maps) {
        cp_append(detail, cap, "maps shamiko\n");
    }
    if (in_mnt) {
        cp_append(detail, cap, "mount shamiko\n");
    }
    if (in_ux) {
        cp_append(detail, cap, "unix shamiko\n");
    }

    adb = cp_inspect_adb();
    sha = cp_observe_path("/data/adb/shamiko");
    libc_sys_diverge = (cp_obs_diverge(&adb.adb) || (adb.searchable && cp_obs_diverge(&sha))) ? 1 : 0;
    hidden_adb = (adb.searchable && cp_obs_denied(&sha)) ? 1 : 0;

    init_mi = cp_read_file_alloc("/proc/1/mountinfo", 256U * 1024U, NULL);
    ns_unmount = (init_mi != NULL && init_mi[0] != '\0' &&
                  (cp_blob_has_ci(init_mi, "magisk") || cp_blob_has_ci(init_mi, "debug_ramdisk") ||
                   cp_blob_has_ci(init_mi, "shamiko")) &&
                  (mi == NULL || (!cp_blob_has_ci(mi, "magisk") && !cp_blob_has_ci(mi, "shamiko")))) ? 1 : 0;

    if (maps != NULL) free(maps);
    if (mi != NULL) free(mi);
    if (mnt != NULL) free(mnt);
    if (ux != NULL) free(ux);
    if (init_mi != NULL) free(init_mi);

    iso = cp_isolate_snap();
    jf = cp_java_findings();
    if (iso != NULL && iso[0] != '\0' && strstr(iso, "timeout") == NULL && strstr(iso, "bind_fail") == NULL) {
        int iso_adb_svc = cp_snap_field(iso, "adb_svc");
        if (cp_snap_field(iso, "shamiko") == 1 && path_hits == 0) {
            iso_unmount = 1;
            cp_append(detail, cap, "isolate sees shamiko, main does not\n");
        } else if ((iso_adb_svc == 0 || cp_snap_field(iso, "mods") == 1) &&
                   path_hits == 0 && !adb.present &&
                   (in_ux || mods[0] != '\0' || (jf != NULL && (jf->ksu_pkg || jf->magisk_pkg)))) {
            iso_unmount = 1;
            cp_append(detail, cap, "isolate sees /data/adb, main unmounted (hide/denylist)\n");
        }
    }

    if (libc_sys_diverge) {
        cp_append(detail, cap, "faccessat libc/svc diverge (hook)\n");
    }
    if (hidden_adb) {
        cp_append(detail, cap, "/data/adb/shamiko EACCES (parent searchable)\n");
    }
    if (ns_unmount) {
        cp_append(detail, cap, "init mountinfo has magisk, self unmounted (denylist/Shamiko)\n");
    }

    t_exist = bench_faccess_svc("/system/bin/sh", tn);
    t_gone = bench_faccess_svc("/system/bin/__icheck_absent_7e9c", tn);
    t_su = bench_faccess_svc("/system/bin/su", tn);
    t_sux = bench_faccess_svc("/system/xbin/su", tn);
    t_gone_x = bench_faccess_svc("/system/xbin/__icheck_absent_7e9c", tn);
    t_mod = bench_faccess_svc("/debug_ramdisk/shamiko/module.prop", tn);
    t_gone_dr = bench_faccess_svc("/debug_ramdisk/__icheck_absent_7e9c", tn);
    t_su_st = bench_fstatat_svc("/system/bin/su", tn);
    t_gone_st = bench_fstatat_svc("/system/bin/__icheck_absent_7e9c", tn);
    t_su_libc = bench_faccess_libc("/system/bin/su", tn);

    sc_fast = (timing_hooked(&t_su, &t_gone) || timing_hooked(&t_sux, &t_gone_x) ||
               timing_hooked(&t_mod, &t_gone_dr) || timing_hooked(&t_su_st, &t_gone_st)) ? 1 : 0;
    sc_libc = (t_su_libc.avg > 0.0 && t_su.avg > 0.0 &&
               t_su_libc.avg > t_su.avg * 3.0 && t_su_libc.dev * 10.0 <= t_su_libc.avg) ? 1 : 0;

    if (sc_fast) {
        cp_append(detail, cap, "syscall timing: hidden ENOENT != real ENOENT (hide hook)\n");
    }
    if (sc_libc) {
        cp_append(detail, cap, "libc faccessat slower than SVC on su (userspace hook)\n");
    }

    snprintf(tbuf, sizeof(tbuf),
             "sc exist=%.0f gone=%.0f su=%.0f sux=%.0f dr=%.0f su_stat=%.0f su_libc=%.0f",
             t_exist.avg, t_gone.avg, t_su.avg, t_sux.avg, t_mod.avg, t_su_st.avg, t_su_libc.avg);
    cp_appendf(detail, cap, "%s\n", tbuf);

    hit = (path_hits > 0 || mods[0] != '\0' || in_maps || in_mnt || in_ux ||
           libc_sys_diverge || hidden_adb || ns_unmount || iso_unmount || sc_fast || sc_libc) ? 1 : 0;

    if (!hit) {
        cp_init_detail(detail, cap);
        cp_appendf(detail, cap,
                   "no shamiko path=0 modules=0 maps=0 mount=0 unix=0 debug_ramdisk_ents=%d "
                   "adb_libc=%d/%d adb_svc=%d/%d %s",
                   dr_n, adb.adb.libc_rc, adb.adb.libc_err, adb.adb.svc_rc, adb.adb.svc_err, tbuf);
        return CP_CLEAN;
    }
    return CP_HIT;
}
