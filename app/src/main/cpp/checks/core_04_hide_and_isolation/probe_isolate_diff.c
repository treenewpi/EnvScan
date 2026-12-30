#include "core_probe_support.h"

int probe_isolate_diff(char *detail, size_t cap)
{
    static const char *const keys[] = {
        "su", "mag", "ksu", "mods", "shamiko", "adb_ents", "adb_denied",
        "maps_magisk", "maps_ksu", "maps_lsp", "ksu_cookie", "ksu_umount", "ksu_ver", NULL
    };
    static const char *const paths[] = {
        "/data/adb", "/data/adb/magisk", "/data/adb/ksu", "/system/bin/su",
        "/debug_ramdisk/.magisk", NULL
    };
    char main_snap[2048];
    const char *iso = cp_isolate_snap();
    char d[4096];
    int iso_ok;
    int field_div = 0;
    int hook_div = 0;
    int i;

    if (iso == NULL) {
        iso = "";
    }
    cp_iso_snapshot(main_snap, sizeof(main_snap));

    cp_init_detail(d, sizeof(d));
    cp_appendf(d, sizeof(d), "main %s\nisolate %s\n", main_snap, iso);

    iso_ok = (iso[0] != '\0' &&
              strstr(iso, "timeout") == NULL &&
              strstr(iso, "bind_fail") == NULL &&
              strstr(iso, "err=") == NULL) ? 1 : 0;

    if (iso_ok) {
        int main_svc;
        int iso_svc;
        char mn[128];
        char in[128];

        for (i = 0; keys[i] != NULL; ++i) {
            int a = cp_snap_field(main_snap, keys[i]);
            int b = cp_snap_field(iso, keys[i]);
            if (a == -999 || b == -999 || a == b) {
                continue;
            }
            ++field_div;
            cp_appendf(d, sizeof(d), "%s main=%d iso=%d\n", keys[i], a, b);
        }

        main_svc = cp_snap_field(main_snap, "adb_svc");
        iso_svc = cp_snap_field(iso, "adb_svc");
        if (main_svc != -999 && iso_svc != -999 && main_svc != iso_svc) {
            ++field_div;
            cp_appendf(d, sizeof(d), "adb_svc main=%d iso=%d\n", main_svc, iso_svc);
        }

        (void)cp_snap_str(main_snap, "adb_n", mn, sizeof(mn));
        (void)cp_snap_str(iso, "adb_n", in, sizeof(in));
        if (mn[0] != '\0' && in[0] != '\0' && strcmp(mn, in) != 0) {
            ++field_div;
            cp_appendf(d, sizeof(d), "adb_n main=%s iso=%s\n", mn, in);
        }
    }

    for (i = 0; paths[i] != NULL; ++i) {
        CpPathObs o = cp_observe_path(paths[i]);
        if (cp_obs_diverge(&o)) {
            ++hook_div;
            cp_appendf(d, sizeof(d), "%s libc=%d/%d svc=%d/%d\n",
                       paths[i], o.libc_rc, o.libc_err, o.svc_rc, o.svc_err);
        }
    }

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "iso_field_diverge=%d libc_svc=%d\n%s", field_div, hook_div, d);
    return (field_div > 0 || hook_div > 0) ? CP_HIT : CP_CLEAN;
}
