#include "core_probe_support.h"

static int selinux_iso_legal_appid(int ia)
{
    return ((ia >= 90000 && ia <= 98999) || (ia >= 99000 && ia <= 99999)) ? 1 : 0;
}

int probe_selinux_isolation(char *detail, size_t cap)
{
    char se[256];
    const char *iso = cp_isolate_snap();
    const char *twin = cp_twin_snap();
    char ise[256];
    char tse[256];
    int iuid;
    int innp;
    int isc;
    int tsc;
    int hit = 0;

    if (iso == NULL) {
        iso = "";
    }
    if (twin == NULL) {
        twin = "";
    }

    (void)cp_read_file_buf("/proc/self/attr/current", se, sizeof(se));
    cp_trim_right(se);

    (void)cp_snap_str(iso, "se", ise, sizeof(ise));
    (void)cp_snap_str(twin, "se", tse, sizeof(tse));

    iuid = cp_snap_field(iso, "uid");
    innp = cp_snap_field(iso, "nnp_st");
    if (innp < 0) {
        innp = cp_snap_field(iso, "nnp_pr");
    }
    isc = cp_snap_field(iso, "sc_st");
    if (isc < 0) {
        isc = cp_snap_field(iso, "sc_pr");
    }
    tsc = cp_snap_field(twin, "sc_st");
    if (tsc < 0) {
        tsc = cp_snap_field(twin, "sc_pr");
    }

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap,
               "main se=%s\nisolate se=%s uid=%d nnp=%d sc=%d\ntwin se=%s sc=%d",
               se[0] ? se : "-",
               ise[0] ? ise : "-", iuid, innp, isc,
               tse[0] ? tse : "-", tsc);

    if (iso[0] != '\0' && strstr(iso, "timeout") == NULL && strstr(iso, "bind_fail") == NULL) {
        if (strstr(ise, "isolated_app") == NULL && strcmp(ise, "-") != 0 && ise[0] != '\0') {
            hit = 1;
            cp_append(detail, cap, "\nisolate secontext is not isolated_app");
        }
        if (iuid >= 0) {
            int ia = iuid % 100000;
            if (!selinux_iso_legal_appid(ia)) {
                hit = 1;
                cp_append(detail, cap, "\nisolate uid not in isolated range");
            }
        }
        if (innp == 0) {
            hit = 1;
            cp_append(detail, cap, "\nisolate NoNewPrivs=0");
        }
    }

    if (strstr(ise, "su") != NULL || strstr(tse, ":su:") != NULL || strstr(se, ":su:") != NULL) {
        hit = 1;
        cp_append(detail, cap, "\nsecontext su");
    }

    if (twin[0] != '\0' && strstr(twin, "timeout") == NULL) {
        if (strstr(tse, "isolated_app") != NULL) {
            int tuid = cp_snap_field(twin, "uid");
            if (tuid >= 0 && !selinux_iso_legal_appid(tuid % 100000)) {
                hit = 1;
                cp_append(detail, cap, "\ntwin isolated_app with illegal uid");
            }
        }
        if (tsc == 0 && isc == 0) {
            hit = 1;
            cp_append(detail, cap, "\ntwin/isolate Seccomp=0");
        }
        if (hit) {
            cp_append(detail, cap, "\nSELinux Runtime Isolation Violation (twin)");
        }
    } else if (hit) {
        cp_append(detail, cap, "\nSELinux Runtime Isolation Violation");
    }

    return hit ? CP_HIT : CP_CLEAN;
}
