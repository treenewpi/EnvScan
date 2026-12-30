#include "core_probe_support.h"

int probe_umount_detach(char *detail, size_t cap)
{
    static const char *const xs[] = {
        "/data/adb/modules/zygisk-detach",
        "/data/adb/modules/zygisk_detach",
        "/data/adb/modules/ksu_susfs",
        NULL
    };
    int hit = 0;
    int i;
    char mods[512];
    char *mi;
    char main_snap[2048];
    const char *iso;

    cp_init_detail(detail, cap);

    for (i = 0; xs[i] != NULL; ++i) {
        if (cp_path_visible(xs[i])) {
            hit = 1;
            cp_appendf(detail, cap, "%s\n", xs[i]);
        }
    }

    cp_modules_matching("zygisk-detach", mods, sizeof(mods));
    if (mods[0] == '\0') {
        cp_modules_matching("susfs", mods, sizeof(mods));
    }
    if (mods[0] != '\0') {
        hit = 1;
        cp_appendf(detail, cap, "%s\n", mods);
    }

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (mi != NULL) {
        if (cp_blob_has_ci(mi, "zygisk-detach") || cp_blob_has_ci(mi, "ksu_susfs")) {
            hit = 1;
            cp_append(detail, cap, "mountinfo detach/susfs\n");
        }
        free(mi);
    }

    cp_iso_snapshot(main_snap, sizeof(main_snap));
    if (cp_snap_field(main_snap, "ksu_umount") == 1) {
        hit = 1;
        cp_append(detail, cap, "ksu uid_should_umount=1\n");
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0' && strstr(iso, "timeout") == NULL) {
        int iso_adb = cp_snap_field(iso, "adb_svc");
        int main_adb = cp_snap_field(main_snap, "adb_svc");
        if (iso_adb == 0 && main_adb != 0 && iso_adb != -999 && main_adb != -999) {
            hit = 1;
            cp_append(detail, cap, "isolate /data/adb visible, main unmounted\n");
        }
    }

    if (!hit) {
        cp_set_str(detail, cap, "no umount/zygisk-detach");
        return CP_CLEAN;
    }
    return CP_HIT;
}
