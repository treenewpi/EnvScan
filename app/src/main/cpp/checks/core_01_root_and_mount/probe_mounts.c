#include "core_probe_support.h"

static void read_ns_mnt(const char *procdir, char *out, size_t cap)
{
    char path[64];
    ssize_t n;
    cp_init_detail(out, cap);
    if (out == NULL || cap < 2U) {
        return;
    }
    snprintf(path, sizeof(path), "%s/ns/mnt", procdir);
    n = readlink(path, out, cap - 1U);
    if (n > 0) {
        out[n] = '\0';
    } else {
        out[0] = '\0';
    }
}

int probe_mounts(char *detail, size_t cap)
{
    static const char *const keys[] = {
        "magisk", "kernelsu", "apatch", "zygisk", "lspd", "shamiko", NULL
    };
    int hit = 0;
    int i;
    char *mi;
    char *init_mi;
    char self_ns[128];
    char init_ns[128];

    cp_init_detail(detail, cap);

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    if (mi == NULL) {
        cp_set_str(detail, cap, "mountinfo unreadable");
        return CP_NA;
    }

    for (i = 0; keys[i] != NULL; ++i) {
        if (cp_blob_has_ci(mi, keys[i])) {
            hit = 1;
            if (detail != NULL && cap > 0U && detail[0] != '\0') {
                cp_append(detail, cap, ",");
            }
            cp_append(detail, cap, keys[i]);
        }
    }

    init_mi = cp_read_file_alloc("/proc/1/mountinfo", 256U * 1024U, NULL);
    if (init_mi != NULL && init_mi[0] != '\0' && strcmp(init_mi, mi) != 0) {
        int init_has = cp_blob_has_ci(init_mi, "magisk") || cp_blob_has_ci(init_mi, "debug_ramdisk");
        int self_has = cp_blob_has_ci(mi, "magisk") || cp_blob_has_ci(mi, "debug_ramdisk");
        if (init_has && !self_has) {
            hit = 1;
            cp_append(detail, cap, " init_mnt_has_magisk_self_unmounted");
        }
    }
    if (init_mi != NULL) {
        free(init_mi);
    }
    free(mi);

    read_ns_mnt("/proc/self", self_ns, sizeof(self_ns));
    read_ns_mnt("/proc/1", init_ns, sizeof(init_ns));
    if (self_ns[0] != '\0' && init_ns[0] != '\0' && strcmp(self_ns, init_ns) != 0) {
        cp_appendf(detail, cap, " ns_mnt self=%s init=%s", self_ns, init_ns);
    }

    if (!hit && (detail == NULL || cap == 0U || detail[0] == '\0')) {
        cp_set_str(detail, cap, "no magisk/ksu in mountinfo");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
