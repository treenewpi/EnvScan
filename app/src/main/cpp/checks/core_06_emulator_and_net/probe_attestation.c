#include "core_probe_support.h"

int probe_attestation(char *detail, size_t cap)
{
    const CpAttestState *att;
    char ks[PROP_VALUE_MAX];
    char km[PROP_VALUE_MAX];
    int tee_dev;
    int is_set;
    int hit;

    cp_init_detail(detail, cap);
    tee_dev = (cp_path_visible("/dev/tee0") ||
               cp_path_visible("/dev/teepriv0") ||
               cp_path_visible("/vendor/lib64/hw/android.hardware.gatekeeper") ||
               cp_path_visible("/system/lib64/hw/keystore.default.so")) ? 1 : 0;

    cp_get_prop("ro.hardware.keystore", ks, sizeof(ks));
    cp_get_prop("ro.hardware.keystore_deserde", km, sizeof(km));

    att = cp_attest_state();
    is_set = (att != NULL && att->is_set) ? 1 : 0;
    hit = is_set ? (att->tee_fail ? 1 : 0)
                 : ((!tee_dev && strstr(ks, "software") != NULL) ? 1 : 0);

    cp_appendf(detail, cap, "tee_dev=%d keystore=%s %s", tee_dev, ks, km);
    if (is_set) {
        cp_appendf(detail, cap, "\njni=%s", att->detail);
    }
    return hit ? CP_HIT : CP_CLEAN;
}
