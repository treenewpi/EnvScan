#include "core_probe_support.h"

int probe_aosp_key(char *detail, size_t cap)
{
    const CpAttestState *att;
    char ks[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    att = cp_attest_state();
    if (att != NULL && att->is_set) {
        cp_set_str(detail, cap, (att->detail[0] != '\0') ? att->detail : "aosp_software=jni");
        return att->aosp_software ? CP_HIT : CP_CLEAN;
    }

    cp_get_prop("ro.hardware.keystore", ks, sizeof(ks));
    hit = (strstr(ks, "software") != NULL ||
           (cp_path_visible("/system/lib64/libkeystore-engine.so") &&
            !cp_path_visible("/vendor/lib64/hw/android.hardware.keymaster"))) ? 1 : 0;

    cp_appendf(detail, cap, "keystore=%s (no JNI chain yet)", ks);
    return hit ? CP_HIT : CP_CLEAN;
}
