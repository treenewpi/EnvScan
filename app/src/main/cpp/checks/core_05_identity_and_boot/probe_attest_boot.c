#include "core_probe_support.h"

int probe_attest_boot(char *detail, size_t cap)
{
    char flash[PROP_VALUE_MAX];
    char vbmeta[PROP_VALUE_MAX];
    char vbs[PROP_VALUE_MAX];
    const CpAttestState *att;
    const char *att_detail;
    int tee_fail;
    int prop_locked;
    int prop_green;
    int att_unlocked;
    int att_unverified;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.boot.flash.locked", flash, sizeof(flash));
    cp_get_prop("ro.boot.vbmeta.device_state", vbmeta, sizeof(vbmeta));
    cp_get_prop("ro.boot.verifiedbootstate", vbs, sizeof(vbs));

    att = cp_attest_state();
    att_detail = (att != NULL) ? att->detail : "";
    tee_fail = (att != NULL && att->tee_fail) ? 1 : 0;

    prop_locked = (strcmp(flash, "1") == 0 || strcmp(vbmeta, "locked") == 0) ? 1 : 0;
    prop_green = (strcmp(vbs, "green") == 0) ? 1 : 0;
    att_unlocked = (strstr(att_detail, "deviceLocked=false") != NULL) ? 1 : 0;
    att_unverified = (strstr(att_detail, "verifiedBootState=Unverified") != NULL ||
                      strstr(att_detail, "verifiedBootState=unverified") != NULL) ? 1 : 0;

    hit = ((prop_locked || prop_green) &&
           (att_unlocked || att_unverified || tee_fail)) ? 1 : 0;

    cp_appendf(detail, cap,
               "flash.locked=%s vbmeta.device_state=%s verifiedbootstate=%s\n%s",
               flash, vbmeta, vbs, att_detail);
    if (hit) {
        cp_append(detail, cap, "\nAttestation Boot State Contradiction");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
