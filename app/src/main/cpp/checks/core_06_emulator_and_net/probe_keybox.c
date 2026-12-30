#include "core_probe_support.h"

int probe_keybox(char *detail, size_t cap)
{
    const CpAttestState *att;

    cp_init_detail(detail, cap);
    att = cp_attest_state();
    if (att != NULL && att->is_set) {
        cp_set_str(detail, cap, att->detail);
        return att->keybox ? CP_HIT : CP_CLEAN;
    }

    cp_set_str(detail, cap, "keybox not evaluated until JNI attestation");
    return CP_CLEAN;
}
