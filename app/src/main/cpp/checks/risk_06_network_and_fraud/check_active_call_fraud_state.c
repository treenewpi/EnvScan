#include "risk_checks.h"
#include <stddef.h>

/*
 * Detection Point 64: Active voice/VoIP phone call telecom-fraud risk state
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so 5.0.6.SP1-2508090.CCB): checkCallStatus
 *     Detects active phone call (offhook / ringing / in-call) during banking session.
 */
int check_active_call_fraud_state(void)
{
    static const char *const call_props[] = {
        "gsm.call.state",
        "ril.call.state",
        "vendor.ril.call.state"
    };
    char val[128];
    size_t i;

    for (i = 0; i < sizeof(call_props) / sizeof(call_props[0]); ++i) {
        RISK_GET_PROP(call_props[i], val, sizeof(val));
        /* CallState: 0 = IDLE, 1 = RINGING, 2 = OFFHOOK */
        if (strcmp(val, "1") == 0 || strcmp(val, "2") == 0 ||
            strcmp(val, "RINGING") == 0 || strcmp(val, "OFFHOOK") == 0) {
            return RISK_DETECTED;
        }
    }

    return RISK_CLEAN;
}
