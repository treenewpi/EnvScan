#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 36: VPhoneGaGa (光速虚拟机) virtual Android ROM artifacts
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /data/data/com.vphonegaga.faqweb
 */
int check_vphonegaga_virtual_phone(void)
{
    static const char *const vphone_paths[] = {
        "/data/data/com.vphonegaga.faqweb",
        "/data/data/com.titan.vphone",
        "/data/data/com.pspace.vandroid",
        "/data/data/com.vmos.pro"
    };
    size_t i;

    for (i = 0; i < sizeof(vphone_paths) / sizeof(vphone_paths[0]); ++i) {
        if (access(vphone_paths[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
