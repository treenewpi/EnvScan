#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 21: Cydia Substrate library & exported hook API detection
 * Vendors:
 *   - 02_爱加密 (libexec.so): "Substrate" / "slSubstrate" scan
 */
int check_substrate_proc_maps(void)
{
    FILE *fp;
    char line[1024];
    int detected = RISK_CLEAN;

    if (dlsym(RTLD_DEFAULT, "MSHookFunction") != NULL ||
        dlsym(RTLD_DEFAULT, "MSFindSymbol") != NULL ||
        dlsym(RTLD_DEFAULT, "MSJavaHookMethod") != NULL) {
        return RISK_DETECTED;
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t i;
        for (i = 0; line[i] != '\0'; ++i) {
            line[i] = (char)tolower((unsigned char)line[i]);
        }
        if (strstr(line, "libsubstrate") != NULL ||
            strstr(line, "substrate-dvm") != NULL ||
            strstr(line, "com.saurik.substrate") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
