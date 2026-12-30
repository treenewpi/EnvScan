#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 05: Case-insensitive Magisk / Zygisk / Riru scan in /proc/self/maps
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): case-folded 'MAGISK' scan over /proc/self/maps
 *   - 01_梆梆加固 (libbangcle_risk.so): checkMagiskDeltaRiskStatus
 */
int check_magisk_proc_maps(void)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[1024];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t i;
        for (i = 0; line[i] != '\0'; ++i) {
            line[i] = (char)tolower((unsigned char)line[i]);
        }
        if (strstr(line, "magisk") != NULL ||
            strstr(line, "zygisk") != NULL ||
            strstr(line, "libriru") != NULL ||
            strstr(line, "/sbin/.magisk") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
