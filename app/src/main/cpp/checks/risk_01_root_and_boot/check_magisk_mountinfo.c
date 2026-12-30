#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 04: Magisk / KernelSU / overlay mount table inspection
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /proc/self/mountinfo scan
 *   - 01_梆梆加固 (libbangcle_risk.so): checkMagiskDeltaRiskStatus / new_root
 */
int check_magisk_mountinfo(void)
{
    FILE *fp = fopen("/proc/self/mountinfo", "r");
    char line[1024];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        fp = fopen("/proc/self/mounts", "r");
    }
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
            strstr(line, "kernelsu") != NULL ||
            strstr(line, "/adb/modules") != NULL ||
            strstr(line, "apatch") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
        if ((strstr(line, " /system ") != NULL ||
             strstr(line, " /vendor ") != NULL ||
             strstr(line, " /product ") != NULL) &&
            (strstr(line, "overlay") != NULL || strstr(line, "tmpfs") != NULL)) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
