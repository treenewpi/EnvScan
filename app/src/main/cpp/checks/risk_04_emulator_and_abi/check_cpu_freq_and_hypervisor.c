#include "risk_checks.h"
#include <ctype.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * Detection Point 40: CPU max frequency anomaly & /proc/cpuinfo hypervisor/x86 check
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): cpuinfo_max_freq & /proc/cpuinfo inspection
 */
int check_cpu_freq_and_hypervisor(void)
{
    FILE *fp = fopen("/proc/cpuinfo", "r");
    char line[512];

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t i;
        for (i = 0; line[i] != '\0'; ++i) {
            line[i] = (char)tolower((unsigned char)line[i]);
        }
        if (strstr(line, "hypervisor") != NULL ||
            strstr(line, "goldfish") != NULL ||
            strstr(line, "ranchu") != NULL ||
            strstr(line, "qemu") != NULL ||
            strstr(line, "virtual cpu") != NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }
#if defined(__aarch64__) || defined(__arm__)
        if (strstr(line, "genuineintel") != NULL ||
            strstr(line, "authenticamd") != NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }
#endif
    }
    fclose(fp);

    /* On Android devices, real SoCs expose cpu0 cpufreq scaling limits */
    if (access("/system/build.prop", F_OK) == 0) {
        FILE *cfp = fopen(
            "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "r");
        if (cfp == NULL) {
            return RISK_DETECTED;
        }
        if (fgets(line, (int)sizeof(line), cfp) == NULL ||
            strtol(line, NULL, 10) <= 0L) {
            fclose(cfp);
            return RISK_DETECTED;
        }
        fclose(cfp);
    }

    return RISK_CLEAN;
}
