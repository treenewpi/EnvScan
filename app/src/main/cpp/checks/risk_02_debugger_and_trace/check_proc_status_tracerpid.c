#include "risk_checks.h"
#include <stdlib.h>

/*
 * Detection Point 11: Non-zero TracerPid in /proc/self/status
 * Vendors:
 *   - 02_爱加密   (libexec.so): /proc/self/status TracerPid check
 *   - 01_梆梆加固 (libbangcle_risk.so): DEBUG / is_debug
 */
int check_proc_status_tracerpid(void)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            long tracer_pid = strtol(line + 10, NULL, 10);
            if (tracer_pid > 0) {
                detected = RISK_DETECTED;
            }
            break;
        }
    }

    fclose(fp);
    return detected;
}
