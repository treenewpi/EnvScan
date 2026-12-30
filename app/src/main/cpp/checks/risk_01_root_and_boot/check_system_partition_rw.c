#include "risk_checks.h"

/*
 * Detection Point 06: Read-write remounted /system or /vendor partition
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): mount table permission check
 *   - 01_梆梆加固 (libbangcle_risk.so): ROOT / system tamper check
 */
int check_system_partition_rw(void)
{
    FILE *fp = fopen("/proc/self/mounts", "r");
    char line[1024];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char dev[256];
        char mnt[256];
        char fstype[128];
        char opts[256];

        if (sscanf(line, "%255s %255s %127s %255s", dev, mnt, fstype, opts) == 4) {
            if (strcmp(mnt, "/system") == 0 ||
                strcmp(mnt, "/system_root") == 0 ||
                strcmp(mnt, "/vendor") == 0) {
                if (strcmp(opts, "rw") == 0 || strncmp(opts, "rw,", 3) == 0 ||
                    strstr(opts, ",rw,") != NULL) {
                    detected = RISK_DETECTED;
                    break;
                }
            }
        }
    }

    fclose(fp);
    return detected;
}
