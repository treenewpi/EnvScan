#include "risk_checks.h"
#include <unistd.h>

/*
 * Detection Point 07: SELinux permissive mode or missing selinuxfs
 * Vendors:
 *   - 02_爱加密 (libexec.so): /sys/fs/selinux & /proc/filesystems inspection
 */
int check_selinux_permissive_or_disabled(void)
{
    FILE *fp = fopen("/sys/fs/selinux/enforce", "r");
    if (fp != NULL) {
        int ch = fgetc(fp);
        fclose(fp);
        if (ch == '0') {
            return RISK_DETECTED;
        }
        return RISK_CLEAN;
    }

    fp = fopen("/proc/filesystems", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    {
        char line[256];
        int has_selinuxfs = 0;
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            if (strstr(line, "selinuxfs") != NULL) {
                has_selinuxfs = 1;
                break;
            }
        }
        fclose(fp);
        if (!has_selinuxfs && access("/system/build.prop", F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
