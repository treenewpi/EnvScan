#include "risk_checks.h"
#include <unistd.h>

/*
 * Detection Point 43: Multi-user / OEM Dual-App clone user ID check (/data/user/999)
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): /data/user/0/%s/ vs /data/user/1/%s/
 *   - 03_娜迦加固 (libxloader.so): /data/user/0/ vs /data/user/999/
 */
int check_multi_user_dual_open(void)
{
    FILE *fp;
    char line[1024];
    int detected = RISK_CLEAN;

#if defined(__ANDROID__)
    /* Android assigns uid = user_id * 100000 + app_id; primary user_id is 0 */
    if (((unsigned int)getuid() / 100000U) != 0U) {
        return RISK_DETECTED;
    }
#endif

    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        const char *p = strstr(line, "/data/user/");
        if (p != NULL) {
            const char *uid_str = p + 11; /* after "/data/user/" */
            if (!(uid_str[0] == '0' && uid_str[1] == '/')) {
                detected = RISK_DETECTED;
                break;
            }
        }
    }

    fclose(fp);
    return detected;
}
