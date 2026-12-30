#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 51: Screen sharing / remote control / Wi-Fi Display active check
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): SCREEN_SHARING / checkScreenSharingStatus
 */
int check_screen_sharing_display(void)
{
    char val[128];
    FILE *fp;
    char line[512];

    RISK_GET_PROP("wlan.wfd.status", val, sizeof(val));
    if (strcmp(val, "connected") == 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("init.svc.wfdservice", val, sizeof(val));
    if (strcmp(val, "running") == 0) {
        return RISK_DETECTED;
    }

    /* Check active UNIX domain sockets for scrcpy / minicap / droidvnc */
    fp = fopen("/proc/net/unix", "r");
    if (fp != NULL) {
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            size_t i;
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "scrcpy") != NULL ||
                strstr(line, "minicap") != NULL ||
                strstr(line, "droidvnc") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
