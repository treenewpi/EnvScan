#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 19: Xposed / EdXposed / LSPosed / SandHook / Pine in /proc/self/maps
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): "Is Xposed App!", "Is edxp Xposed App!"
 *   - 01_梆梆加固 (libbangcle_risk.so): RISK_FRAME / is_risk_frame / hook
 */
int check_xposed_proc_maps(void)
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
        if (strstr(line, "xposedbridge.jar") != NULL ||
            strstr(line, "libxposed_art.so") != NULL ||
            strstr(line, "libriru_edxp.so") != NULL ||
            strstr(line, "edxp") != NULL ||
            strstr(line, "lsposed") != NULL ||
            strstr(line, "lspd") != NULL ||
            strstr(line, "libsandhook") != NULL ||
            strstr(line, "libpine.so") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
