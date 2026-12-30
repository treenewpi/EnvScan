#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 65: Accessibility auto-clicker / UIAutomator / overlay hijack
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): setHijack, HOST_FRAUD, AppOpsManager
 */
int check_accessibility_uiautomator_hijack(void)
{
    static const char *const auto_pkgs[] = {
        "/data/data/org.autojs.autojs",
        "/data/data/org.autojs.autojspro",
        "/data/data/com.stardust.scriptdroid",
        "/data/data/io.appium.uiautomator2.server",
        "/data/data/io.appium.settings",
        "/data/data/com.netease.nie.yosemite" /* Airtest Yosemite */
    };
    FILE *fp;
    char line[512];
    size_t i;

    for (i = 0; i < sizeof(auto_pkgs) / sizeof(auto_pkgs[0]); ++i) {
        if (access(auto_pkgs[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    fp = fopen("/proc/net/unix", "r");
    if (fp != NULL) {
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "uiautomator") != NULL ||
                strstr(line, "appium") != NULL ||
                strstr(line, "autojs") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
