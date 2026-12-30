#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 44: VirtualApp / ParallelSpace container sandbox & package binding
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): MULTI_OPEN, sandbox, package_binding
 *     Compares /proc/self/cmdline package name against /data/data/<host_pkg>/
 *     paths mapped in /proc/self/maps and checks virtual container directory tokens.
 */
int check_virtual_app_sandbox_path(void)
{
    FILE *cfp = fopen("/proc/self/cmdline", "r");
    FILE *mfp;
    char self_pkg[256];
    char line[1024];
    size_t n;
    int is_android_pkg = 0;
    int detected = RISK_CLEAN;

    if (cfp == NULL) {
        return RISK_ERROR;
    }
    n = fread(self_pkg, 1, sizeof(self_pkg) - 1, cfp);
    fclose(cfp);
    self_pkg[n] = '\0';

    /* Strip ":process_suffix" if running in a secondary app process */
    {
        char *colon = strchr(self_pkg, ':');
        if (colon != NULL) {
            *colon = '\0';
        }
    }
    if (self_pkg[0] != '\0' && self_pkg[0] != '/' && strchr(self_pkg, '.') != NULL) {
        is_android_pkg = 1;
    }

    mfp = fopen("/proc/self/maps", "r");
    if (mfp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), mfp) != NULL) {
        const char *dd = strstr(line, "/data/data/");
        if (dd == NULL) {
            dd = strstr(line, "/data/user/0/");
            if (dd != NULL) {
                dd += 13;
            }
        } else {
            dd += 11;
        }

        if (dd != NULL && is_android_pkg) {
            size_t pkg_len = strcspn(dd, "/ \t\r\n");
            int is_system_shared =
                (pkg_len == 22U && strncmp(dd, "com.google.android.gms", 22U) == 0) ||
                (pkg_len == 26U && strncmp(dd, "com.google.android.webview", 26U) == 0) ||
                (pkg_len == 19U && strncmp(dd, "com.android.webview", 19U) == 0) ||
                strstr(dd, "/files/fonts/") != NULL;
            if (pkg_len > 0U && !is_system_shared &&
                (pkg_len != strlen(self_pkg) ||
                 strncmp(dd, self_pkg, pkg_len) != 0)) {
                detected = RISK_DETECTED;
                break;
            }
        }

        {
            size_t i;
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "io.va.exposed") != NULL ||
                strstr(line, "com.lbe.parallel") != NULL ||
                strstr(line, "com.excelliance.dualaid") != NULL ||
                strstr(line, "/virtual/data/user/") != NULL) {
                detected = RISK_DETECTED;
                break;
            }
        }
    }

    fclose(mfp);
    return detected;
}
