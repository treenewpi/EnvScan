#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 59: PMS signature-spoofing hook / SignatureKiller / repackaging check
 * Vendors:
 *   - 02_爱加密   (libexec.so): java/lang/reflect/Proxy.isProxyClass, jproxyClassLoader:
 *   - 01_梆梆加固 (libbangcle_risk.so): checkSignatures, boomApk, APKINFO
 */
int check_pms_hook_and_sigkiller(void)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[1024];
    char first_apk_dir[256];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }
    first_apk_dir[0] = '\0';

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char lower[1024];
        size_t i;

        for (i = 0; line[i] != '\0' && i + 1 < sizeof(lower); ++i) {
            lower[i] = (char)tolower((unsigned char)line[i]);
        }
        lower[i] = '\0';

        if (strstr(lower, "signaturekiller") != NULL ||
            strstr(lower, "killerapplication") != NULL ||
            strstr(lower, "libkill.so") != NULL ||
            strstr(lower, "hookpms") != NULL ||
            strstr(lower, "npmanager") != NULL ||
            strstr(lower, "mthook") != NULL) {
            detected = RISK_DETECTED;
            break;
        }

        /* Detect secondary fake base.apk injected from a different /data/app/ dir */
        {
            const char *app_pos = strstr(line, "/data/app/");
            const char *base_pos = strstr(line, "/base.apk");
            if (app_pos != NULL && base_pos != NULL && base_pos > app_pos) {
                size_t dlen = (size_t)(base_pos - app_pos);
                if (dlen < sizeof(first_apk_dir)) {
                    if (first_apk_dir[0] == '\0') {
                        memcpy(first_apk_dir, app_pos, dlen);
                        first_apk_dir[dlen] = '\0';
                    } else if (strlen(first_apk_dir) != dlen ||
                               strncmp(first_apk_dir, app_pos, dlen) != 0) {
                        detected = RISK_DETECTED;
                        break;
                    }
                }
            }
        }
    }

    fclose(fp);
    return detected;
}
