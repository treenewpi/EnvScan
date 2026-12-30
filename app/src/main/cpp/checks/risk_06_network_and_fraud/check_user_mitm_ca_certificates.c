#include "risk_checks.h"
#include <dirent.h>

/*
 * Detection Point 63: User-installed HTTPS MitM CA certs & cacerts overlay mount
 * Vendors:
 *   - 03_娜迦加固 (libnllvm.so): HttpCaptureConfig / HttpCaptureEnum / isEnableCapturePacket
 *   - 01_梆梆加固 (libbangcle_risk.so): X509TrustManager / X509Certificate MitM check
 */
int check_user_mitm_ca_certificates(void)
{
    DIR *dir = opendir("/data/misc/user/0/cacerts-added");
    struct dirent *ent;
    FILE *fp;
    char line[1024];

    if (dir != NULL) {
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] != '.') {
                closedir(dir);
                return RISK_DETECTED;
            }
        }
        closedir(dir);
    }

    /* Detect Magisk Move-Certificates tmpfs/overlay mount over system cacerts */
    fp = fopen("/proc/self/mounts", "r");
    if (fp == NULL) {
        return (dir != NULL) ? RISK_CLEAN : RISK_ERROR;
    }
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if ((strstr(line, "/etc/security/cacerts") != NULL ||
             strstr(line, "com.android.conscrypt/cacerts") != NULL) &&
            (strstr(line, "tmpfs") != NULL || strstr(line, "overlay") != NULL)) {
            fclose(fp);
            return RISK_DETECTED;
        }
    }
    fclose(fp);

    return RISK_CLEAN;
}
