#include "risk_checks.h"
#include <unistd.h>

/*
 * Detection Point 45: Container / cloud-phone / chroot init (/proc/1/cmdline & cgroup)
 * Vendors:
 *   - 03_娜迦加固 (libnMg.so): /proc/%d/cmdline inspection on PID 1
 */
int check_container_init_proc1(void)
{
    FILE *fp = fopen("/proc/1/cgroup", "r");
    char buf[512];
    int opened_any = 0;

    if (fp != NULL) {
        opened_any = 1;
        while (fgets(buf, (int)sizeof(buf), fp) != NULL) {
            if (strstr(buf, "docker") != NULL ||
                strstr(buf, "lxc") != NULL ||
                strstr(buf, "kubepods") != NULL ||
                strstr(buf, "containerd") != NULL ||
                strstr(buf, "redroid") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    fp = fopen("/proc/1/cmdline", "r");
    if (fp != NULL) {
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        opened_any = 1;
        buf[n] = '\0';
        if (n > 0 && access("/system/build.prop", F_OK) == 0) {
            if (strcmp(buf, "/init") != 0 &&
                strcmp(buf, "/system/bin/init") != 0) {
                return RISK_DETECTED;
            }
        }
    }

    return opened_any ? RISK_CLEAN : RISK_ERROR;
}
