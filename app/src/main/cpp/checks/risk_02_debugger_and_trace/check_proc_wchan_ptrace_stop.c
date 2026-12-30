#include "risk_checks.h"
#include <dirent.h>

/*
 * Detection Point 13: Kernel wait channel ptrace_stop in /proc/self/wchan
 * Vendors:
 *   - 02_爱加密 (libexec.so): /proc/self/wchan -> "ptrace_stop"
 */
int check_proc_wchan_ptrace_stop(void)
{
    FILE *fp = fopen("/proc/self/wchan", "r");
    char buf[128];
    DIR *dir;
    struct dirent *ent;

    if (fp != NULL) {
        if (fgets(buf, (int)sizeof(buf), fp) != NULL &&
            strstr(buf, "ptrace_stop") != NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }
        fclose(fp);
    }

    dir = opendir("/proc/self/task");
    if (dir == NULL) {
        return (fp == NULL) ? RISK_ERROR : RISK_CLEAN;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[256];
        FILE *tfp;

        if (ent->d_name[0] == '.') {
            continue;
        }
        snprintf(path, sizeof(path), "/proc/self/task/%s/wchan", ent->d_name);
        tfp = fopen(path, "r");
        if (tfp == NULL) {
            continue;
        }
        if (fgets(buf, (int)sizeof(buf), tfp) != NULL &&
            strstr(buf, "ptrace_stop") != NULL) {
            fclose(tfp);
            closedir(dir);
            return RISK_DETECTED;
        }
        fclose(tfp);
    }

    closedir(dir);
    return RISK_CLEAN;
}
