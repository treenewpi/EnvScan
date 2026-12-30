#include "risk_checks.h"
#include <ctype.h>
#include <dirent.h>
#include <unistd.h>

/*
 * Detection Point 26: Suspicious / injected open file descriptors in /proc/self/fd
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): /proc/%d/fd/%d readlink inspection
 *   - 02_爱加密   (libexec.so): /proc/self/fd/%d & /proc/self/task/%d/fd/%d
 *   - 03_娜迦加固 (libnMg.so & libxloader.so): /proc/self/fd/%d scan
 */
int check_proc_fd_suspicious_links(void)
{
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *ent;
    int detected = RISK_CLEAN;

    if (dir == NULL) {
        return RISK_ERROR;
    }

    while ((ent = readdir(dir)) != NULL) {
        char fd_path[256];
        char link_target[512];
        ssize_t len;
        size_t i;

        if (ent->d_name[0] == '.') {
            continue;
        }
        snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%s", ent->d_name);
        len = readlink(fd_path, link_target, sizeof(link_target) - 1);
        if (len <= 0) {
            continue;
        }
        link_target[len] = '\0';
        for (i = 0; i < (size_t)len; ++i) {
            link_target[i] = (char)tolower((unsigned char)link_target[i]);
        }

        if (strstr(link_target, "frida") != NULL ||
            strstr(link_target, "linjector") != NULL ||
            strstr(link_target, "magisk") != NULL ||
            strstr(link_target, "zygisk") != NULL ||
            strstr(link_target, "xposed") != NULL ||
            strstr(link_target, "lsposed") != NULL ||
            strstr(link_target, "edxp") != NULL ||
            strstr(link_target, "/data/local/tmp/") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    closedir(dir);
    return detected;
}
