#include "risk_checks.h"
#include <dirent.h>
#include <unistd.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/inotify.h>
#endif

/*
 * Detection Point 30: /proc/self/mem & /proc/self/pagemap live access / inotify probe
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so):
 *       inotify_init / inotify_add_watch on /proc/%s/mem, /proc/%s/pagemap,
 *       plus open descriptor check for self-memory tampering / dumping.
 */
int check_proc_mem_inotify_access(void)
{
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *ent;

    if (dir == NULL) {
        return RISK_ERROR;
    }

    while ((ent = readdir(dir)) != NULL) {
        char fd_path[256];
        char target[512];
        ssize_t len;

        if (ent->d_name[0] == '.') {
            continue;
        }
        snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%s", ent->d_name);
        len = readlink(fd_path, target, sizeof(target) - 1);
        if (len <= 0) {
            continue;
        }
        target[len] = '\0';
        if ((strstr(target, "/proc/") != NULL) &&
            (strstr(target, "/mem") != NULL || strstr(target, "/pagemap") != NULL)) {
            closedir(dir);
            return RISK_DETECTED;
        }
    }
    closedir(dir);

#if defined(__linux__) || defined(__ANDROID__)
    {
        int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (ifd >= 0) {
            char ev_buf[256];
            int wd1 = inotify_add_watch(ifd, "/proc/self/mem", IN_OPEN | IN_ACCESS);
            int wd2 = inotify_add_watch(ifd, "/proc/self/pagemap", IN_OPEN | IN_ACCESS);
            ssize_t n = read(ifd, ev_buf, sizeof(ev_buf));
            if (wd1 >= 0) {
                (void)inotify_rm_watch(ifd, wd1);
            }
            if (wd2 >= 0) {
                (void)inotify_rm_watch(ifd, wd2);
            }
            close(ifd);
            if (n > 0) {
                return RISK_DETECTED;
            }
        }
    }
#endif

    return RISK_CLEAN;
}
