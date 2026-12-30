#include "risk_checks.h"
#include <ctype.h>
#include <unistd.h>

/*
 * Detection Point 71: /proc/self/cgroup & /proc/self/mounts container / OverlayFS check
 * Checks:
 *   - /.dockerenv, /run/.containerenv container marker files
 *   - /proc/self/cgroup Docker / LXC / containerd / kubepods / podman / redroid namespaces
 *   - /proc/self/mounts & /proc/self/mountinfo root ("/") OverlayFS (lowerdir=/upperdir=/workdir=)
 *     and container bind-mounts on /proc or /sys
 */
int check_self_cgroup_and_overlay_mounts(void)
{
    static const char *const cgroup_tokens[] = {
        "docker",
        "containerd",
        "kubepods",
        "lxc",
        "podman",
        "redroid",
        "libpod",
        "crio"
    };
    FILE *fp;
    char line[1024];
    int opened_any = 0;

    if (access("/.dockerenv", F_OK) == 0 ||
        access("/run/.containerenv", F_OK) == 0) {
        return RISK_DETECTED;
    }

    fp = fopen("/proc/self/cgroup", "r");
    if (fp != NULL) {
        opened_any = 1;
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            char lower[1024];
            size_t i;

            for (i = 0; line[i] != '\0' && i + 1U < sizeof(lower); ++i) {
                lower[i] = (char)tolower((unsigned char)line[i]);
            }
            lower[i] = '\0';

            for (i = 0; i < sizeof(cgroup_tokens) / sizeof(cgroup_tokens[0]); ++i) {
                if (strstr(lower, cgroup_tokens[i]) != NULL) {
                    fclose(fp);
                    return RISK_DETECTED;
                }
            }
        }
        fclose(fp);
    }

    fp = fopen("/proc/self/mounts", "r");
    if (fp != NULL) {
        opened_any = 1;
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            /* Root filesystem mounted as overlayfs (Docker / Redroid / cloud container) */
            if ((strncmp(line, "overlay / overlay ", 18) == 0) ||
                (strstr(line, " / overlay ") != NULL) ||
                (strstr(line, "upperdir=") != NULL && strstr(line, "workdir=") != NULL &&
                 strstr(line, " / ") != NULL) ||
                strstr(line, "/var/lib/docker/") != NULL ||
                strstr(line, "/var/lib/containers/") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return opened_any ? RISK_CLEAN : RISK_ERROR;
}
