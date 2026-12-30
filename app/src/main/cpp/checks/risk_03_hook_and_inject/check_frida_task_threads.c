#include "risk_checks.h"
#include <dirent.h>

/*
 * Detection Point 24: Frida GLib / GumJS worker threads in /proc/self/task/<tid>/comm
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /proc/%d/task/%s/stat thread name inspection
 *   - 01_梆梆加固 (libbangcle_risk.so): INJECT runtime thread check
 */
int check_frida_task_threads(void)
{
    DIR *dir = opendir("/proc/self/task");
    struct dirent *ent;
    int has_gmain = 0;
    int has_gdbus = 0;
    int detected = RISK_CLEAN;

    if (dir == NULL) {
        return RISK_ERROR;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[256];
        char comm[64];
        FILE *fp;

        if (ent->d_name[0] == '.') {
            continue;
        }
        snprintf(path, sizeof(path), "/proc/self/task/%s/comm", ent->d_name);
        fp = fopen(path, "r");
        if (fp == NULL) {
            continue;
        }
        if (fgets(comm, (int)sizeof(comm), fp) != NULL) {
            comm[strcspn(comm, "\r\n")] = '\0';
            if (strcmp(comm, "gum-js-loop") == 0 ||
                strcmp(comm, "pool-frida") == 0 ||
                strncmp(comm, "frida", 5) == 0 ||
                strncmp(comm, "linjector", 9) == 0) {
                fclose(fp);
                detected = RISK_DETECTED;
                break;
            }
            if (strcmp(comm, "gmain") == 0) {
                has_gmain = 1;
            } else if (strcmp(comm, "gdbus") == 0) {
                has_gdbus = 1;
            }
        }
        fclose(fp);
    }

    closedir(dir);
    if (detected == RISK_CLEAN && has_gmain && has_gdbus) {
        detected = RISK_DETECTED;
    }
    return detected;
}
